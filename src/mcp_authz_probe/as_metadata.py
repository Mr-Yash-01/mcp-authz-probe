"""Find each authorization server's metadata (RFC 8414 / OpenID Connect Discovery).

The Protected Resource Metadata lists issuer identifiers in
``authorization_servers``. For each one an MCP client builds well-known URLs and
tries them in a fixed order, then MUST check that the ``issuer`` inside the
document is *identical* to the identifier it started from (RFC 8414 s3.3).
Without that check, a document on the attacker's host can claim to be somebody
else's authorization server (a mix-up attack).

Everything here is chosen by the server under test, so all fetching goes through
``ctx.http`` (SafeHttp) and the number of servers looked at is limited.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import urlsplit

from mcp_authz_probe.discovery import HTTP_OK, discover_prm
from mcp_authz_probe.safehttp import BlockedError, FetchError
from mcp_authz_probe.target import Target, TargetError, parse_target
from mcp_authz_probe.text import safe_text

if TYPE_CHECKING:
    from mcp_authz_probe.context import ScanContext

WELL_KNOWN_OAUTH: Final = "/.well-known/oauth-authorization-server"
WELL_KNOWN_OIDC: Final = "/.well-known/openid-configuration"

#: A hostile server could list thousands of issuers to burn the request budget.
MAX_AUTH_SERVERS: Final = 5
_SERVER_ERROR: Final = 500


@dataclass(frozen=True, slots=True)
class AdvertisedServer:
    """One entry of ``authorization_servers``."""

    #: The entry exactly as published. Issuers are compared as strings.
    issuer: str
    #: The parsed URL, or ``None`` if the entry cannot be an issuer identifier.
    parsed: Target | None
    #: Why ``parsed`` is ``None``.
    problem: str | None = None


def parse_issuer(raw: object) -> AdvertisedServer:
    """Check that ``raw`` can be an issuer: an absolute URL with no query or fragment."""
    if not isinstance(raw, str):
        return AdvertisedServer(safe_text(raw, max_len=100), None, "not a string")
    try:
        parsed = parse_target(raw)
    except TargetError as exc:
        return AdvertisedServer(raw, None, str(exc))
    if "?" in raw:
        return AdvertisedServer(raw, None, "an issuer identifier must not have a query")
    return AdvertisedServer(raw, parsed)


def advertised_servers(document: dict[str, Any]) -> tuple[AdvertisedServer, ...]:
    """Every distinct entry of ``authorization_servers`` (empty if it is not an array)."""
    value = document.get("authorization_servers")
    if not isinstance(value, list):
        return ()
    unique = {server.issuer: server for server in map(parse_issuer, value)}
    return tuple(unique.values())


def as_well_known_urls(issuer: Target) -> tuple[str, ...]:
    """Metadata URLs for ``issuer``, in the order MCP clients MUST try them.

    A trailing slash is removed before the well-known part is added (RFC 8414
    s3.1, OpenID Connect Discovery s4.1). It still counts when issuers are compared.
    """
    path = issuer.path.rstrip("/")
    urls = [issuer.origin + WELL_KNOWN_OAUTH + path, issuer.origin + WELL_KNOWN_OIDC + path]
    if path:
        urls.append(issuer.origin + path + WELL_KNOWN_OIDC)
    return tuple(urls)


class AsOutcome(StrEnum):
    """What happened when the metadata was looked for."""

    FOUND = "found"
    #: Every URL answered, and none had a usable document.
    MISSING = "missing"
    #: SafeHttp refused an address or URL.
    BLOCKED = "blocked"
    #: A network or server error, so nothing can be concluded.
    UNREACHABLE = "unreachable"


@dataclass(frozen=True, slots=True)
class AsMetadata:
    """The result of looking for one authorization server's metadata."""

    server: AdvertisedServer
    outcome: AsOutcome
    attempts: tuple[str, ...]
    document: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class AsDiscovery:
    """Metadata for every authorization server that was looked at."""

    results: tuple[AsMetadata, ...]
    #: Entries that were not fetched because of ``MAX_AUTH_SERVERS``.
    not_checked: int = 0


def discover_as(ctx: ScanContext) -> AsDiscovery:
    """Fetch metadata for the advertised authorization servers (cached per scan)."""
    return ctx.cached("as-discovery", lambda: _discover(ctx))


def _discover(ctx: ScanContext) -> AsDiscovery:
    servers = advertised_servers(discover_prm(ctx).document or {})
    usable = [(server, server.parsed) for server in servers if server.parsed is not None]
    chosen = usable[:MAX_AUTH_SERVERS]
    return AsDiscovery(
        tuple(_fetch(ctx, server, parsed) for server, parsed in chosen),
        not_checked=len(usable) - len(chosen),
    )


def _fetch(ctx: ScanContext, server: AdvertisedServer, parsed: Target) -> AsMetadata:
    attempts: list[str] = []
    blocked = inconclusive = False
    for url in as_well_known_urls(parsed):
        shown = f"GET {safe_text(url, max_len=300)}"
        try:
            hops = ctx.http.get_following(url, headers={"accept": "application/json"})
        except BlockedError as exc:
            blocked = True
            attempts.append(f"{shown} -> refused by the probe ({exc})")
            continue
        except FetchError as exc:
            inconclusive = True
            attempts.append(f"{shown} -> failed ({exc})")
            continue
        final = hops[-1]
        moved = f" (redirected to {safe_text(final.url, max_len=300)})" if len(hops) > 1 else ""
        line = f"{shown} -> HTTP {final.status}{moved}"
        if final.status != HTTP_OK:
            inconclusive = inconclusive or final.status >= _SERVER_ERROR
            attempts.append(line)
            continue
        try:
            document = final.json()
        except FetchError as exc:
            attempts.append(f"{line}, {exc}")
            continue
        if not isinstance(document, dict):
            attempts.append(f"{line}, not a JSON object")
            continue
        attempts.append(line)
        return AsMetadata(server, AsOutcome.FOUND, tuple(attempts), document)
    if blocked:
        outcome = AsOutcome.BLOCKED
    else:
        outcome = AsOutcome.UNREACHABLE if inconclusive else AsOutcome.MISSING
    return AsMetadata(server, outcome, tuple(attempts))


class IssuerMatch(StrEnum):
    """How the ``issuer`` in a metadata document compares with the advertised one."""

    EXACT = "identical"
    EQUIVALENT = "same URL, different spelling or trailing slash"
    TEMPLATE = "an unfilled placeholder"
    MISMATCH = "a different issuer"


def compare_issuer(published: str, advertised: AdvertisedServer) -> IssuerMatch:
    """Compare as strings, then say how far apart two different strings are."""
    if published == advertised.issuer:
        return IssuerMatch.EXACT
    if "{" in published and "{" not in advertised.issuer:
        return IssuerMatch.TEMPLATE
    other = parse_issuer(published).parsed
    mine = advertised.parsed
    if (
        other is not None
        and mine is not None
        and other.origin == mine.origin
        and other.path.rstrip("/") == mine.path.rstrip("/")
    ):
        return IssuerMatch.EQUIVALENT
    return IssuerMatch.MISMATCH


def insecure_url(raw: object, target: Target) -> str | None:
    """Return why ``raw`` is not a safe https URL, or ``None`` if it is fine.

    Plain http is accepted only between loopback addresses (a local lab), never
    for a remote target that points its clients at ``localhost``.
    """
    if not isinstance(raw, str):
        return "not a string"
    try:
        parsed = parse_target(raw)
    except TargetError as exc:
        return str(exc)
    if parsed.is_https or (target.is_loopback and parsed.is_loopback):
        return None
    return "plain http, so it can be read and changed in transit"


def unsafe_endpoints(document: dict[str, Any], target: Target) -> tuple[str, ...]:
    """Describe every endpoint in AS metadata that is not a safe https URL.

    A client opens or calls these URLs, so ``javascript:`` or plain ``http:`` is
    dangerous. Another host is normal (Google does this) and is not reported.
    """
    return tuple(
        f"{safe_text(name, max_len=80)}: {_scheme_hint(value)}{why}"
        for name, value in document.items()
        if name == "jwks_uri" or name.endswith("_endpoint")
        if (why := insecure_url(value, target)) is not None
    )


def _scheme_hint(value: object) -> str:
    try:
        scheme = urlsplit(value).scheme if isinstance(value, str) else ""
    except ValueError:
        scheme = ""
    return f"{safe_text(scheme, max_len=30)}: URL, " if scheme not in ("", "http", "https") else ""
