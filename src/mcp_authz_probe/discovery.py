"""Find a server's Protected Resource Metadata (RFC 9728) the way an MCP client does.

1. Send the MCP endpoint a request without a token and read the 401 challenge.
2. If the Bearer challenge has ``resource_metadata``, fetch that URL. Clients
   MUST use it when present, so the probe does too and does not fall back.
3. Otherwise try the well-known URLs: path-aware first
   (``/.well-known/oauth-protected-resource/mcp``), then the root one.

Every URL here may come from the server under test, so all fetching goes through
``ctx.http`` (SafeHttp): no token is ever sent, internal addresses are refused,
and redirects are followed by hand with each hop checked again.

Results are cached on the scan context, so PRM-001 and PRM-002 share one 401
probe and one metadata fetch.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Final
from urllib.parse import urlsplit

from mcp_authz_probe import __version__
from mcp_authz_probe.challenge import ParsedChallenges, parse_challenges
from mcp_authz_probe.safehttp import BlockedError, FetchError, Response
from mcp_authz_probe.target import Target, TargetError, parse_target
from mcp_authz_probe.text import safe_text

if TYPE_CHECKING:
    from mcp_authz_probe.context import ScanContext

WELL_KNOWN_PRM: Final = "/.well-known/oauth-protected-resource"
MCP_PROTOCOL_VERSION: Final = "2026-07-28"
#: The last protocol version that still starts with an ``initialize`` handshake.
LEGACY_PROTOCOL_VERSION: Final = "2025-11-25"
HTTP_OK: Final = 200

_CLIENT_INFO: Final = {"name": "mcp-authz-probe", "version": __version__}


@dataclass(frozen=True, slots=True)
class _RpcProbe:
    """One harmless JSON-RPC request: it reads server information, no tool is called."""

    method: str
    params: dict[str, Any]
    headers: dict[str, str] = field(default_factory=dict)

    def body(self) -> bytes:
        message = {"jsonrpc": "2.0", "id": 1, "method": self.method, "params": self.params}
        return json.dumps(message, separators=(",", ":")).encode()


# Since 2026-07-28 there is no handshake. Servers MUST implement server/discover,
# and MUST reject a request whose version headers are missing or do not match.
_DISCOVER: Final = _RpcProbe(
    "server/discover",
    {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientInfo": _CLIENT_INFO,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    },
    {"mcp-protocol-version": MCP_PROTOCOL_VERSION, "mcp-method": "server/discover"},
)

# Older servers know only this handshake.
_INITIALIZE: Final = _RpcProbe(
    "initialize",
    {
        "protocolVersion": LEGACY_PROTOCOL_VERSION,
        "capabilities": {},
        "clientInfo": _CLIENT_INFO,
    },
)

_BASE_HEADERS: Final = {
    "content-type": "application/json",
    "accept": "application/json, text/event-stream",
}

# These 4xx answers are about authorization or load, not about the MCP version.
_CLEAR_4XX: Final = frozenset({401, 403, 429})


@dataclass(frozen=True, slots=True)
class UnauthProbe:
    """The answer to an unauthenticated request to the MCP endpoint."""

    response: Response | None
    #: Why there is no response (connection failed, address refused, ...).
    error: str | None
    challenges: ParsedChallenges
    #: The JSON-RPC method that ``response`` answers.
    rpc_method: str = _DISCOVER.method
    #: Every request that got an answer, as (JSON-RPC method, HTTP status).
    attempts: tuple[tuple[str, int], ...] = ()


def probe_unauthenticated(ctx: ScanContext) -> UnauthProbe:
    """Send the MCP endpoint a request without a token (cached per scan).

    ``server/discover`` goes first. If the answer looks like "I do not speak that
    version" (a 4xx other than 401, 403 or 429), the legacy ``initialize`` follows.
    Sending only one of them would miss an open server of the other kind.
    """
    return ctx.cached("unauth-probe", lambda: _probe(ctx))


def _send(ctx: ScanContext, probe: _RpcProbe) -> Response:
    return ctx.http.request(
        "POST", ctx.target.url, headers=_BASE_HEADERS | probe.headers, content=probe.body()
    )


def _probe(ctx: ScanContext) -> UnauthProbe:
    used = _DISCOVER
    try:
        response = _send(ctx, used)
    except (BlockedError, FetchError) as exc:
        return UnauthProbe(None, str(exc), ParsedChallenges(()))
    attempts = [(used.method, response.status)]
    if response.status in range(400, 500) and response.status not in _CLEAR_4XX:
        try:
            legacy = _send(ctx, _INITIALIZE)
        except (BlockedError, FetchError):
            pass  # The first answer still stands.
        else:
            used, response = _INITIALIZE, legacy
            attempts.append((used.method, response.status))
    parsed = parse_challenges(response.header_values("www-authenticate"))
    return UnauthProbe(response, None, parsed, used.method, tuple(attempts))


class PrmSource(StrEnum):
    """Where the probe was told (or guessed) the metadata lives."""

    HEADER = "WWW-Authenticate resource_metadata"
    WELL_KNOWN_PATH = "path-aware well-known URL"
    WELL_KNOWN_ROOT = "root well-known URL"


@dataclass(frozen=True, slots=True)
class PrmAttempt:
    url: str
    source: PrmSource
    outcome: str

    def describe(self) -> str:
        return f"{self.source.value}: GET {self.url} -> {self.outcome}"


@dataclass(frozen=True, slots=True)
class PrmDiscovery:
    """The result of looking for the metadata document."""

    attempts: tuple[PrmAttempt, ...]
    source: PrmSource | None = None
    #: The URL that finally answered (after any redirects).
    url: str | None = None
    document: dict[str, Any] | None = None
    #: Why no usable document was found.
    problem: str | None = None
    #: True if SafeHttp refused a URL the server pointed to (SSRF-shaped).
    blocked: bool = False


def prm_well_known_urls(target: Target) -> tuple[tuple[str, PrmSource], ...]:
    """Well-known metadata URLs for ``target``, in the order clients try them.

    RFC 9728 s3.1: the well-known string goes between the host and the path,
    so ``https://x/mcp`` becomes ``https://x/.well-known/oauth-protected-resource/mcp``.
    A server at the root (``https://x/``) has only the root URL.
    """
    parts = urlsplit(target.url)
    root = target.origin + WELL_KNOWN_PRM
    path = "" if parts.path == "/" else parts.path
    suffix = path + (f"?{parts.query}" if parts.query else "")
    if not suffix:
        return ((root, PrmSource.WELL_KNOWN_ROOT),)
    return ((root + suffix, PrmSource.WELL_KNOWN_PATH), (root, PrmSource.WELL_KNOWN_ROOT))


def discover_prm(ctx: ScanContext) -> PrmDiscovery:
    """Find and fetch the metadata document (cached per scan)."""
    return ctx.cached("prm-discovery", lambda: _discover(ctx))


def _candidates(ctx: ScanContext) -> tuple[tuple[str, PrmSource], ...]:
    bearer = probe_unauthenticated(ctx).challenges.bearer()
    advertised = bearer.param("resource_metadata") if bearer else None
    if advertised:
        return ((advertised, PrmSource.HEADER),)
    return prm_well_known_urls(ctx.target)


def _discover(ctx: ScanContext) -> PrmDiscovery:
    attempts: list[PrmAttempt] = []
    blocked = False
    for url, source in _candidates(ctx):
        shown = safe_text(url, max_len=300)
        try:
            hops = ctx.http.get_following(url, headers={"accept": "application/json"})
        except BlockedError as exc:
            blocked = True
            attempts.append(PrmAttempt(shown, source, f"refused by the probe ({exc})"))
            continue
        except FetchError as exc:
            attempts.append(PrmAttempt(shown, source, f"failed ({exc})"))
            continue
        final = hops[-1]
        via = f" after {len(hops) - 1} redirect(s)" if len(hops) > 1 else ""
        attempts.append(PrmAttempt(shown, source, f"HTTP {final.status}{via}"))
        if final.status != HTTP_OK:
            continue
        return _read_document(tuple(attempts), source, final)
    tried = "; ".join(a.describe() for a in attempts)
    return PrmDiscovery(
        attempts=tuple(attempts),
        problem=f"no metadata document was found ({tried})",
        blocked=blocked,
    )


def _read_document(
    attempts: tuple[PrmAttempt, ...], source: PrmSource, response: Response
) -> PrmDiscovery:
    try:
        document = response.json()
    except FetchError as exc:
        return PrmDiscovery(attempts, source, response.url, problem=f"metadata {exc}")
    if not isinstance(document, dict):
        return PrmDiscovery(attempts, source, response.url, problem="metadata is not a JSON object")
    return PrmDiscovery(attempts, source, response.url, document=document)


class ResourceMatch(StrEnum):
    """How the published ``resource`` compares with the URL the probe used."""

    EXACT = "identical"
    EQUIVALENT = "same URL, different spelling"
    TRAILING_SLASH = "differs only by a trailing slash"
    PREFIX_DRAFT = "same-origin path prefix (only draft-mcguinness-oauth-rfc9728bis allows this)"
    MISMATCH = "a different resource"
    INVALID = "not a valid absolute http(s) URL"


def _is_segment_prefix(prefix: str, path: str) -> bool:
    base = prefix.rstrip("/")
    return path == prefix or path.startswith(base + "/")


def compare_resource(published: str, target: Target, *, via_header: bool) -> ResourceMatch:
    """Compare ``published`` with ``target.url``.

    RFC 9728 s3.3 requires the two to be *identical*. The other outcomes exist so
    a finding can say how bad a mismatch is: a different spelling of the same
    URL breaks strict clients, a different server is the token-theft pattern.
    """
    if published == target.url:
        return ResourceMatch.EXACT
    try:
        parsed = parse_target(published)
    except TargetError:
        return ResourceMatch.INVALID
    if parsed.url == target.url:
        return ResourceMatch.EQUIVALENT
    if parsed.origin != target.origin:
        return ResourceMatch.MISMATCH
    return _same_origin_match(parsed, target, via_header=via_header)


def _same_origin_match(parsed: Target, target: Target, *, via_header: bool) -> ResourceMatch:
    if parsed.query == target.query and parsed.path.rstrip("/") == target.path.rstrip("/"):
        return ResourceMatch.TRAILING_SLASH
    if (
        via_header
        and parsed.is_https
        and not parsed.query
        and _is_segment_prefix(parsed.path, target.path)
    ):
        return ResourceMatch.PREFIX_DRAFT
    return ResourceMatch.MISMATCH
