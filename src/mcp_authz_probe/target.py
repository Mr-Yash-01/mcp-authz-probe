"""Validate the scan target URL and compute its canonical form.

The canonical URL is what later checks compare with the ``resource`` value a
server publishes in its Protected Resource Metadata (RFC 9728) and with token
audiences (RFC 8707), so spelling tricks such as ``HTTPS://X.com:443/mcp``
must not make two spellings of the same server look different.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH: Final = 2048
ALLOWED_SCHEMES: Final = frozenset({"http", "https"})
DEFAULT_PORTS: Final = {"http": 80, "https": 443}

_NUMERIC_LABEL_RE: Final = re.compile(r"[0-9]+|0x[0-9a-f]*", re.IGNORECASE)


class TargetError(ValueError):
    """The target URL is not acceptable. The message never echoes credentials."""


@dataclass(frozen=True, slots=True)
class Target:
    """A validated scan target."""

    url: str
    scheme: str
    host: str
    port: int
    path: str
    is_loopback: bool

    @property
    def origin(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        if self.port == DEFAULT_PORTS[self.scheme]:
            return f"{self.scheme}://{host}"
        return f"{self.scheme}://{host}:{self.port}"

    @property
    def is_https(self) -> bool:
        return self.scheme == "https"

    @property
    def query(self) -> str:
        """The query string without ``?`` (empty if there is none)."""
        return urlsplit(self.url).query


def _reject_unsafe_characters(raw: str) -> None:
    for ch in raw:
        if ch.isspace():
            raise TargetError("URL must not contain whitespace")
        if ord(ch) < 0x20 or ord(ch) == 0x7F:  # noqa: PLR2004 - ASCII control range
            raise TargetError("URL must not contain control characters")
        if "\x80" <= ch <= "\x9f":
            raise TargetError("URL must not contain control characters")
        if ch == "\\":
            raise TargetError("URL must not contain backslashes")


def _normalise_host(host: str | None) -> str:
    if not host:
        raise TargetError("URL must include a host")
    host = host.rstrip(".")
    if not host:
        raise TargetError("URL must include a host")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return ip.compressed
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetError("URL host is not a valid hostname") from exc
    labels = ascii_host.split(".")
    if _NUMERIC_LABEL_RE.fullmatch(labels[-1]):
        # 2130706433, 0x7f.1 and 0177.0.0.1 all mean 127.0.0.1 to the C library.
        raise TargetError("URL host is an IP address in a non-standard form")
    for label in labels:
        if not label or len(label) > 63:  # noqa: PLR2004 - DNS label limit
            raise TargetError("URL host is not a valid hostname")
        if label.startswith("-") or label.endswith("-"):
            raise TargetError("URL host is not a valid hostname")
        if not all(c.isalnum() or c in "-_" for c in label):
            raise TargetError("URL host is not a valid hostname")
    return ascii_host.lower()


def parse_host(raw: str) -> str:
    """Validate a bare hostname or IP address and return its canonical form."""
    _reject_unsafe_characters(raw)
    bare = raw[1:-1] if raw.startswith("[") and raw.endswith("]") else raw
    if any(ch in bare for ch in "/@?#[]") or (":" in bare and not _is_ip(bare)):
        raise TargetError("expected a hostname without scheme, port or path")
    return _normalise_host(bare)


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def is_loopback_host(host: str) -> bool:
    """True for ``localhost``, ``*.localhost`` and loopback IP literals."""
    lowered = host.lower().rstrip(".")
    if lowered == "localhost" or lowered.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(lowered.strip("[]"))
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.is_loopback
    return ip.is_loopback


def parse_target(raw: str) -> Target:
    """Validate ``raw`` and return a :class:`Target` with a canonical URL.

    Rejects anything that is not a plain absolute http(s) URL: other schemes,
    embedded credentials, fragments, whitespace, control characters, invalid
    ports and over-long input.
    """
    if not raw:
        raise TargetError("URL must not be empty")
    if len(raw) > MAX_URL_LENGTH:
        raise TargetError(f"URL is longer than {MAX_URL_LENGTH} characters")
    _reject_unsafe_characters(raw)

    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise TargetError("URL could not be parsed") from exc

    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise TargetError("URL scheme must be http or https")
    if "@" in parts.netloc:
        raise TargetError("URL must not contain a username or password")
    if parts.fragment or raw.endswith("#"):
        raise TargetError("URL must not contain a fragment (#...)")

    host = _normalise_host(parts.hostname)
    try:
        explicit_port = parts.port
    except ValueError as exc:
        raise TargetError("URL port is not valid") from exc
    if explicit_port == 0:
        raise TargetError("URL port is not valid")
    port = explicit_port if explicit_port is not None else DEFAULT_PORTS[scheme]

    path = parts.path or "/"
    host_for_url = f"[{host}]" if ":" in host else host
    netloc = host_for_url if port == DEFAULT_PORTS[scheme] else f"{host_for_url}:{port}"
    canonical = urlunsplit((scheme, netloc, path, parts.query, ""))

    return Target(
        url=canonical,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        is_loopback=is_loopback_host(host),
    )
