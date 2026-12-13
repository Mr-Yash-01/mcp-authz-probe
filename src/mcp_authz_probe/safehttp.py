"""The only way the probe talks to the network.

Every URL is treated as hostile, because most come from the server under test:

* the address is checked, then the socket is opened to *that* address, so DNS
  cannot change between the check and the connection (DNS pinning);
* redirects are never followed automatically, and :meth:`SafeHttp.get_following`
  checks every hop again;
* one deadline covers the whole request and the response body has a size limit;
* tokens go only to the scan target's own origin.

``httpcore`` is used directly because it has none of the conveniences that would
undo this: no automatic redirects, proxy environment variables, cookies or
decompression.
"""

from __future__ import annotations

import json
import logging
import ssl
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import urljoin

import certifi
import httpcore

from mcp_authz_probe import __version__
from mcp_authz_probe.netguard import (
    AddressPolicy,
    BlockedAddressError,
    ResolveError,
    Resolver,
    resolve_checked,
    system_resolver,
)
from mcp_authz_probe.redact import Redactor, Secret
from mcp_authz_probe.target import Target, TargetError, parse_target
from mcp_authz_probe.text import safe_text

# httpcore's debug log prints raw server bytes, which may echo our token back.
logging.getLogger("httpcore").setLevel(logging.WARNING)

MAX_BODY_BYTES: Final = 1024 * 1024
MAX_REQUESTS: Final = 200
MAX_REDIRECTS: Final = 3
ALLOWED_METHODS: Final = frozenset({"GET", "POST"})
REDIRECT_STATUSES: Final = frozenset({301, 302, 303, 307, 308})

# Set by SafeHttp itself, so a caller cannot smuggle a token past the origin rule
# or confuse the framing.
_RESERVED_HEADERS: Final = frozenset(
    {"authorization", "host", "content-length", "transfer-encoding", "accept-encoding", "cookie"}
)


class SafeHttpError(Exception):
    """Base class. Messages are safe to print."""


class BlockedError(SafeHttpError):
    """The request was refused by a safety rule and nothing was sent."""


class FetchError(SafeHttpError):
    """The request was allowed but did not produce a usable response."""


class FetchTimeoutError(FetchError):
    """The deadline passed before the response was complete."""


class ResponseTooLargeError(FetchError):
    """The response body went over the size limit."""


class InvalidJSONError(FetchError):
    """The response body is not acceptable JSON."""


@dataclass(frozen=True, slots=True)
class Response:
    """One HTTP response. Headers and body are untrusted."""

    url: str
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes = field(repr=False)

    def header_values(self, name: str) -> list[str]:
        """Every value of header ``name``, in order (a header may repeat)."""
        wanted = name.lower()
        return [value for key, value in self.headers if key == wanted]

    def header(self, name: str) -> str | None:
        """The first value of header ``name``, or ``None``."""
        values = self.header_values(name)
        return values[0] if values else None

    @property
    def is_redirect(self) -> bool:
        return self.status in REDIRECT_STATUSES and self.header("location") is not None

    def json(self) -> Any:
        """Parse the body as strict JSON.

        Duplicate keys and NaN/Infinity are errors: two parsers could read such
        a document differently, which is how validation gets bypassed.
        """
        try:
            return json.loads(
                self.body.decode("utf-8"),
                object_pairs_hook=_unique_keys,
                parse_constant=_reject_constant,
            )
        except (ValueError, RecursionError) as exc:
            # The parser's own message can quote the body, so only name the type.
            reason = str(exc) if isinstance(exc, _StrictJSONError) else type(exc).__name__
            raise InvalidJSONError(f"response is not valid JSON ({reason})") from None


class _StrictJSONError(ValueError):
    pass


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _StrictJSONError("duplicate key")
    return result


def _reject_constant(_name: str) -> Any:
    raise _StrictJSONError("NaN or Infinity")


class _Deadline:
    """One time limit shared by DNS, connect, TLS and every read and write."""

    def __init__(self, seconds: float) -> None:
        self._end = time.monotonic() + seconds

    def remaining(self) -> float:
        left = self._end - time.monotonic()
        if left <= 0:
            raise FetchTimeoutError("request took too long")
        return left


class _DeadlineStream(httpcore.NetworkStream):
    """Gives each socket operation only the time that is left overall.

    A per-read timeout alone lets a server send one byte every few seconds and
    hold the probe for hours.
    """

    def __init__(self, inner: httpcore.NetworkStream, deadline: _Deadline) -> None:
        self._inner = inner
        self._deadline = deadline

    def read(self, max_bytes: int, timeout: float | None = None) -> bytes:
        return self._inner.read(max_bytes, self._deadline.remaining())

    def write(self, buffer: bytes, timeout: float | None = None) -> None:
        self._inner.write(buffer, self._deadline.remaining())

    def close(self) -> None:
        self._inner.close()

    def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,
    ) -> httpcore.NetworkStream:
        stream = self._inner.start_tls(ssl_context, server_hostname, self._deadline.remaining())
        return _DeadlineStream(stream, self._deadline)

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _PinnedBackend(httpcore.NetworkBackend):
    """Connects only to addresses that were already checked.

    It ignores the hostname it is given, so no second DNS lookup can happen.
    The TLS layer still verifies the certificate against the real hostname.
    """

    def __init__(self, addresses: tuple[str, ...], deadline: _Deadline) -> None:
        self._addresses = addresses
        self._deadline = deadline
        self._inner = httpcore.SyncBackend()

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        # Share the time between the addresses, so a dead one cannot use it all.
        for position, address in enumerate(self._addresses):
            share = self._deadline.remaining() / (len(self._addresses) - position)
            try:
                stream = self._inner.connect_tcp(address, port, share)
            except (httpcore.ConnectError, httpcore.ConnectTimeout):
                continue
            return _DeadlineStream(stream, self._deadline)
        raise httpcore.ConnectError("no address accepted the connection")


def default_ssl_context() -> ssl.SSLContext:
    """Verify certificates against the system store plus certifi.

    Key-exchange groups are deliberately left at OpenSSL's defaults: pinning a
    list by hand tends to remove post-quantum groups.
    """
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=certifi.where())
    return context


class SafeHttp:
    """HTTP client for one scan. See the module docstring for the rules."""

    def __init__(
        self,
        target: Target,
        *,
        timeout_s: float = 10.0,
        private_hosts: Iterable[str] = (),
        resolver: Resolver = system_resolver,
        ssl_context: ssl.SSLContext | None = None,
        max_body_bytes: int = MAX_BODY_BYTES,
        max_requests: int = MAX_REQUESTS,
    ) -> None:
        self._target = target
        self._timeout_s = timeout_s
        self._policy = AddressPolicy.for_target(target, private_hosts)
        self._resolver = resolver
        self._ssl_context = ssl_context
        self._max_body_bytes = max_body_bytes
        self._requests_left = max_requests
        self._pinned: dict[tuple[str, int], tuple[str, ...]] = {}
        self.redactor = Redactor()

    def get(self, url: str, *, headers: Mapping[str, str] | None = None) -> Response:
        """GET ``url`` without following redirects."""
        return self.request("GET", url, headers=headers)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        content: bytes = b"",
        token: Secret | None = None,
    ) -> Response:
        """Send one request and return the response, whatever its status.

        ``token`` is sent as a bearer token and is refused unless ``url`` has the
        same origin as the scan target. Raises :class:`BlockedError` when a
        safety rule stops the request and :class:`FetchError` when it fails.
        """
        destination = self._parse(url)
        header_list = self._headers(headers, token, destination)
        if method not in ALLOWED_METHODS:
            raise BlockedError(f"method {safe_text(method, max_len=20)!r} is not allowed")
        if self._requests_left <= 0:
            raise BlockedError("request limit for this scan reached")
        self._requests_left -= 1

        deadline = _Deadline(self._timeout_s)
        addresses = self._addresses(destination, deadline)
        return self._send(
            method,
            destination,
            headers=header_list,
            content=content,
            addresses=addresses,
            deadline=deadline,
        )

    def get_following(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        max_redirects: int = MAX_REDIRECTS,
    ) -> tuple[Response, ...]:
        """GET ``url`` and follow redirects by hand, returning every response.

        Each hop goes through the full set of checks again. A step from https
        down to http is refused. This method takes no token on purpose.
        """
        hops = [self.get(url, headers=headers)]
        while hops[-1].is_redirect:
            if len(hops) > max_redirects:
                raise BlockedError(f"more than {max_redirects} redirects")
            current = hops[-1].url
            try:
                following = urljoin(current, hops[-1].header("location") or "")
            except ValueError:
                raise BlockedError("redirect to an invalid URL") from None
            following = following.split("#", 1)[0]
            if current.startswith("https://") and not self._parse(following).is_https:
                raise BlockedError("redirect from https to http")
            hops.append(self.get(following, headers=headers))
        return tuple(hops)

    def _parse(self, url: str) -> Target:
        try:
            return parse_target(url)
        except TargetError as exc:
            raise BlockedError(f"refused URL: {exc}") from None

    def _headers(
        self, extra: Mapping[str, str] | None, token: Secret | None, destination: Target
    ) -> list[tuple[str, str]]:
        headers = {
            "user-agent": f"mcp-authz-probe/{__version__}",
            "accept": "application/json",
            # Uncompressed only, so a tiny body cannot unpack into a huge one.
            "accept-encoding": "identity",
            "connection": "close",
        }
        for name, value in (extra or {}).items():
            if name.lower() in _RESERVED_HEADERS:
                raise BlockedError(f"header {name.lower()!r} cannot be set by a check")
            headers[name.lower()] = value
        if token is not None:
            self.redactor.add(token)
            if destination.origin != self._target.origin:
                raise BlockedError("a token may only be sent to the scan target's own origin")
            headers["authorization"] = f"Bearer {token.reveal()}"
        return list(headers.items())

    def _addresses(self, destination: Target, deadline: _Deadline) -> tuple[str, ...]:
        key = (destination.host, destination.port)
        if key not in self._pinned:
            try:
                self._pinned[key] = resolve_checked(
                    destination.host,
                    destination.port,
                    policy=self._policy,
                    resolver=self._resolver,
                    timeout=deadline.remaining(),
                )
            except BlockedAddressError as exc:
                raise BlockedError(f"refused address: {exc}") from None
            except ResolveError as exc:
                raise FetchError(str(exc)) from None
        return self._pinned[key]

    def _send(
        self,
        method: str,
        destination: Target,
        *,
        headers: list[tuple[str, str]],
        content: bytes,
        addresses: tuple[str, ...],
        deadline: _Deadline,
    ) -> Response:
        if destination.is_https and self._ssl_context is None:
            self._ssl_context = default_ssl_context()
        try:
            with (
                httpcore.ConnectionPool(
                    ssl_context=self._ssl_context,
                    max_keepalive_connections=0,
                    network_backend=_PinnedBackend(addresses, deadline),
                ) as pool,
                pool.stream(method, destination.url, headers=headers, content=content) as raw,
            ):
                response_headers = tuple(
                    (k.decode("latin-1").lower(), v.decode("latin-1")) for k, v in raw.headers
                )
                return Response(
                    url=destination.url,
                    status=raw.status,
                    headers=response_headers,
                    body=self._read_body(raw, response_headers),
                )
        except httpcore.TimeoutException:
            raise FetchTimeoutError("request took too long") from None
        except (httpcore.NetworkError, httpcore.ProtocolError, UnicodeError) as exc:
            # The text of these errors can quote the server, or our own headers.
            detail = "TLS or connection failure" if destination.is_https else "connection failure"
            if isinstance(exc, httpcore.ProtocolError | UnicodeError):
                detail = "invalid HTTP"
            raise FetchError(f"{detail} ({type(exc).__name__})") from None

    def _read_body(self, raw: httpcore.Response, headers: tuple[tuple[str, str], ...]) -> bytes:
        encodings = [v.strip().lower() for k, v in headers if k == "content-encoding"]
        if any(encoding not in ("", "identity") for encoding in encodings):
            raise FetchError("server sent a compressed body although none was accepted")
        body = bytearray()
        for chunk in raw.iter_stream():
            body += chunk
            if len(body) > self._max_body_bytes:
                raise ResponseTooLargeError(f"response is larger than {self._max_body_bytes} bytes")
        return bytes(body)
