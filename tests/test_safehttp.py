"""SafeHttp against real sockets on loopback. No external network is used."""

from __future__ import annotations

import logging
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

import pytest
import trustme

from mcp_authz_probe.redact import Secret
from mcp_authz_probe.safehttp import (
    BlockedError,
    FetchError,
    FetchTimeoutError,
    InvalidJSONError,
    Response,
    ResponseTooLargeError,
    SafeHttp,
    SafeHttpError,
    default_ssl_context,
)
from mcp_authz_probe.target import parse_target

TOKEN = "super-secret-token-value"  # noqa: S105 - test value
OK = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"


def redirect(location: str, status: int = 302) -> bytes:
    return f"HTTP/1.1 {status} X\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n".encode()


@dataclass
class RawServer:
    """Answers each path with fixed bytes and records the raw requests."""

    port: int = 0
    routes: dict[str, bytes | Callable[[socket.socket], None]] = field(default_factory=dict)
    requests: list[bytes] = field(default_factory=list)

    def url(self, path: str = "/", host: str = "127.0.0.1", scheme: str = "http") -> str:
        return f"{scheme}://{host}:{self.port}{path}"


def _serve(listener: socket.socket, server: RawServer, tls: ssl.SSLContext | None) -> None:
    while True:
        try:
            conn, _ = listener.accept()
        except OSError:
            return
        try:
            conn.settimeout(5)
            stream = tls.wrap_socket(conn, server_side=True) if tls else conn
            with stream:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = stream.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                server.requests.append(data)
                path = data.split(b" ")[1].decode() if data else "/"
                answer = server.routes.get(path, OK)
                if callable(answer):
                    answer(stream)
                else:
                    stream.sendall(answer)
        except OSError:
            conn.close()


def _start(tls: ssl.SSLContext | None) -> Iterator[RawServer]:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        server = RawServer(port=listener.getsockname()[1])
        threading.Thread(target=_serve, args=(listener, server, tls), daemon=True).start()
        yield server
        listener.shutdown(socket.SHUT_RDWR)


@pytest.fixture
def server() -> Iterator[RawServer]:
    yield from _start(None)


@pytest.fixture(scope="session")
def ca() -> trustme.CA:
    return trustme.CA()


@pytest.fixture
def tls_server(ca: trustme.CA) -> Iterator[RawServer]:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ca.issue_cert("mcp.test").configure_cert(context)
    yield from _start(context)


def client_for(server: RawServer, **kwargs: object) -> SafeHttp:
    return SafeHttp(parse_target(server.url("/mcp")), **kwargs)  # type: ignore[arg-type]


# --- basics ---------------------------------------------------------------


def test_get_returns_response(server: RawServer) -> None:
    server.routes["/x"] = (
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer a=1\r\n"
        b"WWW-Authenticate: DPoP\r\nContent-Length: 2\r\n\r\nno"
    )
    response = client_for(server).get(server.url("/x"))
    assert response.status == 401
    assert response.body == b"no"
    assert response.header("WWW-Authenticate") == "Bearer a=1"
    assert response.header_values("www-authenticate") == ["Bearer a=1", "DPoP"]
    assert response.header("missing") is None
    assert "no" not in repr(response).split("headers")[0]


def test_request_headers_are_minimal(server: RawServer) -> None:
    client_for(server).request(
        "POST", server.url("/mcp"), headers={"Content-Type": "application/json"}, content=b"{}"
    )
    raw = server.requests[0].lower()
    assert raw.startswith(b"post /mcp http/1.1")
    assert b"accept-encoding: identity" in raw
    assert b"user-agent: mcp-authz-probe/" in raw
    assert b"content-length: 2" in raw
    assert b"authorization" not in raw


def test_proxy_environment_is_ignored(server: RawServer, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    assert client_for(server).get(server.url()).status == 200


# --- SSRF -----------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://10.0.0.1/",
        "http://127.0.0.1:6379/",
        "http://localhost/",
        "http://[::1]/",
        "http://0.0.0.0/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0x7f.1/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "file:///etc/passwd",
        "http://user:pw@example.com/",
    ],
)
def test_remote_scan_refuses_internal_urls(url: str) -> None:
    client = SafeHttp(
        parse_target("https://mcp.example.com/mcp"), resolver=lambda _h, _p, _t: ["127.0.0.1"]
    )
    with pytest.raises(BlockedError):
        client.get(url)


def test_hostname_resolving_inside_is_refused() -> None:
    client = SafeHttp(
        parse_target("https://mcp.example.com/mcp"), resolver=lambda _h, _p, _t: ["192.168.0.10"]
    )
    with pytest.raises(BlockedError, match="private address"):
        client.get("https://mcp.example.com/mcp")


def test_dns_answer_is_pinned_for_the_scan(server: RawServer) -> None:
    calls: list[str] = []

    def rebinding(host: str, _port: int, _timeout: float) -> list[str]:
        calls.append(host)
        return ["127.0.0.1"] if len(calls) == 1 else ["169.254.169.254"]

    client = SafeHttp(
        parse_target(server.url("/mcp", host="mcp.test")),
        private_hosts=["mcp.test"],
        resolver=rebinding,
    )
    for _ in range(3):
        assert client.get(server.url("/", host="mcp.test")).status == 200
    assert calls == ["mcp.test"]
    assert f"host: mcp.test:{server.port}".encode() in server.requests[0].lower()


def test_falls_back_to_the_next_address(server: RawServer) -> None:
    client = SafeHttp(
        parse_target(server.url("/mcp", host="mcp.test")),
        private_hosts=["mcp.test"],
        resolver=lambda _h, _p, _t: ["127.0.0.2", "127.0.0.1"],  # nothing listens on .2
    )
    assert client.get(server.url("/", host="mcp.test")).status == 200


def test_dns_failure_is_a_fetch_error() -> None:
    client = SafeHttp(parse_target("https://mcp.example.com/mcp"), resolver=lambda _h, _p, _t: [])
    with pytest.raises(FetchError, match="no usable address"):
        client.get("https://mcp.example.com/mcp")


# --- TLS ------------------------------------------------------------------


def _tls_client(server: RawServer, ca: trustme.CA, host: str) -> SafeHttp:
    context = ssl.create_default_context()
    ca.configure_trust(context)
    return SafeHttp(
        parse_target(server.url("/mcp", host=host, scheme="https")),
        private_hosts=[host],
        resolver=lambda _h, _p, _t: ["127.0.0.1"],
        ssl_context=context,
    )


def test_certificate_is_checked_against_the_hostname_not_the_ip(
    tls_server: RawServer, ca: trustme.CA
) -> None:
    good = _tls_client(tls_server, ca, "mcp.test")
    assert good.get(tls_server.url("/", host="mcp.test", scheme="https")).status == 200
    wrong = _tls_client(tls_server, ca, "other.test")
    with pytest.raises(FetchError, match="TLS"):
        wrong.get(tls_server.url("/", host="other.test", scheme="https"))


def test_default_context_rejects_an_unknown_ca(tls_server: RawServer) -> None:
    client = SafeHttp(
        parse_target(tls_server.url("/mcp", host="mcp.test", scheme="https")),
        private_hosts=["mcp.test"],
        resolver=lambda _h, _p, _t: ["127.0.0.1"],
    )
    with pytest.raises(FetchError, match="TLS"):
        client.get(tls_server.url("/", host="mcp.test", scheme="https"))


def test_default_context_verifies() -> None:
    context = default_ssl_context()
    assert context.verify_mode is ssl.CERT_REQUIRED
    assert context.check_hostname


# --- redirects ------------------------------------------------------------


def test_redirects_are_not_followed_by_default(server: RawServer) -> None:
    server.routes["/a"] = redirect("/b")
    response = client_for(server).get(server.url("/a"))
    assert response.is_redirect
    assert len(server.requests) == 1


def test_get_following_returns_every_hop(server: RawServer) -> None:
    server.routes["/a"] = redirect("/b#frag")
    server.routes["/b"] = redirect(server.url("/c"), 308)
    hops = client_for(server).get_following(server.url("/a"))
    assert [h.status for h in hops] == [302, 308, 200]
    assert hops[-1].url == server.url("/c")


@pytest.mark.parametrize(
    "location",
    [
        "http://169.254.169.254/latest/",
        "http://10.0.0.1/",
        "//169.254.169.254/",
        "file:///etc/passwd",
        "http://[::1/",
    ],
)
def test_redirect_to_a_bad_place_is_refused(server: RawServer, location: str) -> None:
    server.routes["/a"] = redirect(location)
    with pytest.raises(BlockedError):
        client_for(server).get_following(server.url("/a"))
    assert len(server.requests) == 1


def test_token_is_never_resent_across_a_redirect(server: RawServer) -> None:
    # Same bug class as CVE-2026-126533 (a client forwarding its bearer token to
    # wherever a 302 points): a token request is never followed, and the
    # redirect-following method takes no token and refuses an Authorization header.
    server.routes["/mcp"] = redirect("/elsewhere")
    client = client_for(server)
    response = client.request("POST", server.url("/mcp"), token=Secret(TOKEN))
    assert response.is_redirect
    assert len(server.requests) == 1
    with pytest.raises(BlockedError, match="authorization"):
        client.get_following(server.url("/mcp"), headers={"Authorization": f"Bearer {TOKEN}"})
    assert len(server.requests) == 1


def test_redirect_loop_stops(server: RawServer) -> None:
    server.routes["/a"] = redirect("/a")
    with pytest.raises(BlockedError, match="more than 2 redirects"):
        client_for(server).get_following(server.url("/a"), max_redirects=2)
    assert len(server.requests) == 3


def test_redirect_from_https_to_http_is_refused(tls_server: RawServer, ca: trustme.CA) -> None:
    tls_server.routes["/a"] = redirect("http://mcp.test/")
    client = _tls_client(tls_server, ca, "mcp.test")
    with pytest.raises(BlockedError, match="https to http"):
        client.get_following(tls_server.url("/a", host="mcp.test", scheme="https"))


# --- limits ---------------------------------------------------------------


def test_body_limit(server: RawServer) -> None:
    server.routes["/big"] = b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n" + b"x" * 5000
    assert len(client_for(server, max_body_bytes=5000).get(server.url("/big")).body) == 5000
    with pytest.raises(ResponseTooLargeError):
        client_for(server, max_body_bytes=4999).get(server.url("/big"))


def _drip(header: bytes) -> Callable[[socket.socket], None]:
    def answer(conn: socket.socket) -> None:
        conn.sendall(header)
        for _ in range(60):
            conn.sendall(b"x")
            time.sleep(0.05)

    return answer


@pytest.mark.parametrize(
    "header",
    [b"HTTP/1.1 200 OK\r\nX-Slow: ", b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n"],
    ids=["slow-headers", "slow-body"],
)
def test_slow_drip_hits_the_total_deadline(server: RawServer, header: bytes) -> None:
    server.routes["/slow"] = _drip(header)
    started = time.monotonic()
    with pytest.raises(FetchTimeoutError):
        client_for(server, timeout_s=0.4).get(server.url("/slow"))
    assert time.monotonic() - started < 2


def test_silent_server_times_out(server: RawServer) -> None:
    server.routes["/silent"] = lambda _conn: time.sleep(1)
    with pytest.raises(FetchTimeoutError):
        client_for(server, timeout_s=0.2).get(server.url("/silent"))


def test_compressed_body_is_refused(server: RawServer) -> None:
    server.routes["/gz"] = (
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n\x1f\x8b"
    )
    with pytest.raises(FetchError, match="compressed"):
        client_for(server).get(server.url("/gz"))


def test_invalid_http_is_a_fetch_error(server: RawServer) -> None:
    server.routes["/junk"] = b"\x1b[31mnot http\r\n\r\n"
    with pytest.raises(FetchError, match="invalid HTTP") as info:
        client_for(server).get(server.url("/junk"))
    assert "\x1b" not in str(info.value)


def test_connection_refused_is_a_fetch_error() -> None:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
    url = f"http://127.0.0.1:{port}/"
    with pytest.raises(FetchError, match="connection failure"):
        SafeHttp(parse_target(url)).get(url)


def test_request_budget(server: RawServer) -> None:
    client = client_for(server, max_requests=1)
    client.get(server.url())
    with pytest.raises(BlockedError, match="request limit"):
        client.get(server.url())


# --- headers and tokens ---------------------------------------------------


@pytest.mark.parametrize("name", ["Authorization", "Host", "Cookie", "Content-Length"])
def test_reserved_headers_are_refused(server: RawServer, name: str) -> None:
    with pytest.raises(BlockedError, match="cannot be set"):
        client_for(server).get(server.url(), headers={name: "x"})
    assert not server.requests


def test_header_injection_is_refused(server: RawServer) -> None:
    with pytest.raises(FetchError, match="invalid HTTP"):
        client_for(server).get(server.url(), headers={"X-A": "1\r\nX-Evil: 2"})
    assert not any(b"X-Evil" in r for r in server.requests)


def test_unknown_method_is_refused(server: RawServer) -> None:
    with pytest.raises(BlockedError, match="method"):
        client_for(server).request("DELETE", server.url())


def test_token_goes_to_the_target(server: RawServer) -> None:
    client_for(server).request("GET", server.url("/other"), token=Secret(TOKEN))
    assert f"Bearer {TOKEN}".encode() in server.requests[0]


def test_token_never_goes_to_another_origin(server: RawServer) -> None:
    client = SafeHttp(parse_target("http://127.0.0.1:1/mcp"))
    with pytest.raises(BlockedError, match="own origin") as info:
        client.request("GET", server.url(), token=Secret(TOKEN))
    assert not server.requests
    assert TOKEN not in str(info.value)


def test_token_is_absent_from_logs_and_errors(
    server: RawServer, caplog: pytest.LogCaptureFixture
) -> None:
    server.routes["/echo"] = f"HTTP/1.1 {TOKEN}\r\n\r\n".encode()
    caplog.set_level(logging.DEBUG)
    client = client_for(server)
    client.request("GET", server.url(), token=Secret(TOKEN))
    with pytest.raises(SafeHttpError) as info:
        client.request("GET", server.url("/echo"), token=Secret(TOKEN))
    assert TOKEN not in str(info.value)
    assert TOKEN not in caplog.text
    assert TOKEN not in client.redactor.clean(f"server said {TOKEN}")


# --- JSON -----------------------------------------------------------------


def _json(body: bytes) -> object:
    return Response(url="https://x/", status=200, headers=(), body=body).json()


def test_json_ok() -> None:
    assert _json(b'{"a": [1, "b"]}') == {"a": [1, "b"]}


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        (b"<html>", "JSONDecodeError"),
        (b"", "JSONDecodeError"),
        (b"\xff\xfe", "UnicodeDecodeError"),
        (b'{"resource": "a", "resource": "b"}', "duplicate key"),
        (b'{"a": NaN}', "NaN"),
        (b"[" * 100_000, "RecursionError"),
    ],
)
def test_json_is_strict(body: bytes, reason: str) -> None:
    with pytest.raises(InvalidJSONError, match=reason):
        _json(body)
