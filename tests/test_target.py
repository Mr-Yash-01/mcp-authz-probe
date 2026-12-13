from __future__ import annotations

import pytest

from mcp_authz_probe.target import (
    MAX_URL_LENGTH,
    TargetError,
    is_loopback_host,
    parse_host,
    parse_target,
)


@pytest.mark.parametrize(
    ("raw", "canonical"),
    [
        ("https://mcp.example.com/mcp", "https://mcp.example.com/mcp"),
        ("HTTPS://MCP.Example.COM:443/mcp", "https://mcp.example.com/mcp"),
        ("http://example.com:80", "http://example.com/"),
        ("https://example.com:8443/a/b", "https://example.com:8443/a/b"),
        ("https://example.com./mcp", "https://example.com/mcp"),
        ("https://example.com/mcp?tenant=a", "https://example.com/mcp?tenant=a"),
        ("http://[::1]:8000/mcp", "http://[::1]:8000/mcp"),
        ("http://[0:0:0:0:0:0:0:1]/", "http://[::1]/"),
        ("http://127.0.0.1:3000/mcp", "http://127.0.0.1:3000/mcp"),
        ("https://b\u00fccher.example/mcp", "https://xn--bcher-kva.example/mcp"),
    ],
)
def test_canonical_url(raw: str, canonical: str) -> None:
    assert parse_target(raw).url == canonical


def test_target_fields() -> None:
    t = parse_target("https://Example.com:8443/mcp")
    assert (t.scheme, t.host, t.port, t.path) == ("https", "example.com", 8443, "/mcp")
    assert t.is_https
    assert not t.is_loopback
    assert t.origin == "https://example.com:8443"


def test_origin_default_port_and_ipv6() -> None:
    assert parse_target("https://example.com/x").origin == "https://example.com"
    assert parse_target("http://[::1]:9000/").origin == "http://[::1]:9000"


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ("", "empty"),
        ("ftp://example.com/", "scheme"),
        ("file:///etc/passwd", "scheme"),
        ("javascript:alert(1)", "scheme"),
        ("example.com/mcp", "scheme"),
        ("https://user:pw@example.com/", "username or password"),
        ("https://user@example.com/", "username or password"),
        ("https://example.com/mcp#frag", "fragment"),
        ("https://example.com/mcp#", "fragment"),
        ("https://exa mple.com/", "whitespace"),
        ("https://example.com/\t", "whitespace"),
        ("https://example.com/\x00", "control"),
        ("https://example.com/\x7f", "control"),
        ("https://example.com/\x85", "whitespace"),
        ("https://example.com/\x9b", "control"),
        ("https://example.com\\@evil.com/", "backslash"),
        ("https:///mcp", "host"),
        ("https://./mcp", "host"),
        ("https://example.com:99999/", "port"),
        ("https://example.com:abc/", "port"),
        ("https://example.com:0/", "port"),
        ("https://-bad-.example.com/", "hostname"),
        ("https://exa$mple.com/", "hostname"),
        ("https://" + "a" * 64 + ".com/", "hostname"),
        ("http://[::1/", "parsed"),
        ("http://2130706433/", "non-standard"),
        ("http://0x7f000001/", "non-standard"),
        ("http://0x7f.0x1/", "non-standard"),
        ("http://0177.0.0.1/", "non-standard"),
        ("http://127.1/", "non-standard"),
    ],
)
def test_rejects_bad_urls(raw: str, message: str) -> None:
    with pytest.raises(TargetError, match=message):
        parse_target(raw)


def test_rejects_too_long() -> None:
    with pytest.raises(TargetError, match="longer"):
        parse_target("https://example.com/" + "a" * MAX_URL_LENGTH)


def test_error_never_echoes_password() -> None:
    with pytest.raises(TargetError) as info:
        parse_target("https://bob:s3cr3t-pw@example.com/mcp")
    assert "s3cr3t" not in str(info.value)


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "LOCALHOST",
        "api.localhost",
        "127.0.0.1",
        "127.8.9.1",
        "::1",
        "::ffff:127.0.0.1",
    ],
)
def test_loopback_hosts(host: str) -> None:
    assert is_loopback_host(host)


@pytest.mark.parametrize("host", ["example.com", "10.0.0.1", "169.254.169.254", "::ffff:8.8.8.8"])
def test_non_loopback_hosts(host: str) -> None:
    assert not is_loopback_host(host)


def test_loopback_flag_on_target() -> None:
    assert parse_target("http://localhost:8000/mcp").is_loopback
    assert parse_target("http://[::1]/").is_loopback


@pytest.mark.parametrize(
    ("raw", "host"),
    [
        ("IdP.Corp.Example.", "idp.corp.example"),
        ("10.0.0.5", "10.0.0.5"),
        ("[fd00::1]", "fd00::1"),
        ("FD00:0::1", "fd00::1"),
    ],
)
def test_parse_host(raw: str, host: str) -> None:
    assert parse_host(raw) == host


@pytest.mark.parametrize(
    "raw", ["", "https://a.example", "a.example:443", "a.example/x", "u@a.example", "a b", "127.1"]
)
def test_parse_host_rejects(raw: str) -> None:
    with pytest.raises(TargetError):
        parse_host(raw)
