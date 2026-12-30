"""PRM discovery: well-known URLs, resource comparison and the fetch order."""

from __future__ import annotations

import json
from collections.abc import Iterator

import pytest

from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.discovery import (
    LEGACY_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION,
    PrmSource,
    ResourceMatch,
    compare_resource,
    discover_prm,
    prm_well_known_urls,
    probe_unauthenticated,
)
from mcp_authz_probe.target import parse_target
from tests.fakeserver import FakeServer, Reply, running

WK = "/.well-known/oauth-protected-resource"


@pytest.fixture
def fake() -> Iterator[FakeServer]:
    with running() as server:
        yield server


def ctx_for(fake: FakeServer, path: str = "/mcp") -> ScanContext:
    return ScanContext(target=parse_target(fake.url(path)), timeout_s=5)


def challenge(metadata_url: str | None = None) -> Reply:
    value = f'Bearer resource_metadata="{metadata_url}"' if metadata_url else "Bearer"
    return Reply(401, (("WWW-Authenticate", value),))


# --- well-known URLs (RFC 9728 s3.1) ----------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        (
            "https://mcp.example.com/mcp",
            [
                ("https://mcp.example.com/.well-known/oauth-protected-resource/mcp", "path"),
                ("https://mcp.example.com/.well-known/oauth-protected-resource", "root"),
            ],
        ),
        (
            "https://mcp.example.com/",
            [("https://mcp.example.com/.well-known/oauth-protected-resource", "root")],
        ),
        (
            "http://127.0.0.1:8080/a/b?tenant=1",
            [
                ("http://127.0.0.1:8080/.well-known/oauth-protected-resource/a/b?tenant=1", "path"),
                ("http://127.0.0.1:8080/.well-known/oauth-protected-resource", "root"),
            ],
        ),
    ],
)
def test_well_known_urls(url: str, expected: list[tuple[str, str]]) -> None:
    got = prm_well_known_urls(parse_target(url))
    assert [u for u, _ in got] == [u for u, _ in expected]
    kinds = {"path": PrmSource.WELL_KNOWN_PATH, "root": PrmSource.WELL_KNOWN_ROOT}
    assert [s for _, s in got] == [kinds[k] for _, k in expected]


# --- resource comparison (RFC 9728 s3.3) ------------------------------------

TARGET = parse_target("https://mcp.example.com/tenant/mcp")


@pytest.mark.parametrize(
    ("published", "via_header", "expected"),
    [
        ("https://mcp.example.com/tenant/mcp", False, ResourceMatch.EXACT),
        ("HTTPS://MCP.example.com:443/tenant/mcp", False, ResourceMatch.EQUIVALENT),
        ("https://mcp.example.com/tenant/mcp/", False, ResourceMatch.TRAILING_SLASH),
        ("https://mcp.example.com/tenant", True, ResourceMatch.PREFIX_DRAFT),
        ("https://mcp.example.com/", True, ResourceMatch.PREFIX_DRAFT),
        # The draft relaxation applies only to metadata found through the challenge.
        ("https://mcp.example.com/tenant", False, ResourceMatch.MISMATCH),
        # Not a segment boundary: /ten is not a prefix of /tenant/mcp.
        ("https://mcp.example.com/ten", True, ResourceMatch.MISMATCH),
        ("https://mcp.example.com/tenant?x=1", True, ResourceMatch.MISMATCH),
        ("https://mcp.example.com/other/mcp", False, ResourceMatch.MISMATCH),
        ("https://evil.example/tenant/mcp", False, ResourceMatch.MISMATCH),
        ("http://mcp.example.com/tenant/mcp", False, ResourceMatch.MISMATCH),
        ("https://mcp.example.com:8443/tenant/mcp", False, ResourceMatch.MISMATCH),
        ("mcp.example.com/tenant/mcp", False, ResourceMatch.INVALID),
        ("https://user@mcp.example.com/tenant/mcp", False, ResourceMatch.INVALID),
    ],
)
def test_compare_resource(published: str, via_header: bool, expected: ResourceMatch) -> None:
    assert compare_resource(published, TARGET, via_header=via_header) is expected


def test_prefix_needs_https() -> None:
    target = parse_target("http://127.0.0.1:9000/a/mcp")
    assert compare_resource("http://127.0.0.1:9000/a", target, via_header=True) is (
        ResourceMatch.MISMATCH
    )


# --- the unauthenticated probe ---------------------------------------------


def test_probe_sends_server_discover_without_a_token(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", challenge("https://x/"))
    ctx = ctx_for(fake)
    probe = probe_unauthenticated(ctx)
    assert probe.response is not None
    assert probe.response.status == 401
    bearer = probe.challenges.bearer()
    assert bearer is not None
    assert bearer.param("resource_metadata") == "https://x/"
    sent = fake.seen[0]
    assert sent.method == "POST"
    assert "authorization" not in sent.headers
    assert sent.headers["content-type"] == "application/json"
    # Spec 2026-07-28: both headers are required and must match the body.
    message = json.loads(sent.body)
    assert message["method"] == sent.headers["mcp-method"] == "server/discover"
    meta = message["params"]["_meta"]
    assert meta["io.modelcontextprotocol/protocolVersion"] == MCP_PROTOCOL_VERSION
    assert sent.headers["mcp-protocol-version"] == MCP_PROTOCOL_VERSION
    assert "io.modelcontextprotocol/clientCapabilities" in meta
    assert len(fake.seen) == 1


@pytest.mark.parametrize("status", [400, 404, 405])
def test_probe_falls_back_to_legacy_initialize(fake: FakeServer, status: int) -> None:
    fake.on_rpc("/mcp", "server/discover", Reply(status))
    fake.on_rpc("/mcp", "initialize", challenge("https://x/"))
    probe = probe_unauthenticated(ctx_for(fake))
    assert probe.response is not None
    assert probe.response.status == 401
    assert probe.rpc_method == "initialize"
    assert probe.attempts == (("server/discover", status), ("initialize", 401))
    assert probe.challenges.bearer() is not None
    legacy = json.loads(fake.seen[1].body)
    assert legacy["params"]["protocolVersion"] == LEGACY_PROTOCOL_VERSION
    assert all("authorization" not in s.headers for s in fake.seen)


@pytest.mark.parametrize("status", [200, 302, 401, 403, 429, 500])
def test_probe_does_not_fall_back_on_a_clear_answer(fake: FakeServer, status: int) -> None:
    fake.on_rpc("/mcp", "server/discover", Reply(status))
    fake.on_rpc("/mcp", "initialize", Reply(200))
    probe = probe_unauthenticated(ctx_for(fake))
    assert probe.attempts == (("server/discover", status),)
    assert len(fake.seen) == 1


def test_probe_keeps_the_first_answer_if_the_fallback_fails(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(400))
    ctx = ctx_for(fake)
    ctx.http._requests_left = 1
    probe = probe_unauthenticated(ctx)
    assert probe.response is not None
    assert probe.response.status == 400
    assert probe.attempts == (("server/discover", 400),)


def test_probe_is_cached(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", challenge())
    ctx = ctx_for(fake)
    assert probe_unauthenticated(ctx) is probe_unauthenticated(ctx)
    assert len(fake.seen) == 1


def test_probe_reports_connection_failure() -> None:
    with running() as fake:
        ctx = ctx_for(fake)
    probe = probe_unauthenticated(ctx)
    assert probe.response is None
    assert probe.error
    assert probe.challenges.challenges == ()


# --- discovery order --------------------------------------------------------


def test_header_url_is_used_and_well_known_is_not_tried(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", challenge(fake.url("/meta")))
    fake.on("GET", "/meta", Reply.json({"resource": fake.url()}))
    found = discover_prm(ctx_for(fake))
    assert found.source is PrmSource.HEADER
    assert found.document == {"resource": fake.url()}
    assert [s.path for s in fake.seen] == ["/mcp", "/meta"]
    assert all("authorization" not in s.headers for s in fake.seen)


def test_broken_header_url_does_not_fall_back(fake: FakeServer) -> None:
    # Clients MUST use resource_metadata when it is present, so the probe does too.
    fake.on("POST", "/mcp", challenge(fake.url("/missing")))
    fake.on("GET", WK + "/mcp", Reply.json({"resource": fake.url()}))
    found = discover_prm(ctx_for(fake))
    assert found.document is None
    assert found.problem is not None
    assert "HTTP 404" in found.problem
    assert [s.path for s in fake.seen] == ["/mcp", "/missing"]


def test_path_aware_well_known_first(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", challenge())
    fake.on("GET", WK + "/mcp", Reply.json({"resource": fake.url()}))
    fake.on("GET", WK, Reply.json({"resource": "wrong"}))
    found = discover_prm(ctx_for(fake))
    assert found.source is PrmSource.WELL_KNOWN_PATH
    assert found.document == {"resource": fake.url()}


def test_root_well_known_is_the_fallback(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(401))
    fake.on("GET", WK, Reply.json({"resource": fake.url()}))
    found = discover_prm(ctx_for(fake))
    assert found.source is PrmSource.WELL_KNOWN_ROOT
    assert [a.outcome for a in found.attempts] == ["HTTP 404", "HTTP 200"]


def test_redirects_are_followed_and_recorded(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", challenge(fake.url("/old")))
    fake.on("GET", "/old", Reply(301, (("Location", "/new"),)))
    fake.on("GET", "/new", Reply.json({"resource": fake.url()}))
    found = discover_prm(ctx_for(fake))
    assert found.url == fake.url("/new")
    assert "after 1 redirect(s)" in found.attempts[0].outcome


def test_metadata_on_a_forbidden_address_is_refused(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", challenge("http://169.254.169.254/latest/meta-data/"))
    found = discover_prm(ctx_for(fake))
    assert found.blocked
    assert found.document is None
    assert "refused by the probe" in found.attempts[0].outcome
    assert len(fake.seen) == 1


def test_unreachable_metadata_host_is_a_fetch_failure(fake: FakeServer) -> None:
    with running() as gone:
        dead = gone.url("/meta")
    fake.on("POST", "/mcp", challenge(dead))
    found = discover_prm(ctx_for(fake))
    assert not found.blocked
    assert "failed" in found.attempts[0].outcome


@pytest.mark.parametrize(
    ("body", "problem"),
    [
        (b"not json", "not valid JSON"),
        (b'{"resource": "a", "resource": "b"}', "duplicate key"),
        (b'["a"]', "not a JSON object"),
    ],
)
def test_bad_documents(fake: FakeServer, body: bytes, problem: str) -> None:
    fake.on("POST", "/mcp", challenge(fake.url("/meta")))
    fake.on("GET", "/meta", Reply(200, (), body))
    found = discover_prm(ctx_for(fake))
    assert found.document is None
    assert found.problem is not None
    assert problem in found.problem


def test_discovery_is_cached(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", challenge(fake.url("/meta")))
    fake.on("GET", "/meta", Reply.json({"resource": fake.url()}))
    ctx = ctx_for(fake)
    assert discover_prm(ctx) is discover_prm(ctx)
    assert len(fake.seen) == 2
