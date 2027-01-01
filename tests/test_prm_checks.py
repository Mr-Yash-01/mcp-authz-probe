"""PRM-001 to PRM-004 against scripted servers on loopback."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest
from typer.testing import CliRunner

from mcp_authz_probe import cli
from mcp_authz_probe.checks import REGISTRY
from mcp_authz_probe.checks.prm import (
    AuthorizationServersListed,
    MetadataResourceMatches,
    ScopesAreNarrow,
    UnauthenticatedChallenge,
)
from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.models import Finding, Severity, Status
from mcp_authz_probe.runner import EXIT_FINDINGS, EXIT_OK, run_check
from mcp_authz_probe.target import parse_target
from tests.fakeserver import FakeServer, Reply, running

WK = "/.well-known/oauth-protected-resource"


@pytest.fixture
def fake() -> Iterator[FakeServer]:
    with running() as server:
        yield server


def ctx_for(fake: FakeServer) -> ScanContext:
    return ScanContext(target=parse_target(fake.url()), timeout_s=5)


def www(value: str, status: int = 401) -> Reply:
    return Reply(status, (("WWW-Authenticate", value),))


def good_server(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", www(f'Bearer resource_metadata="{fake.url("/meta")}", scope="a"'))
    document = {
        "resource": fake.url(),
        "authorization_servers": [fake.url("/as")],
        "scopes_supported": ["a"],
    }
    fake.on("GET", "/meta", Reply.json(document))


def prm001(fake: FakeServer) -> list[Finding]:
    return run_check(ctx_for(fake), UnauthenticatedChallenge)


def prm002(fake: FakeServer) -> list[Finding]:
    return run_check(ctx_for(fake), MetadataResourceMatches)


def failures(findings: list[Finding]) -> list[tuple[Severity, str]]:
    return [(f.severity, f.detail) for f in findings if f.status is Status.FAIL]


def test_checks_are_registered() -> None:
    assert "PRM-001" in REGISTRY
    assert "PRM-002" in REGISTRY
    assert not UnauthenticatedChallenge.active
    assert not MetadataResourceMatches.active


# --- PRM-001 ----------------------------------------------------------------


def test_prm001_passes_on_a_complete_challenge(fake: FakeServer) -> None:
    good_server(fake)
    [finding] = prm001(fake)
    assert finding.status is Status.PASS
    assert any("WWW-Authenticate: Bearer" in e for e in finding.evidence)


@pytest.mark.parametrize(
    ("reply", "severity", "words"),
    [
        (Reply.json({"result": {}}), Severity.HIGH, "HTTP 200"),
        (Reply(302, (("Location", "https://idp.example/login"),)), Severity.MEDIUM, "redirect"),
        (Reply(403), Severity.MEDIUM, "403"),
    ],
)
def test_prm001_wrong_status(
    fake: FakeServer, reply: Reply, severity: Severity, words: str
) -> None:
    fake.on("POST", "/mcp", reply)
    [(got, detail)] = failures(prm001(fake))
    assert got is severity
    assert words in detail


def test_prm001_open_modern_server_is_high(fake: FakeServer) -> None:
    # A 2026-07-28 server rejects the old initialize handshake. Sending only
    # initialize would report "error" here and miss a server open to everyone.
    fake.on_rpc("/mcp", "server/discover", Reply.json({"result": {}}))
    fake.on_rpc("/mcp", "initialize", Reply(400))
    [(severity, detail)] = failures(prm001(fake))
    assert severity is Severity.HIGH
    assert "server/discover" in detail


def test_prm001_open_legacy_server_is_high(fake: FakeServer) -> None:
    fake.on_rpc("/mcp", "server/discover", Reply(400))
    fake.on_rpc("/mcp", "initialize", Reply.json({"result": {}}))
    [finding] = prm001(fake)
    assert (finding.status, finding.severity) == (Status.FAIL, Severity.HIGH)
    assert "initialize" in finding.detail
    assert any("server/discover" in e and "HTTP 400" in e for e in finding.evidence)


def test_prm001_redirect_evidence_shows_location(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(302, (("Location", "https://idp.example/login"),)))
    [finding] = prm001(fake)
    assert "Location: https://idp.example/login" in finding.evidence


def test_prm001_unexpected_status_is_an_error(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(500))
    [finding] = prm001(fake)
    assert finding.status is Status.ERROR
    assert "HTTP 500" in finding.detail


def test_prm001_unreachable_is_an_error() -> None:
    with running() as fake:
        ctx = ctx_for(fake)
    [finding] = run_check(ctx, UnauthenticatedChallenge)
    assert finding.status is Status.ERROR
    assert "could not reach" in finding.detail


def test_prm001_401_without_bearer(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", www('Basic realm="x"'))
    [(severity, detail)] = failures(prm001(fake))
    assert severity is Severity.MEDIUM
    assert "without a Bearer challenge" in detail


def test_prm001_401_without_any_header(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(401))
    [(severity, _)] = failures(prm001(fake))
    assert severity is Severity.MEDIUM


def test_prm001_missing_resource_metadata_and_scope(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", www('Bearer realm="mcp"'))
    found = failures(prm001(fake))
    assert [s for s, _ in found] == [Severity.LOW, Severity.LOW]
    assert "no resource_metadata" in found[0][1]
    assert "no scope" in found[1][1]


def test_prm001_malformed_header(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", www('Bearer scope="a", resource_metadata="https://x/'))
    found = failures(prm001(fake))
    assert any("could not be fully parsed" in d for _, d in found)


def test_prm001_duplicate_params(fake: FakeServer) -> None:
    fake.on(
        "POST",
        "/mcp",
        www('Bearer resource_metadata="https://a/", resource_metadata="https://b/", scope="s"'),
    )
    [(severity, detail)] = failures(prm001(fake))
    assert severity is Severity.MEDIUM
    assert "repeated: resource_metadata" in detail


def test_prm001_invalid_resource_metadata_url(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", www('Bearer resource_metadata="/relative", scope="s"'))
    [(severity, detail)] = failures(prm001(fake))
    assert severity is Severity.MEDIUM
    assert "not a usable" in detail


def test_prm001_http_metadata_from_https_server() -> None:
    # Only the decision logic is under test, so the network call is replaced.
    from mcp_authz_probe.challenge import parse_challenges
    from mcp_authz_probe.discovery import UnauthProbe
    from mcp_authz_probe.safehttp import Response

    ctx = ScanContext(target=parse_target("https://mcp.example.com/mcp"))
    header = 'Bearer resource_metadata="http://mcp.example.com/meta", scope="s"'
    response = Response(ctx.target.url, 401, (("www-authenticate", header),), b"")
    ctx.cached("unauth-probe", lambda: UnauthProbe(response, None, parse_challenges([header])))
    [finding] = run_check(ctx, UnauthenticatedChallenge)
    assert finding.status is Status.FAIL
    assert "plain http" in finding.detail


def test_prm001_hostile_header_is_sanitised(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", www('Bearer scope="\x9b31mevil", resource_metadata="https://x/"'))
    [finding] = prm001(fake)
    assert finding.status is Status.PASS
    assert all("\x9b" not in e for e in finding.evidence)


# --- PRM-002 ----------------------------------------------------------------


def test_prm002_passes_when_resource_is_identical(fake: FakeServer) -> None:
    good_server(fake)
    [finding] = prm002(fake)
    assert finding.status is Status.PASS
    assert f"resource: {fake.url()}" in finding.evidence


def test_prm002_shares_requests_with_prm001(fake: FakeServer) -> None:
    good_server(fake)
    ctx = ctx_for(fake)
    run_check(ctx, UnauthenticatedChallenge)
    run_check(ctx, MetadataResourceMatches)
    assert [s.path for s in fake.seen] == ["/mcp", "/meta"]


@pytest.mark.parametrize(
    ("resource_path", "severity", "words"),
    [
        ("/mcp/", Severity.MEDIUM, "trailing slash"),
        ("/other", Severity.HIGH, "different resource"),
    ],
)
def test_prm002_mismatches(
    fake: FakeServer, resource_path: str, severity: Severity, words: str
) -> None:
    fake.on("POST", "/mcp", www(f'Bearer resource_metadata="{fake.url("/meta")}"'))
    fake.on("GET", "/meta", Reply.json({"resource": fake.url(resource_path)}))
    [(got, detail)] = failures(prm002(fake))
    assert got is severity
    assert words in detail


def test_prm002_other_server_is_high_and_cites_the_cve(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(401))
    fake.on("GET", WK + "/mcp", Reply.json({"resource": "https://attacker.example/mcp"}))
    [(severity, detail)] = failures(prm002(fake))
    assert severity is Severity.HIGH
    assert "CVE-2026-63127" in detail


def test_prm002_equivalent_spelling_is_low(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(401))
    fake.on("GET", WK + "/mcp", Reply.json({"resource": fake.url().replace("http", "HTTP", 1)}))
    [(severity, detail)] = failures(prm002(fake))
    assert severity is Severity.LOW
    assert "spelled differently" in detail


@pytest.mark.parametrize("document", [{}, {"resource": ""}, {"resource": 42}])
def test_prm002_missing_resource(fake: FakeServer, document: dict[str, object]) -> None:
    fake.on("POST", "/mcp", Reply(401))
    fake.on("GET", WK + "/mcp", Reply.json(document))
    [(severity, detail)] = failures(prm002(fake))
    assert severity is Severity.HIGH
    assert "no 'resource'" in detail


def test_prm002_no_metadata_anywhere(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(401))
    [(severity, detail)] = failures(prm002(fake))
    assert severity is Severity.HIGH
    assert "no metadata document" in detail


def test_prm002_ssrf_metadata_url(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", www('Bearer resource_metadata="http://169.254.169.254/meta"'))
    [(severity, detail)] = failures(prm002(fake))
    assert severity is Severity.HIGH
    assert "SSRF" in detail


# --- PRM-003 and PRM-004 ------------------------------------------------------


def serve(fake: FakeServer, scope: str = "", **document: Any) -> ScanContext:
    fake.on("POST", "/mcp", www(f'Bearer scope="{scope}"' if scope else "Bearer"))
    fake.on("GET", WK + "/mcp", Reply.json({"resource": fake.url(), **document}))
    return ctx_for(fake)


def prm003(fake: FakeServer, **document: Any) -> list[Finding]:
    return run_check(serve(fake, **document), AuthorizationServersListed)


def prm004(fake: FakeServer, scope: str = "", **document: Any) -> list[Finding]:
    return run_check(serve(fake, scope, **document), ScopesAreNarrow)


def test_prm003_passes(fake: FakeServer) -> None:
    servers = ["https://auth.example.com", fake.url("/as")]  # loopback http is fine in a lab
    [finding] = prm003(fake, authorization_servers=servers)
    assert finding.status is Status.PASS
    assert "authorization server: https://auth.example.com" in finding.evidence


@pytest.mark.parametrize(
    ("document", "word"),
    [
        ({}, "missing"),
        ({"authorization_servers": []}, "empty"),
        ({"authorization_servers": "https://auth.example.com"}, "not an array"),
        ({"authorization_servers": {}}, "not an array"),
    ],
)
def test_prm003_nothing_listed(fake: FakeServer, document: dict[str, Any], word: str) -> None:
    [(severity, detail)] = failures(prm003(fake, **document))
    assert severity is Severity.MEDIUM
    assert f"authorization_servers is {word}" in detail


def test_prm003_plain_http_is_high(fake: FakeServer) -> None:
    servers = ["https://ok.example", "http://auth.example.com"]
    [(severity, detail)] = failures(prm003(fake, authorization_servers=servers))
    assert severity is Severity.HIGH
    assert "http://auth.example.com" in detail
    assert "ok.example" not in detail


@pytest.mark.parametrize(
    "entry", [42, None, "", "auth.example.com", "https://a.example/?t=1", "https://a.example/#x"]
)
def test_prm003_invalid_entry(fake: FakeServer, entry: object) -> None:
    [(severity, detail)] = failures(prm003(fake, authorization_servers=[entry]))
    assert severity is Severity.MEDIUM
    assert "not a valid issuer identifier" in detail


def test_prm003_loopback_http_is_not_excused_for_a_remote_target() -> None:
    from mcp_authz_probe.discovery import PrmDiscovery

    ctx = ScanContext(target=parse_target("https://mcp.example.com/mcp"))
    document = {"authorization_servers": ["http://127.0.0.1:9000"]}
    ctx.cached("prm-discovery", lambda: PrmDiscovery((), document=document))
    [(severity, _)] = failures(run_check(ctx, AuthorizationServersListed))
    assert severity is Severity.HIGH


@pytest.mark.parametrize("check", [AuthorizationServersListed, ScopesAreNarrow])
def test_no_document_is_an_error_not_a_pass(
    fake: FakeServer, check: type[AuthorizationServersListed | ScopesAreNarrow]
) -> None:
    fake.on("POST", "/mcp", Reply(401))
    [finding] = run_check(ctx_for(fake), check)
    assert finding.status is Status.ERROR
    assert "PRM-002" in finding.detail


@pytest.mark.parametrize("scope", ["tools:read", "admin:read", "all-hands:read", "https://x/y.z"])
def test_prm004_narrow_scopes_pass(fake: FakeServer, scope: str) -> None:
    [finding] = prm004(fake, scope, scopes_supported=[scope])
    assert finding.status is Status.PASS


@pytest.mark.parametrize("scope", ["*", "files:*", "all", "Full-Access", "admin"])
def test_prm004_broad_scope(fake: FakeServer, scope: str) -> None:
    [(severity, detail)] = failures(prm004(fake, scopes_supported=["tools:read", scope]))
    assert severity is Severity.MEDIUM
    assert repr(scope) in detail
    assert "tools:read" not in detail


def test_prm004_looks_at_the_challenge_too(fake: FakeServer) -> None:
    found = failures(prm004(fake, "db:* offline_access", scopes_supported=["tools:read"]))
    assert [s for s, _ in found] == [Severity.MEDIUM, Severity.LOW]


def test_prm004_offline_access_is_low(fake: FakeServer) -> None:
    found = failures(prm004(fake, scopes_supported=["tools:read", "offline_access"]))
    [(severity, detail)] = found
    assert severity is Severity.LOW
    assert "offline_access" in detail


def test_prm004_not_published_is_low(fake: FakeServer) -> None:
    [(severity, detail)] = failures(prm004(fake))
    assert severity is Severity.LOW
    assert "not published" in detail


@pytest.mark.parametrize("value", ["tools:read", [1], {"a": 1}])
def test_prm004_wrong_type(fake: FakeServer, value: object) -> None:
    [(severity, detail)] = failures(prm004(fake, scopes_supported=value))
    assert severity is Severity.MEDIUM
    assert "not an array of strings" in detail


@pytest.mark.parametrize("scope", ["a b", "", 'a"b', "a\\b", "caf\u00e9"])
def test_prm004_malformed_scope(fake: FakeServer, scope: str) -> None:
    [(severity, detail)] = failures(prm004(fake, scopes_supported=[scope]))
    assert severity is Severity.LOW
    assert "not a valid scope name" in detail


def test_prm004_long_lists_are_shortened(fake: FakeServer) -> None:
    scopes = [f"s{i}:*" for i in range(500)]
    [(_, detail)] = failures(prm004(fake, scopes_supported=scopes))
    assert "and 495 more" in detail


# --- end to end through the CLI --------------------------------------------


def test_cli_scan_of_a_good_server_exits_zero(fake: FakeServer) -> None:
    good_server(fake)
    result = CliRunner().invoke(cli.app, ["scan", fake.url(), "--only", "PRM", "--timeout", "5"])
    assert result.exit_code == EXIT_OK, result.stdout
    assert "PASS  PRM-001" in result.stdout
    assert "PASS  PRM-002" in result.stdout
    assert "PASS  PRM-003" in result.stdout
    assert "PASS  PRM-004" in result.stdout


def test_cli_scan_of_a_bad_server_exits_one(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(401))
    fake.on("GET", WK + "/mcp", Reply.json({"resource": "https://attacker.example/mcp"}))
    result = CliRunner().invoke(cli.app, ["scan", fake.url(), "--only", "PRM-002"])
    assert result.exit_code == EXIT_FINDINGS
    assert "FAIL  PRM-002 [high]" in result.stdout
