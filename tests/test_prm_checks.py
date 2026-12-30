"""PRM-001 and PRM-002 against scripted servers on loopback."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from typer.testing import CliRunner

from mcp_authz_probe import cli
from mcp_authz_probe.checks import REGISTRY
from mcp_authz_probe.checks.prm import MetadataResourceMatches, UnauthenticatedChallenge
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
    fake.on("GET", "/meta", Reply.json({"resource": fake.url(), "authorization_servers": []}))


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


# --- end to end through the CLI --------------------------------------------


def test_cli_scan_of_a_good_server_exits_zero(fake: FakeServer) -> None:
    good_server(fake)
    result = CliRunner().invoke(cli.app, ["scan", fake.url(), "--only", "PRM", "--timeout", "5"])
    assert result.exit_code == EXIT_OK, result.stdout
    assert "PASS  PRM-001" in result.stdout
    assert "PASS  PRM-002" in result.stdout


def test_cli_scan_of_a_bad_server_exits_one(fake: FakeServer) -> None:
    fake.on("POST", "/mcp", Reply(401))
    fake.on("GET", WK + "/mcp", Reply.json({"resource": "https://attacker.example/mcp"}))
    result = CliRunner().invoke(cli.app, ["scan", fake.url(), "--only", "PRM-002"])
    assert result.exit_code == EXIT_FINDINGS
    assert "FAIL  PRM-002 [high]" in result.stdout
