"""Authorization server discovery and ASM-001 against scripted servers on loopback."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import pytest

from mcp_authz_probe.as_metadata import (
    MAX_AUTH_SERVERS,
    IssuerMatch,
    as_well_known_urls,
    compare_issuer,
    insecure_url,
    parse_issuer,
    unsafe_endpoints,
)
from mcp_authz_probe.checks import REGISTRY
from mcp_authz_probe.checks.asm import IssuerMatches
from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.models import Finding, Severity, Status
from mcp_authz_probe.runner import run_check
from mcp_authz_probe.target import parse_target
from tests.fakeserver import FakeServer, Reply, running

PRM = "/.well-known/oauth-protected-resource/mcp"
OAUTH = "/.well-known/oauth-authorization-server"
OIDC = "/.well-known/openid-configuration"


@pytest.fixture
def fake() -> Iterator[FakeServer]:
    with running() as server:
        yield server


def advertise(fake: FakeServer, *servers: str) -> ScanContext:
    fake.on("POST", "/mcp", Reply(401))
    document = {"resource": fake.url(), "authorization_servers": list(servers)}
    fake.on("GET", PRM, Reply.json(document))
    return ScanContext(target=parse_target(fake.url()), timeout_s=5)


def asm001(ctx: ScanContext) -> list[Finding]:
    return run_check(ctx, IssuerMatches)


def metadata(fake: FakeServer, issuer: str, **extra: Any) -> Reply:
    return Reply.json({"issuer": issuer, "token_endpoint": fake.url("/token"), **extra})


def as_paths(fake: FakeServer) -> list[str]:
    return [s.path for s in fake.seen if s.path not in ("/mcp", PRM)]


def test_registered_and_passive() -> None:
    assert "ASM-001" in REGISTRY
    assert not IssuerMatches.active


# --- URL order and comparison (pure functions) --------------------------------


@pytest.mark.parametrize(
    ("issuer", "expected"),
    [
        ("https://a.example", [OAUTH, OIDC]),
        ("https://a.example/", [OAUTH, OIDC]),
        ("https://a.example/t1", [OAUTH + "/t1", OIDC + "/t1", "/t1" + OIDC]),
        ("https://a.example/t1/", [OAUTH + "/t1", OIDC + "/t1", "/t1" + OIDC]),
    ],
)
def test_well_known_order(issuer: str, expected: list[str]) -> None:
    urls = as_well_known_urls(parse_target(issuer))
    assert list(urls) == ["https://a.example" + path for path in expected]


@pytest.mark.parametrize(
    ("published", "expected"),
    [
        ("https://a.example/t", IssuerMatch.EXACT),
        ("https://a.example/t/", IssuerMatch.EQUIVALENT),
        ("HTTPS://A.example:443/t", IssuerMatch.EQUIVALENT),
        ("https://a.example/{tenantid}/v2.0", IssuerMatch.TEMPLATE),
        ("https://a.example/other", IssuerMatch.MISMATCH),
        ("https://a.example/t?x=1", IssuerMatch.MISMATCH),
        ("http://a.example/t", IssuerMatch.MISMATCH),
        ("https://b.example/t", IssuerMatch.MISMATCH),
        ("not a url", IssuerMatch.MISMATCH),
    ],
)
def test_compare_issuer(published: str, expected: IssuerMatch) -> None:
    assert compare_issuer(published, parse_issuer("https://a.example/t")) is expected


@pytest.mark.parametrize(
    ("target", "url", "safe"),
    [
        ("https://mcp.example/mcp", "https://other.example/token", True),
        ("https://mcp.example/mcp", "http://other.example/token", False),
        ("https://mcp.example/mcp", "http://127.0.0.1/token", False),
        ("http://127.0.0.1/mcp", "http://127.0.0.1:9/token", True),
        ("http://127.0.0.1/mcp", "http://other.example/token", False),
        ("https://mcp.example/mcp", "javascript:alert(1)", False),
        ("https://mcp.example/mcp", 7, False),
    ],
)
def test_insecure_url(target: str, url: object, safe: bool) -> None:
    assert (insecure_url(url, parse_target(target)) is None) is safe


def test_unsafe_endpoints_names_the_field_and_scheme() -> None:
    document = {
        "issuer": "http://ignored.example",
        "authorization_endpoint": "javascript:alert(1)",
        "token_endpoint": "https://a.example/token",
        "jwks_uri": "http://a.example/jwks",
        "x_endpoint": "https://[bad",
    }
    found = unsafe_endpoints(document, parse_target("https://mcp.example/mcp"))
    assert [line.split(":")[0] for line in found] == [
        "authorization_endpoint",
        "jwks_uri",
        "x_endpoint",
    ]
    assert "javascript: URL" in found[0]


# --- ASM-001 ------------------------------------------------------------------


def test_passes_on_exact_issuer(fake: FakeServer) -> None:
    issuer = fake.url("/t1")
    ctx = advertise(fake, issuer)
    fake.on("GET", OAUTH + "/t1", metadata(fake, issuer))
    [finding] = asm001(ctx)
    assert finding.status is Status.PASS
    assert as_paths(fake) == [OAUTH + "/t1"]


def test_falls_back_to_the_appended_openid_url(fake: FakeServer) -> None:
    issuer = fake.url("/t1")
    ctx = advertise(fake, issuer)
    fake.on("GET", OAUTH + "/t1", Reply(200, body=b"<html>catch-all page</html>"))
    fake.on("GET", OIDC + "/t1", Reply.json(["not an object"]))
    fake.on("GET", "/t1" + OIDC, metadata(fake, issuer))
    [finding] = asm001(ctx)
    assert finding.status is Status.PASS
    assert as_paths(fake) == [OAUTH + "/t1", OIDC + "/t1", "/t1" + OIDC]


def test_trailing_slash_issuer_is_compared_as_published(fake: FakeServer) -> None:
    issuer = fake.url("/")  # Auth0 issuers end in a slash
    ctx = advertise(fake, issuer)
    fake.on("GET", OAUTH, metadata(fake, issuer))
    assert asm001(ctx)[0].status is Status.PASS


@pytest.mark.parametrize(
    ("published", "severity", "words"),
    [
        ("https://honest.example", Severity.HIGH, "mix-up"),
        ("SLASH", Severity.MEDIUM, "trailing slash"),
        ("https://login.example/{tenantid}/v2.0", Severity.MEDIUM, "placeholder"),
    ],
)
def test_wrong_issuer(fake: FakeServer, published: str, severity: Severity, words: str) -> None:
    ctx = advertise(fake, fake.url("/t1"))
    issuer = fake.url("/t1/") if published == "SLASH" else published
    fake.on("GET", OAUTH + "/t1", metadata(fake, issuer))
    [finding] = asm001(ctx)
    assert (finding.status, finding.severity) == (Status.FAIL, severity)
    assert words in finding.detail
    # A client must not move on to another URL after a wrong issuer, so neither do we.
    assert as_paths(fake) == [OAUTH + "/t1"]


@pytest.mark.parametrize("document", [{}, {"issuer": ""}, {"issuer": 5}])
def test_missing_issuer_is_high(fake: FakeServer, document: dict[str, object]) -> None:
    ctx = advertise(fake, fake.url(""))
    fake.on("GET", OAUTH, Reply.json(document))
    [finding] = asm001(ctx)
    assert (finding.status, finding.severity) == (Status.FAIL, Severity.HIGH)
    assert "no 'issuer'" in finding.detail


def test_script_endpoint_is_high_even_with_a_correct_issuer(fake: FakeServer) -> None:
    issuer = fake.url("")
    ctx = advertise(fake, issuer)
    fake.on("GET", OAUTH, metadata(fake, issuer, authorization_endpoint="javascript:alert(1)"))
    [finding] = asm001(ctx)
    assert (finding.status, finding.severity) == (Status.FAIL, Severity.HIGH)
    assert any("authorization_endpoint" in line for line in finding.evidence)
    assert "authorization_endpoint: javascript: URL" in finding.detail


def test_no_metadata_is_medium(fake: FakeServer) -> None:
    [finding] = asm001(advertise(fake, fake.url("/t1")))
    assert (finding.status, finding.severity) == (Status.FAIL, Severity.MEDIUM)
    assert len(as_paths(fake)) == 3


def test_server_error_is_inconclusive(fake: FakeServer) -> None:
    ctx = advertise(fake, fake.url(""))
    fake.on("GET", OAUTH, Reply(503))
    assert asm001(ctx)[0].status is Status.ERROR


def test_unreachable_server_is_an_error(fake: FakeServer) -> None:
    with running() as gone:
        issuer = gone.url("")
    [finding] = asm001(advertise(fake, issuer))
    assert finding.status is Status.ERROR
    assert "could not fetch" in finding.detail


def test_internal_address_is_high(fake: FakeServer) -> None:
    [finding] = asm001(advertise(fake, "http://169.254.169.254"))
    assert (finding.status, finding.severity) == (Status.FAIL, Severity.HIGH)
    assert "SSRF" in finding.detail


def test_redirect_to_an_internal_address_is_high(fake: FakeServer) -> None:
    ctx = advertise(fake, fake.url(""))
    fake.on("GET", OAUTH, Reply(302, (("Location", "http://169.254.169.254/x"),)))
    assert "SSRF" in asm001(ctx)[0].detail


def test_redirect_is_shown_in_the_evidence(fake: FakeServer) -> None:
    issuer = fake.url("")
    ctx = advertise(fake, issuer)
    fake.on("GET", OAUTH, Reply(302, (("Location", "/moved"),)))
    fake.on("GET", "/moved", metadata(fake, issuer))
    [finding] = asm001(ctx)
    assert finding.status is Status.PASS
    assert any("redirected to" in line for line in finding.evidence)


@pytest.mark.parametrize("servers", [(), ("nonsense",)])
def test_nothing_to_check_is_an_error(fake: FakeServer, servers: tuple[str, ...]) -> None:
    [finding] = asm001(advertise(fake, *servers))
    assert finding.status is Status.ERROR
    assert "PRM-003" in finding.detail


def test_each_server_is_checked_once_and_the_rest_are_reported(fake: FakeServer) -> None:
    issuers = [fake.url(f"/t{i}") for i in range(MAX_AUTH_SERVERS + 2)]
    ctx = advertise(fake, issuers[0], *issuers)  # the first one is listed twice
    for i, issuer in enumerate(issuers):
        fake.on("GET", f"{OAUTH}/t{i}", metadata(fake, issuer))
    *checked, last = asm001(ctx)
    assert [f.status for f in checked] == [Status.PASS] * MAX_AUTH_SERVERS
    assert last.status is Status.ERROR
    assert last.detail.startswith("2 more")
    assert len(as_paths(fake)) == MAX_AUTH_SERVERS
    asm001(ctx)
    assert len(as_paths(fake)) == MAX_AUTH_SERVERS  # cached


def test_no_token_is_sent_to_the_authorization_server(fake: FakeServer) -> None:
    ctx = advertise(fake, fake.url(""))
    asm001(ctx)
    assert all("authorization" not in s.headers for s in fake.seen)


def test_hostile_text_is_cleaned(fake: FakeServer) -> None:
    ctx = advertise(fake, fake.url(""))
    fake.on("GET", OAUTH, metadata(fake, "https://x/\x1b[31mred\u202e"))
    [finding] = asm001(ctx)
    text = finding.detail + "".join(finding.evidence)
    assert "\x1b" not in text
    assert "\u202e" not in text
