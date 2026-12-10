from __future__ import annotations

from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.models import Severity, Status
from tests.conftest import FailingCheck, PassingCheck


def test_passed_helper(ctx: ScanContext) -> None:
    (f,) = PassingCheck().run(ctx)
    assert f.status is Status.PASS
    assert f.severity is Severity.INFO
    assert f.check_id == "PRM-001"
    assert f.spec_refs == ("RFC 9728 s5.1",)
    assert f.evidence == ("https://mcp.example.com/mcp",)


def test_failed_uses_check_severity_by_default() -> None:
    f = FailingCheck().failed("x")
    assert f.status is Status.FAIL
    assert f.severity is Severity.HIGH
    assert f.remediation == "Bind tokens to the resource."


def test_failed_severity_override() -> None:
    assert FailingCheck().failed("x", severity=Severity.LOW).severity is Severity.LOW


def test_skipped_and_errored() -> None:
    check = FailingCheck()
    assert check.skipped("why").status is Status.SKIPPED
    errored = check.errored("broke")
    assert errored.status is Status.ERROR
    assert errored.severity is Severity.HIGH


def test_helpers_sanitise_server_text() -> None:
    f = FailingCheck().failed("hdr \x1b[2Jvalue\u202e", evidence=["\x1b]0;t\x07ev"])
    assert f.detail == "hdr value?"
    assert f.evidence == ("ev",)


def test_evidence_capped_at_twenty() -> None:
    f = FailingCheck().failed("many", evidence=[str(i) for i in range(30)])
    assert len(f.evidence) == 20
