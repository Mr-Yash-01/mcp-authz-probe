from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
from typing import Any, ClassVar

from mcp_authz_probe.checks.base import Check
from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.models import Finding, Severity, Status
from mcp_authz_probe.redact import Secret
from mcp_authz_probe.runner import (
    EXIT_FINDINGS,
    EXIT_INCOMPLETE,
    EXIT_OK,
    MAX_FINDINGS_PER_CHECK,
    run_check,
    run_scan,
)
from tests.conftest import (
    ActiveCheck,
    CrashingCheck,
    FailingCheck,
    LowFailingCheck,
    PassingCheck,
)


def _returning(value: Any) -> type[Check]:
    class Returning(Check):
        id: ClassVar[str] = "RED-001"
        title: ClassVar[str] = "Returns a fixed value"
        severity: ClassVar[Severity] = Severity.MEDIUM
        spec_refs: ClassVar[tuple[str, ...]] = ("x",)
        remediation: ClassVar[str] = "x"

        def run(self, ctx: ScanContext) -> Sequence[Finding]:
            return value  # type: ignore[no-any-return]

    return Returning


def test_empty_scan_is_clean(ctx: ScanContext) -> None:
    result = run_scan(ctx, [])
    assert result.findings == ()
    assert result.exit_code == EXIT_OK


def test_passing_scan(ctx: ScanContext) -> None:
    result = run_scan(ctx, [PassingCheck])
    assert result.exit_code == EXIT_OK
    assert result.counts()[Status.PASS] == 1


def test_high_failure_gives_exit_1(ctx: ScanContext) -> None:
    result = run_scan(ctx, [PassingCheck, FailingCheck])
    assert result.exit_code == EXIT_FINDINGS
    assert [f.check_id for f in result.serious_findings] == ["PRM-002"]


def test_low_failure_below_threshold_is_clean(ctx: ScanContext) -> None:
    assert run_scan(ctx, [LowFailingCheck]).exit_code == EXIT_OK


def test_fail_on_threshold_lowered(ctx: ScanContext) -> None:
    low_ctx = replace(ctx, fail_on=Severity.LOW)
    assert run_scan(low_ctx, [LowFailingCheck]).exit_code == EXIT_FINDINGS


def test_crash_becomes_error_and_scan_continues(ctx: ScanContext) -> None:
    result = run_scan(ctx, [CrashingCheck, PassingCheck])
    assert [f.status for f in result.findings] == [Status.ERROR, Status.PASS]
    assert result.exit_code == EXIT_INCOMPLETE
    detail = result.findings[0].detail
    assert "RuntimeError" in detail
    assert "\x1b" not in detail


def test_finding_outranks_error(ctx: ScanContext) -> None:
    assert run_scan(ctx, [CrashingCheck, FailingCheck]).exit_code == EXIT_FINDINGS


def test_active_check_skipped_without_flag(ctx: ScanContext) -> None:
    (f,) = run_check(ctx, ActiveCheck)
    assert f.status is Status.SKIPPED
    assert "--active" in f.detail


def test_active_check_runs_with_flag(ctx: ScanContext) -> None:
    (f,) = run_check(replace(ctx, active=True), ActiveCheck)
    assert f.status is Status.PASS


def test_no_findings_is_error(ctx: ScanContext) -> None:
    (f,) = run_check(ctx, _returning([]))
    assert f.status is Status.ERROR
    assert "no findings" in f.detail


def test_non_finding_is_error(ctx: ScanContext) -> None:
    (f,) = run_check(ctx, _returning(["not a finding"]))
    assert f.status is Status.ERROR


def test_wrong_check_id_is_error(ctx: ScanContext) -> None:
    other = FailingCheck().failed("x")
    (f,) = run_check(ctx, _returning([other]))
    assert f.status is Status.ERROR
    assert "another check id" in f.detail


def test_too_many_findings_is_error(ctx: ScanContext) -> None:
    cls = _returning([])
    many = [cls().passed("ok")] * (MAX_FINDINGS_PER_CHECK + 1)
    (f,) = run_check(ctx, _returning(many))
    assert f.status is Status.ERROR


def test_result_keeps_target_and_threshold(ctx: ScanContext) -> None:
    result = run_scan(ctx, [PassingCheck])
    assert result.target is ctx.target
    assert result.fail_on is Severity.HIGH
    assert result.errors == ()


def test_findings_are_redacted_even_when_shortened(ctx: ScanContext) -> None:
    token = "opaque-token-value-123"  # noqa: S105 - test value

    class Leaky(Check):
        id: ClassVar[str] = "TOK-001"
        title: ClassVar[str] = "Quotes the server"
        severity: ClassVar[Severity] = Severity.HIGH
        spec_refs: ClassVar[tuple[str, ...]] = ("OAuth 2.1",)
        remediation: ClassVar[str] = "Do not echo tokens."

        def run(self, ctx: ScanContext) -> Sequence[Finding]:
            cut = "x" * 1990 + token
            return [self.failed(f"server echoed {token}", evidence=[token, cut])]

    class LeakyCrash(Leaky):
        def run(self, ctx: ScanContext) -> Sequence[Finding]:
            raise RuntimeError(f"bad token {token}")

    ctx.http.redactor.add(Secret(token))
    for check in (Leaky, LeakyCrash):
        dumped = run_check(ctx, check)[0].model_dump_json()
        assert token[:9] not in dumped
        assert "sha256:" in dumped
