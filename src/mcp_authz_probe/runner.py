"""Run checks against a target and turn the results into an exit code."""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from mcp_authz_probe.checks.base import Check
from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.models import (
    MAX_DETAIL,
    MAX_EVIDENCE_ITEM,
    Finding,
    Severity,
    Status,
)
from mcp_authz_probe.target import Target
from mcp_authz_probe.text import safe_text

EXIT_OK: Final = 0
EXIT_FINDINGS: Final = 1
EXIT_USAGE: Final = 2
EXIT_INCOMPLETE: Final = 3

MAX_FINDINGS_PER_CHECK: Final = 50


@dataclass(frozen=True, slots=True)
class ScanResult:
    """All findings from one scan."""

    target: Target
    findings: tuple[Finding, ...]
    fail_on: Severity = Severity.HIGH

    def counts(self) -> Counter[Status]:
        return Counter(f.status for f in self.findings)

    @property
    def serious_findings(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.is_problem and f.severity.at_least(self.fail_on))

    @property
    def errors(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.status is Status.ERROR)

    @property
    def exit_code(self) -> int:
        """0 clean, 1 a failure at or above ``fail_on``, 3 a check could not finish.

        A real finding outranks an incomplete scan: both turn CI red, but the
        finding is the more useful signal.
        """
        if self.serious_findings:
            return EXIT_FINDINGS
        if self.errors:
            return EXIT_INCOMPLETE
        return EXIT_OK


def _error_finding(check_cls: type[Check], detail: str) -> Finding:
    return Finding(
        check_id=check_cls.id,
        title=check_cls.title,
        status=Status.ERROR,
        severity=check_cls.severity,
        detail=safe_text(detail, max_len=1000),
        spec_refs=check_cls.spec_refs,
        remediation=check_cls.remediation,
    )


def _skipped_finding(check_cls: type[Check], reason: str) -> Finding:
    return Finding(
        check_id=check_cls.id,
        title=check_cls.title,
        status=Status.SKIPPED,
        severity=Severity.INFO,
        detail=reason,
        spec_refs=check_cls.spec_refs,
        remediation=check_cls.remediation,
    )


def _output_problem(check_cls: type[Check], produced: list[Finding]) -> str | None:
    """Return why a check's output is unusable, or ``None`` if it is fine."""
    if not produced:
        return "check returned no findings"
    if len(produced) > MAX_FINDINGS_PER_CHECK:
        return f"check returned more than {MAX_FINDINGS_PER_CHECK} findings"
    if not all(isinstance(f, Finding) for f in produced):
        return "check returned a non-Finding value"
    if any(f.check_id != check_cls.id for f in produced):
        return "check returned a finding for another check id"
    return None


def _redacted(ctx: ScanContext, finding: Finding) -> Finding:
    """Remove tokens from the parts of a finding that can quote the server."""
    clean = ctx.http.redactor.clean
    return finding.model_copy(
        update={
            "detail": clean(finding.detail)[:MAX_DETAIL],
            "evidence": tuple(clean(item)[:MAX_EVIDENCE_ITEM] for item in finding.evidence),
        }
    )


def run_check(ctx: ScanContext, check_cls: type[Check]) -> list[Finding]:
    """Run one check; never raises for an ordinary exception inside the check.

    Every finding is redacted here, so a check cannot leak a token by accident.
    """
    return [_redacted(ctx, finding) for finding in _run_check(ctx, check_cls)]


def _run_check(ctx: ScanContext, check_cls: type[Check]) -> list[Finding]:
    if check_cls.active and not ctx.active:
        return [_skipped_finding(check_cls, "active check: re-run with --active to enable")]
    try:
        produced = list(check_cls().run(ctx))
    except Exception as exc:  # noqa: BLE001 - one broken check must not stop the scan
        return [_error_finding(check_cls, f"check crashed: {type(exc).__name__}: {exc}")]
    problem = _output_problem(check_cls, produced)
    if problem is not None:
        return [_error_finding(check_cls, problem)]
    return produced


def run_scan(ctx: ScanContext, checks: Sequence[type[Check]]) -> ScanResult:
    """Run ``checks`` in order and collect every finding."""
    findings: list[Finding] = []
    for check_cls in checks:
        findings.extend(run_check(ctx, check_cls))
    return ScanResult(target=ctx.target, findings=tuple(findings), fail_on=ctx.fail_on)
