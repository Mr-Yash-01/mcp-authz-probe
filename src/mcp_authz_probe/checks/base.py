"""Base class for all checks."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, ClassVar

from mcp_authz_probe.models import Finding, Severity, Status
from mcp_authz_probe.text import safe_text

if TYPE_CHECKING:
    from mcp_authz_probe.context import ScanContext


class Check(ABC):
    """One test of the target. Subclasses set the metadata and implement ``run``.

    Metadata is validated when the class is registered, so a check without a
    spec reference or remediation text cannot ship.
    """

    id: ClassVar[str]
    title: ClassVar[str]
    severity: ClassVar[Severity]
    spec_refs: ClassVar[tuple[str, ...]]
    remediation: ClassVar[str]
    #: Active checks send crafted credentials and only run with ``--active``.
    active: ClassVar[bool] = False

    @abstractmethod
    def run(self, ctx: ScanContext) -> Sequence[Finding]:
        """Test the target and return at least one finding."""

    # Helpers so checks build findings consistently.

    def _finding(
        self,
        status: Status,
        detail: str,
        evidence: Iterable[object] = (),
        severity: Severity | None = None,
    ) -> Finding:
        return Finding(
            check_id=self.id,
            title=self.title,
            status=status,
            severity=severity or self.severity,
            detail=safe_text(detail, max_len=4000),
            evidence=tuple(safe_text(item) for item in list(evidence)[:20]),
            spec_refs=self.spec_refs,
            remediation=self.remediation,
        )

    def passed(self, detail: str, evidence: Iterable[object] = ()) -> Finding:
        return self._finding(Status.PASS, detail, evidence, Severity.INFO)

    def failed(
        self,
        detail: str,
        evidence: Iterable[object] = (),
        severity: Severity | None = None,
    ) -> Finding:
        return self._finding(Status.FAIL, detail, evidence, severity)

    def skipped(self, reason: str) -> Finding:
        return self._finding(Status.SKIPPED, reason, (), Severity.INFO)

    def errored(self, detail: str) -> Finding:
        return self._finding(Status.ERROR, detail, (), self.severity)
