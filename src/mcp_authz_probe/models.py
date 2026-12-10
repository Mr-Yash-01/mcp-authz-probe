"""Core result types: severity, status and the immutable ``Finding``."""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated, Final

from pydantic import BaseModel, ConfigDict, Field, field_validator

CHECK_ID_PATTERN: Final = r"^[A-Z]{3}-\d{3}$"
CHECK_ID_RE: Final = re.compile(CHECK_ID_PATTERN)

MAX_TITLE = 200
MAX_DETAIL = 4000
MAX_EVIDENCE_ITEMS = 20
MAX_EVIDENCE_ITEM = 2000
MAX_SPEC_REFS = 10
MAX_REMEDIATION = 2000


class Severity(StrEnum):
    """How bad a failed check is. Ordered from least to most severe."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)

    def at_least(self, other: Severity) -> bool:
        return self.rank >= other.rank


_SEVERITY_ORDER: Final = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)


class Status(StrEnum):
    """Outcome of one check against one target."""

    PASS = "pass"  # noqa: S105 - an outcome label, not a password
    FAIL = "fail"
    ERROR = "error"
    SKIPPED = "skipped"


EvidenceItem = Annotated[str, Field(max_length=MAX_EVIDENCE_ITEM)]


class Finding(BaseModel):
    """One result produced by a check. Immutable once created."""

    model_config = ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=True)

    check_id: str = Field(pattern=CHECK_ID_PATTERN)
    title: str = Field(min_length=1, max_length=MAX_TITLE)
    status: Status
    severity: Severity
    detail: str = Field(default="", max_length=MAX_DETAIL)
    evidence: tuple[EvidenceItem, ...] = Field(default=(), max_length=MAX_EVIDENCE_ITEMS)
    spec_refs: tuple[str, ...] = Field(default=(), max_length=MAX_SPEC_REFS)
    remediation: str = Field(default="", max_length=MAX_REMEDIATION)

    @field_validator("spec_refs")
    @classmethod
    def _non_blank_refs(cls, refs: tuple[str, ...]) -> tuple[str, ...]:
        if any(not ref.strip() for ref in refs):
            raise ValueError("spec_refs must not contain blank entries")
        return refs

    @property
    def is_problem(self) -> bool:
        """True for a failed check (a real finding about the target)."""
        return self.status is Status.FAIL
