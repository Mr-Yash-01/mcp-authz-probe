"""Read-only information every check receives."""

from __future__ import annotations

from dataclasses import dataclass

from mcp_authz_probe.models import Severity
from mcp_authz_probe.target import Target

DEFAULT_TIMEOUT_S = 10.0
MAX_TIMEOUT_S = 120.0


@dataclass(frozen=True, slots=True)
class ScanContext:
    """Settings for one scan. Checks must treat this as read-only."""

    target: Target
    active: bool = False
    timeout_s: float = DEFAULT_TIMEOUT_S
    fail_on: Severity = Severity.HIGH

    def __post_init__(self) -> None:
        if not 0 < self.timeout_s <= MAX_TIMEOUT_S:
            raise ValueError(f"timeout_s must be in (0, {MAX_TIMEOUT_S}]")
