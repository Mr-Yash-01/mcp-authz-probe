"""Read-only information every check receives."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from mcp_authz_probe.models import Severity
from mcp_authz_probe.netguard import Resolver, system_resolver
from mcp_authz_probe.safehttp import SafeHttp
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
    #: Hosts the user explicitly allows to be on a private network.
    private_hosts: frozenset[str] = frozenset()
    resolver: Resolver = system_resolver
    #: The only network access a check may use.
    http: SafeHttp = field(init=False, repr=False, compare=False)
    #: Shared results (for example the 401 probe) so two checks do not repeat a request.
    _cache: dict[str, Any] = field(init=False, repr=False, compare=False, default_factory=dict)

    def __post_init__(self) -> None:
        if not 0 < self.timeout_s <= MAX_TIMEOUT_S:
            raise ValueError(f"timeout_s must be in (0, {MAX_TIMEOUT_S}]")
        client = SafeHttp(
            self.target,
            timeout_s=self.timeout_s,
            private_hosts=self.private_hosts,
            resolver=self.resolver,
        )
        object.__setattr__(self, "http", client)

    def cached[T](self, key: str, compute: Callable[[], T]) -> T:
        """Return the stored result for ``key``, computing it on first use.

        Only successful results are stored: if ``compute`` raises, the next
        caller tries again.
        """
        if key not in self._cache:
            self._cache[key] = compute()
        result: T = self._cache[key]
        return result
