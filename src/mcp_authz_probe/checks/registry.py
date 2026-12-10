"""Central list of checks. Checks add themselves with ``@register``."""

from __future__ import annotations

import difflib
import inspect
import re
from collections.abc import Iterable

from mcp_authz_probe.checks.base import Check
from mcp_authz_probe.models import CHECK_ID_RE, MAX_REMEDIATION, MAX_TITLE, Severity

_FAMILY_RE = re.compile(r"^[A-Z]{3}$")


class RegistryError(ValueError):
    """A check is invalid, duplicated, or a selection names an unknown check."""


def _validate(cls: type[Check]) -> None:
    name = cls.__name__
    if not (isinstance(cls, type) and issubclass(cls, Check)):
        raise RegistryError(f"{name} is not a Check subclass")
    if inspect.isabstract(cls):
        raise RegistryError(f"{name} does not implement run()")
    check_id = getattr(cls, "id", None)
    if not isinstance(check_id, str) or not CHECK_ID_RE.fullmatch(check_id):
        raise RegistryError(f"{name}.id must look like 'PRM-001'")
    title = getattr(cls, "title", None)
    if not isinstance(title, str) or not title.strip() or len(title) > MAX_TITLE:
        raise RegistryError(f"{check_id}: title must be 1-{MAX_TITLE} characters")
    if not isinstance(getattr(cls, "severity", None), Severity):
        raise RegistryError(f"{check_id}: severity must be a Severity")
    refs = getattr(cls, "spec_refs", None)
    if (
        not isinstance(refs, tuple)
        or not refs
        or not all(isinstance(r, str) and r.strip() for r in refs)
    ):
        raise RegistryError(f"{check_id}: spec_refs must be a non-empty tuple of strings")
    fix = getattr(cls, "remediation", None)
    if not isinstance(fix, str) or not fix.strip() or len(fix) > MAX_REMEDIATION:
        raise RegistryError(f"{check_id}: remediation must be 1-{MAX_REMEDIATION} characters")
    if not isinstance(getattr(cls, "active", None), bool):
        raise RegistryError(f"{check_id}: active must be a bool")


class CheckRegistry:
    """Holds check classes by id, in registration order."""

    def __init__(self) -> None:
        self._checks: dict[str, type[Check]] = {}

    def register[C: type[Check]](self, cls: C) -> C:
        """Validate and add ``cls``. Usable as a class decorator."""
        _validate(cls)
        if cls.id in self._checks:
            raise RegistryError(f"duplicate check id {cls.id}")
        self._checks[cls.id] = cls
        return cls

    def __len__(self) -> int:
        return len(self._checks)

    def __contains__(self, check_id: object) -> bool:
        return check_id in self._checks

    def all(self) -> list[type[Check]]:
        return sorted(self._checks.values(), key=lambda c: c.id)

    def get(self, check_id: str) -> type[Check]:
        try:
            return self._checks[check_id.upper()]
        except KeyError:
            raise RegistryError(self._unknown_message(check_id)) from None

    def families(self) -> set[str]:
        return {cid.split("-", 1)[0] for cid in self._checks}

    def select(self, only: Iterable[str] | None = None) -> list[type[Check]]:
        """Return the checks named by ``only`` (ids like ``PRM-001`` or families like ``PRM``).

        ``None`` or an empty selection means every check. Unknown names raise
        :class:`RegistryError` with a "did you mean" hint, so a typo never
        silently runs nothing.
        """
        tokens = [t.strip().upper() for t in (only or ()) if t.strip()]
        if not tokens:
            return self.all()
        chosen: dict[str, type[Check]] = {}
        for token in tokens:
            if CHECK_ID_RE.fullmatch(token):
                cls = self.get(token)
                chosen[cls.id] = cls
            elif _FAMILY_RE.fullmatch(token) and token in self.families():
                for cls in self.all():
                    if cls.id.startswith(token + "-"):
                        chosen[cls.id] = cls
            else:
                raise RegistryError(self._unknown_message(token))
        return sorted(chosen.values(), key=lambda c: c.id)

    def _unknown_message(self, token: str) -> str:
        candidates = [*self._checks, *self.families()]
        close = difflib.get_close_matches(token.upper(), candidates, n=1)
        hint = f" (did you mean {close[0]}?)" if close else ""
        shown = token[:40]
        return f"unknown check {shown!r}{hint}"


REGISTRY = CheckRegistry()
register = REGISTRY.register
