from __future__ import annotations

from collections.abc import Sequence
from typing import Any, ClassVar

import pytest

from mcp_authz_probe.checks import REGISTRY, Check, CheckRegistry, RegistryError
from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.models import Finding, Severity
from tests.conftest import FailingCheck, PassingCheck


def _make(**attrs: Any) -> type[Check]:
    base: dict[str, Any] = {
        "id": "ORI-001",
        "title": "Origin check",
        "severity": Severity.MEDIUM,
        "spec_refs": ("MCP transports",),
        "remediation": "Validate Origin.",
        "run": lambda self, ctx: [],
    }
    base.update(attrs)
    return type("Made", (Check,), base)


def test_register_returns_same_class() -> None:
    reg = CheckRegistry()
    cls = _make()
    assert reg.register(cls) is cls
    assert "ORI-001" in reg
    assert len(reg) == 1


def test_register_as_decorator() -> None:
    reg = CheckRegistry()

    @reg.register
    class Decorated(Check):
        id: ClassVar[str] = "RED-001"
        title: ClassVar[str] = "Redirects"
        severity: ClassVar[Severity] = Severity.MEDIUM
        spec_refs: ClassVar[tuple[str, ...]] = ("MCP security best practices",)
        remediation: ClassVar[str] = "Do not redirect cross-origin."

        def run(self, ctx: ScanContext) -> Sequence[Finding]:
            return [self.passed("ok")]

    assert reg.get("red-001") is Decorated


def test_duplicate_id_rejected() -> None:
    reg = CheckRegistry()
    reg.register(_make())
    with pytest.raises(RegistryError, match="duplicate"):
        reg.register(_make())


@pytest.mark.parametrize(
    ("attrs", "message"),
    [
        ({"id": "ori-001"}, "id must look like"),
        ({"id": 7}, "id must look like"),
        ({"title": ""}, "title"),
        ({"title": "x" * 201}, "title"),
        ({"severity": "high"}, "severity"),
        ({"spec_refs": ()}, "spec_refs"),
        ({"spec_refs": ["RFC"]}, "spec_refs"),
        ({"spec_refs": ("",)}, "spec_refs"),
        ({"remediation": " "}, "remediation"),
        ({"active": "yes"}, "active"),
    ],
)
def test_invalid_metadata_rejected(attrs: dict[str, Any], message: str) -> None:
    with pytest.raises(RegistryError, match=message):
        CheckRegistry().register(_make(**attrs))


def test_missing_attribute_rejected() -> None:
    cls = _make()
    del cls.remediation
    with pytest.raises(RegistryError, match="remediation"):
        CheckRegistry().register(cls)


def test_abstract_check_rejected() -> None:
    abstract = type("Abstract", (Check,), {"id": "ORI-002"})
    with pytest.raises(RegistryError, match="run"):
        CheckRegistry().register(abstract)


def test_non_check_rejected() -> None:
    with pytest.raises(RegistryError, match="not a Check"):
        CheckRegistry().register(int)  # type: ignore[type-var]


def test_all_sorted(registry: CheckRegistry) -> None:
    ids = [c.id for c in registry.all()]
    assert ids == sorted(ids)


def test_select_none_means_all(registry: CheckRegistry) -> None:
    assert registry.select(None) == registry.all()
    assert registry.select([" ", ""]) == registry.all()


def test_select_by_id_and_family(registry: CheckRegistry) -> None:
    assert registry.select(["prm-002"]) == [FailingCheck]
    assert registry.select(["PRM"]) == [PassingCheck, FailingCheck]
    assert [c.id for c in registry.select(["PRM", "PRM-001", "TLS"])] == [
        "PRM-001",
        "PRM-002",
        "TLS-001",
    ]


@pytest.mark.parametrize(
    ("token", "hint"),
    [("PRM-009", "PRM-00"), ("PMR", "PRM"), ("XYZ", None), ("not a check", None)],
)
def test_select_unknown_raises(registry: CheckRegistry, token: str, hint: str | None) -> None:
    with pytest.raises(RegistryError, match="unknown check") as info:
        registry.select([token])
    if hint:
        assert f"did you mean {hint}" in str(info.value)


def test_unknown_message_truncates_long_token(registry: CheckRegistry) -> None:
    with pytest.raises(RegistryError) as info:
        registry.get("Z" * 500)
    assert len(str(info.value)) < 120


def test_families(registry: CheckRegistry) -> None:
    assert registry.families() == {"PRM", "ASM", "TLS", "TOK"}


def test_global_registry_is_a_registry() -> None:
    assert isinstance(REGISTRY, CheckRegistry)
