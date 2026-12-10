from __future__ import annotations

import pytest
from pydantic import ValidationError

from mcp_authz_probe.models import (
    MAX_DETAIL,
    MAX_EVIDENCE_ITEMS,
    Finding,
    Severity,
    Status,
)


def _finding(**overrides: object) -> Finding:
    data: dict[str, object] = {
        "check_id": "PRM-001",
        "title": "t",
        "status": Status.FAIL,
        "severity": Severity.HIGH,
    }
    data.update(overrides)
    return Finding.model_validate(data)


def test_severity_order() -> None:
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    assert [s.rank for s in order] == [0, 1, 2, 3, 4]
    assert Severity.CRITICAL.at_least(Severity.HIGH)
    assert Severity.HIGH.at_least(Severity.HIGH)
    assert not Severity.MEDIUM.at_least(Severity.HIGH)


def test_enum_values_are_lowercase_strings() -> None:
    assert Severity("high") is Severity.HIGH
    assert Status("skipped") is Status.SKIPPED


def test_valid_finding() -> None:
    f = _finding(evidence=("a", "b"), spec_refs=("RFC 9728",))
    assert f.is_problem
    assert f.evidence == ("a", "b")


def test_finding_is_frozen() -> None:
    f = _finding()
    with pytest.raises(ValidationError):
        f.title = "changed"  # type: ignore[misc]


@pytest.mark.parametrize("bad_id", ["prm-001", "PRM-1", "PRMX-001", "PRM_001", "", "PRM-0001"])
def test_rejects_bad_check_id(bad_id: str) -> None:
    with pytest.raises(ValidationError):
        _finding(check_id=bad_id)


def test_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        _finding(unexpected="x")


def test_rejects_empty_title() -> None:
    with pytest.raises(ValidationError):
        _finding(title="   ")


def test_size_limits() -> None:
    with pytest.raises(ValidationError):
        _finding(detail="x" * (MAX_DETAIL + 1))
    with pytest.raises(ValidationError):
        _finding(evidence=tuple("x" for _ in range(MAX_EVIDENCE_ITEMS + 1)))
    with pytest.raises(ValidationError):
        _finding(evidence=("x" * 5000,))


def test_rejects_blank_spec_ref() -> None:
    with pytest.raises(ValidationError, match="blank"):
        _finding(spec_refs=("RFC 9728", " "))


@pytest.mark.parametrize("status", [Status.PASS, Status.ERROR, Status.SKIPPED])
def test_only_fail_is_problem(status: Status) -> None:
    assert not _finding(status=status).is_problem
