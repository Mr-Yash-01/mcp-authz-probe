from __future__ import annotations

import pytest

from mcp_authz_probe.context import MAX_TIMEOUT_S, ScanContext
from mcp_authz_probe.models import Severity
from mcp_authz_probe.safehttp import BlockedError
from mcp_authz_probe.target import parse_target


def test_defaults() -> None:
    ctx = ScanContext(target=parse_target("https://example.com/mcp"))
    assert not ctx.active
    assert ctx.fail_on is Severity.HIGH


@pytest.mark.parametrize("timeout", [0, -1, MAX_TIMEOUT_S + 1])
def test_rejects_bad_timeout(timeout: float) -> None:
    with pytest.raises(ValueError, match="timeout_s"):
        ScanContext(target=parse_target("https://example.com/"), timeout_s=timeout)


def test_context_is_frozen() -> None:
    ctx = ScanContext(target=parse_target("https://example.com/"))
    with pytest.raises(AttributeError):
        ctx.active = True  # type: ignore[misc]


def test_http_client_uses_the_context_settings() -> None:
    ctx = ScanContext(
        target=parse_target("https://example.com/"),
        private_hosts=frozenset({"idp.corp.example"}),
        resolver=lambda _h, _p, _t: ["10.0.0.1"],
    )
    with pytest.raises(BlockedError, match="private address"):
        ctx.http.get("https://example.com/")


def test_cached_computes_once_and_retries_after_an_error() -> None:
    ctx = ScanContext(target=parse_target("https://example.com/mcp"))
    calls: list[int] = []

    def compute() -> int:
        calls.append(1)
        return len(calls)

    assert ctx.cached("k", compute) == 1
    assert ctx.cached("k", compute) == 1
    assert len(calls) == 1

    def broken() -> int:
        raise RuntimeError("no")

    with pytest.raises(RuntimeError):
        ctx.cached("other", broken)
    assert ctx.cached("other", compute) == 2
