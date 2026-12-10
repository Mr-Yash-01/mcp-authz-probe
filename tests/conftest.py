"""Shared fixtures: fake checks and an isolated registry (no network needed)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

import pytest

from mcp_authz_probe import cli
from mcp_authz_probe.checks.base import Check
from mcp_authz_probe.checks.registry import CheckRegistry
from mcp_authz_probe.context import ScanContext
from mcp_authz_probe.models import Finding, Severity
from mcp_authz_probe.target import parse_target


class PassingCheck(Check):
    id: ClassVar[str] = "PRM-001"
    title: ClassVar[str] = "Fake passing check"
    severity: ClassVar[Severity] = Severity.HIGH
    spec_refs: ClassVar[tuple[str, ...]] = ("RFC 9728 s5.1",)
    remediation: ClassVar[str] = "Nothing to fix."

    def run(self, ctx: ScanContext) -> Sequence[Finding]:
        return [self.passed("all good", evidence=[ctx.target.url])]


class FailingCheck(Check):
    id: ClassVar[str] = "PRM-002"
    title: ClassVar[str] = "Fake failing check"
    severity: ClassVar[Severity] = Severity.HIGH
    spec_refs: ClassVar[tuple[str, ...]] = ("RFC 8707",)
    remediation: ClassVar[str] = "Bind tokens to the resource."

    def run(self, ctx: ScanContext) -> Sequence[Finding]:
        return [self.failed("resource mismatch", evidence=["resource=https://evil"])]


class LowFailingCheck(Check):
    id: ClassVar[str] = "ASM-003"
    title: ClassVar[str] = "Fake low-severity failure"
    severity: ClassVar[Severity] = Severity.LOW
    spec_refs: ClassVar[tuple[str, ...]] = ("RFC 9207",)
    remediation: ClassVar[str] = "Advertise iss."

    def run(self, ctx: ScanContext) -> Sequence[Finding]:
        return [self.failed("iss parameter not advertised")]


class CrashingCheck(Check):
    id: ClassVar[str] = "TLS-001"
    title: ClassVar[str] = "Fake crashing check"
    severity: ClassVar[Severity] = Severity.MEDIUM
    spec_refs: ClassVar[tuple[str, ...]] = ("OAuth 2.1 s1.5",)
    remediation: ClassVar[str] = "Use HTTPS."

    def run(self, ctx: ScanContext) -> Sequence[Finding]:
        raise RuntimeError("boom \x1b[31mred\x1b[0m")


class ActiveCheck(Check):
    id: ClassVar[str] = "TOK-001"
    title: ClassVar[str] = "Fake active check"
    severity: ClassVar[Severity] = Severity.CRITICAL
    spec_refs: ClassVar[tuple[str, ...]] = ("OAuth 2.1 s5.2",)
    remediation: ClassVar[str] = "Reject invalid tokens."
    active: ClassVar[bool] = True

    def run(self, ctx: ScanContext) -> Sequence[Finding]:
        return [self.passed("garbage token rejected")]


@pytest.fixture
def ctx() -> ScanContext:
    return ScanContext(target=parse_target("https://mcp.example.com/mcp"))


@pytest.fixture
def registry() -> CheckRegistry:
    reg = CheckRegistry()
    for cls in (PassingCheck, FailingCheck, LowFailingCheck, CrashingCheck, ActiveCheck):
        reg.register(cls)
    return reg


@pytest.fixture
def cli_registry(monkeypatch: pytest.MonkeyPatch, registry: CheckRegistry) -> CheckRegistry:
    monkeypatch.setattr(cli, "_registry", registry)
    return registry


@pytest.fixture
def empty_cli_registry(monkeypatch: pytest.MonkeyPatch) -> CheckRegistry:
    reg = CheckRegistry()
    monkeypatch.setattr(cli, "_registry", reg)
    return reg
