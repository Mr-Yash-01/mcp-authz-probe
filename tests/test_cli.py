from __future__ import annotations

import subprocess
import sys

import pytest
from typer.testing import CliRunner

from mcp_authz_probe import __version__
from mcp_authz_probe.checks.registry import CheckRegistry
from mcp_authz_probe.cli import app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == __version__


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "scan" in result.output


@pytest.mark.usefixtures("empty_cli_registry")
def test_checks_empty() -> None:
    result = runner.invoke(app, ["checks"])
    assert result.exit_code == 0
    assert "No checks registered yet." in result.stdout


@pytest.mark.usefixtures("cli_registry")
def test_checks_lists_registered() -> None:
    result = runner.invoke(app, ["checks"])
    assert result.exit_code == 0
    assert "PRM-001  passive" in result.stdout
    assert "TOK-001  active" in result.stdout


@pytest.mark.usefixtures("empty_cli_registry")
def test_scan_with_no_checks() -> None:
    result = runner.invoke(app, ["scan", "https://MCP.Example.com:443/mcp"])
    assert result.exit_code == 0
    assert "target: https://mcp.example.com/mcp" in result.stdout
    assert "No checks ran" in result.stdout


def test_scan_rejects_credentials_without_echo() -> None:
    result = runner.invoke(app, ["scan", "https://bob:pw-secret@x.com/mcp"])
    assert result.exit_code == 2
    assert "username or password" in result.output
    assert "pw-secret" not in result.output


@pytest.mark.usefixtures("cli_registry")
def test_scan_reports_findings_and_exit_1() -> None:
    result = runner.invoke(app, ["scan", "https://example.com/mcp"])
    assert result.exit_code == 1
    out = result.stdout
    assert "PASS  PRM-001" in out
    assert "FAIL  PRM-002 [high]" in out
    assert "ERROR TLS-001" in out
    assert "SKIP  TOK-001" in out
    assert "\x1b" not in out
    assert "Summary: 1 pass, 2 fail, 1 error, 1 skipped" in out


@pytest.mark.usefixtures("cli_registry")
def test_scan_only_selection() -> None:
    result = runner.invoke(app, ["scan", "https://example.com/mcp", "--only", "PRM-001"])
    assert result.exit_code == 0
    assert "PRM-002" not in result.stdout


@pytest.mark.usefixtures("cli_registry")
def test_scan_only_comma_and_repeat() -> None:
    result = runner.invoke(
        app, ["scan", "https://example.com/mcp", "--only", "PRM-001,ASM", "--only", "TLS-001"]
    )
    assert result.exit_code == 3
    assert "ASM-003" in result.stdout


@pytest.mark.usefixtures("cli_registry")
def test_scan_only_typo() -> None:
    result = runner.invoke(app, ["scan", "https://example.com/mcp", "--only", "PMR"])
    assert result.exit_code == 2
    assert "did you mean PRM" in result.output


@pytest.mark.usefixtures("cli_registry")
def test_scan_active_and_fail_on() -> None:
    result = runner.invoke(
        app,
        ["scan", "https://example.com/mcp", "--only", "TOK,ASM", "--active", "--fail-on", "low"],
    )
    assert result.exit_code == 1
    assert "PASS  TOK-001" in result.stdout
    assert "FAIL  ASM-003 [low]" in result.stdout


def test_scan_timeout_out_of_range() -> None:
    result = runner.invoke(app, ["scan", "https://example.com/", "--timeout", "999"])
    assert result.exit_code == 2


def test_module_entry_point() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "mcp_authz_probe", "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == __version__


def test_registry_fixture_isolated(cli_registry: CheckRegistry) -> None:
    from mcp_authz_probe.checks.registry import REGISTRY

    assert cli_registry is not REGISTRY


@pytest.mark.usefixtures("empty_cli_registry")
def test_allow_private_host_is_accepted() -> None:
    args = ["scan", "https://example.com/mcp", "--allow-private-host", "idp.corp.example"]
    assert runner.invoke(app, args).exit_code == 0


def test_allow_private_host_must_be_a_bare_host() -> None:
    args = ["scan", "https://example.com/mcp", "--allow-private-host", "https://idp.corp/"]
    result = runner.invoke(app, args)
    assert result.exit_code == 2
    assert "expected a hostname" in result.output
