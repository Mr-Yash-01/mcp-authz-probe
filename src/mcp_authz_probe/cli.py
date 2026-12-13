"""Command-line interface: ``scan``, ``checks`` and ``version``."""

from __future__ import annotations

from typing import Annotated

import typer

from mcp_authz_probe import __version__
from mcp_authz_probe.checks.registry import REGISTRY, CheckRegistry, RegistryError
from mcp_authz_probe.context import DEFAULT_TIMEOUT_S, MAX_TIMEOUT_S, ScanContext
from mcp_authz_probe.models import Severity, Status
from mcp_authz_probe.runner import EXIT_USAGE, ScanResult, run_scan
from mcp_authz_probe.target import TargetError, parse_host, parse_target
from mcp_authz_probe.text import safe_text

app = typer.Typer(
    name="mcp-authz-probe",
    help="Audit the authorization layer of a remote MCP server you are allowed to test.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)

#: Overridable in tests; production code always uses the global registry.
_registry: CheckRegistry = REGISTRY

_STATUS_LABEL = {
    Status.PASS: "PASS",
    Status.FAIL: "FAIL",
    Status.ERROR: "ERROR",
    Status.SKIPPED: "SKIP",
}


def _split_only(values: list[str] | None) -> list[str]:
    tokens: list[str] = []
    for value in values or []:
        tokens.extend(part for part in value.split(",") if part.strip())
    return tokens


def _print_result(result: ScanResult) -> None:
    if not result.findings:
        typer.echo("No checks ran (none are registered yet).")
        return
    for f in result.findings:
        label = _STATUS_LABEL[f.status]
        sev = f" [{f.severity.value}]" if f.status is Status.FAIL else ""
        typer.echo(f"{label:<5} {f.check_id}{sev}  {safe_text(f.title, max_len=200)}")
        if f.detail and f.status is not Status.PASS:
            typer.echo(f"      {safe_text(f.detail, max_len=500)}")
    counts = result.counts()
    summary = ", ".join(f"{counts.get(s, 0)} {s.value}" for s in Status)
    typer.echo(f"\nSummary: {summary}")


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


@app.command("checks")
def list_checks() -> None:
    """List the registered checks."""
    checks = _registry.all()
    if not checks:
        typer.echo("No checks registered yet.")
        return
    for cls in checks:
        mode = "active " if cls.active else "passive"
        typer.echo(f"{cls.id}  {mode}  {cls.severity.value:<8}  {cls.title}")


@app.command()
def scan(  # noqa: PLR0917 - typer options, always passed by name
    url: Annotated[str, typer.Argument(help="MCP endpoint URL, e.g. https://mcp.example.com/mcp")],
    only: Annotated[
        list[str] | None,
        typer.Option(
            "--only", help="Check ids or families to run (repeatable or comma-separated)."
        ),
    ] = None,
    active: Annotated[
        bool,
        typer.Option("--active", help="Enable active checks that send crafted tokens."),
    ] = False,
    fail_on: Annotated[
        Severity,
        typer.Option("--fail-on", help="Lowest severity that makes the exit code 1."),
    ] = Severity.HIGH,
    timeout: Annotated[
        float,
        typer.Option("--timeout", min=0.1, max=MAX_TIMEOUT_S, help="Per-request timeout (s)."),
    ] = DEFAULT_TIMEOUT_S,
    allow_private_host: Annotated[
        list[str] | None,
        typer.Option(
            "--allow-private-host",
            help="Hostname that may be on a private network (repeatable). Others are refused.",
        ),
    ] = None,
) -> None:
    """Scan one MCP server URL."""
    try:
        target = parse_target(url)
        private_hosts = frozenset(parse_host(host) for host in allow_private_host or [])
    except TargetError as exc:
        typer.echo(f"error: invalid URL or host: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from None
    try:
        selected = _registry.select(_split_only(only))
    except RegistryError as exc:
        typer.echo(f"error: {safe_text(exc, max_len=200)}", err=True)
        raise typer.Exit(EXIT_USAGE) from None

    ctx = ScanContext(
        target=target,
        active=active,
        timeout_s=timeout,
        fail_on=fail_on,
        private_hosts=private_hosts,
    )
    typer.echo(f"mcp-authz-probe {__version__}  target: {target.url}")
    result = run_scan(ctx, selected)
    _print_result(result)
    raise typer.Exit(result.exit_code)


def main() -> None:
    """Console-script entry point."""
    app()
