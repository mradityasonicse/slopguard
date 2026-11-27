"""SlopGuard Typer CLI."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import webbrowser
from pathlib import Path

import typer
import uvicorn
from rich.console import Console

from slopguard.mcp_server import serve_stdio
from slopguard.models import Ecosystem
from slopguard.reporters.console import print_scan_summary
from slopguard.reporters.sarif import to_sarif_json
from slopguard.scanner import (
    parse_command_or_packages,
    scan_diff,
    scan_workspace,
    verify_package_refs,
)
from slopguard.server import create_app

app = typer.Typer(
    name="slopguard",
    help="Pre-install supply-chain defense against slopsquatting and AI-hallucinated packages.",
    no_args_is_help=True,
)


@app.command()
def check(
    path: Path = typer.Argument(Path("."), help="Workspace directory to scan"),
    no_ast: bool = typer.Option(False, "--no-ast", help="Only scan manifests, skip AST source imports"),
    fail_on: str | None = typer.Option(None, "--fail-on", help="critical | high | medium | low"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON output"),
    sarif: Path | None = typer.Option(None, "--sarif", help="Write SARIF v2.1.0 file"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show all packages including safe ones"),
) -> None:
    """Scan manifests and source imports for slopsquatting risks."""
    summary = asyncio.run(
        scan_workspace(path.resolve(), include_ast_imports=not no_ast, fail_on_override=fail_on)
    )
    if sarif:
        sarif.write_text(to_sarif_json(summary), encoding="utf-8")
    if json_out:
        typer.echo(json.dumps(summary.to_dict(), indent=2))
    else:
        print_scan_summary(summary, verbose=verbose)
    if summary.blocked:
        raise typer.Exit(code=1)


@app.command()
def verify(
    query: list[str] = typer.Argument(..., help="Package names or install command to verify"),
    ecosystem: str = typer.Option("pypi", "--eco", "-e", help="Default ecosystem: pypi | npm"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON output"),
) -> None:
    """Verify package names or pasted install commands against PyPI/npm."""
    eco = Ecosystem(ecosystem.lower())
    refs = parse_command_or_packages(" ".join(query), default_ecosystem=eco)
    summary = asyncio.run(verify_package_refs(refs, target_label="verify"))
    if json_out:
        typer.echo(json.dumps(summary.to_dict(), indent=2))
    else:
        print_scan_summary(summary, verbose=True)
    if summary.blocked:
        raise typer.Exit(code=1)


@app.command()
def diff(
    path: Path = typer.Argument(Path("."), help="Git repository path"),
    staged: bool = typer.Option(False, "--staged", help="Inspect staged diff (--cached)"),
    base: str | None = typer.Option(None, "--base", help="Compare against base ref, e.g. origin/main"),
    fail_on: str | None = typer.Option(None, "--fail-on", help="critical | high | medium | low"),
    json_out: bool = typer.Option(False, "--json", help="Print JSON output"),
) -> None:
    """Inspect newly added dependencies in git diff before installing."""
    summary = asyncio.run(
        scan_diff(path.resolve(), staged=staged, base=base, fail_on_override=fail_on)
    )
    if json_out:
        typer.echo(json.dumps(summary.to_dict(), indent=2))
    else:
        print_scan_summary(summary, verbose=True)
    if summary.blocked:
        raise typer.Exit(code=1)


@app.command()
def install(
    manager: str = typer.Argument(..., help="pip | uv | npm"),
    packages: list[str] = typer.Argument(..., help="Packages to verify before installing"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Verify only, do not execute installer"),
) -> None:
    """Verify packages first, then run pip/uv/npm install only if safe."""
    mgr = manager.lower()
    if mgr not in {"pip", "uv", "npm"}:
        typer.echo(f"Unsupported package manager: {manager}", err=True)
        raise typer.Exit(code=2)
    eco = Ecosystem.NPM if mgr == "npm" else Ecosystem.PYPI
    refs = parse_command_or_packages(" ".join(packages), default_ecosystem=eco)
    summary = asyncio.run(verify_package_refs(refs, target_label=f"install:{mgr}"))
    print_scan_summary(summary, verbose=True)
    if summary.blocked:
        typer.echo("SlopGuard blocked installation due to policy threshold.", err=True)
        raise typer.Exit(code=1)
    if dry_run:
        return
    if mgr == "pip":
        cmd = [sys.executable, "-m", "pip", "install", *packages]
    elif mgr == "uv":
        cmd = ["uv", "pip", "install", *packages]
    else:
        cmd = ["npm", "install", *packages]
    raise typer.Exit(code=subprocess.call(cmd))


@app.command()
def mcp() -> None:
    """Start SlopGuard stdio MCP server for AI coding agents."""
    serve_stdio()


@app.command()
def ui(
    path: Path = typer.Option(Path("."), "--path", "-p", help="Default workspace path"),
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host"),
    port: int = typer.Option(8765, "--port", help="Bind port"),
    open_browser: bool = typer.Option(False, "--open", help="Open Web UI automatically in browser"),
) -> None:
    """Launch the SlopGuard Swiss-Industrial Security Console web UI."""
    url = f"http://{host}:{port}"
    Console().print(f"[bold cyan]SLOPGUARD[/bold cyan]  Security Console listening at [bold link={url}]{url}[/bold link]")
    if open_browser:
        webbrowser.open(url)
    fastapi_app = create_app(default_workspace=path.resolve())
    uvicorn.run(fastapi_app, host=host, port=port, log_level="warning")


if __name__ == "__main__":
    app()
