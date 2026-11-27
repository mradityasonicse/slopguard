"""Clean Swiss-style Rich console output for SlopGuard."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from slopguard.models import ScanSummary, Severity

_SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "bold yellow",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.SAFE: "green",
}


def print_scan_summary(summary: ScanSummary, console: Console | None = None, verbose: bool = False) -> None:
    con = console or Console()
    con.print()
    con.print(
        f"[bold cyan]SLOPGUARD[/bold cyan]  [dim]|[/dim]  Target: [bold]{summary.target}[/bold]  "
        f"[dim]|[/dim]  Scanned: [bold]{summary.total_packages}[/bold] package(s)"
    )

    if summary.total_packages == 0:
        con.print(Panel("No third-party dependencies found to verify.", border_style="dim"))
        return

    table = Table(show_header=True, header_style="bold white", box=None, pad_edge=False)
    table.add_column("PACKAGE", style="bold")
    table.add_column("ECO", width=5)
    table.add_column("AGE", justify="right", width=9)
    table.add_column("SCORE", justify="right", width=6)
    table.add_column("SEVERITY", width=10)
    table.add_column("PRIMARY FINDING")

    rows = summary.reports if verbose else [r for r in summary.reports if r.score > 0 or r.blocked]
    if not rows:
        rows = summary.reports[:12]

    for r in rows:
        age_str = f"{r.age_days}d" if r.age_days is not None else "—"
        sev_label = f"[{_SEV_STYLE[r.severity]}]{r.severity.value.upper()}[/{_SEV_STYLE[r.severity]}]"
        finding = r.signals[0].detail if r.signals else "Verified registry provenance"
        if len(finding) > 84:
            finding = finding[:81] + "..."
        table.add_row(r.name, r.ecosystem.value, age_str, str(r.score), sev_label, finding)

    con.print()
    con.print(table)
    con.print()

    if summary.blocked:
        con.print(
            Panel(
                f"[bold red]BLOCKED[/bold red]  "
                f"Critical: {summary.critical_count} · High: {summary.high_count} · "
                f"Medium: {summary.medium_count} · Safe: {summary.safe_count} "
                f"(fail_on={summary.fail_on.value})",
                border_style="red",
            )
        )
    else:
        con.print(
            Panel(
                f"[bold green]PASS[/bold green]  "
                f"Verified {summary.total_packages} package(s) — "
                f"Medium: {summary.medium_count} · Low: {summary.low_count} · Safe: {summary.safe_count}",
                border_style="green",
            )
        )
