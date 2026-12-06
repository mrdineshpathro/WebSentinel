"""WebSentinel CLI (Typer): scan, compare, history, report, --about.

Examples:
    websentinel scan https://example.com
    websentinel scan https://example.com --format html -o report.html
    websentinel compare old.json new.json
    websentinel history example.com
    websentinel report --input scan.json --format pdf -o report.pdf

Passive configuration auditing for AUTHORISED targets only: one GET per
page (plus TLS handshakes). No exploitation, fuzzing or brute force.
"""

from __future__ import annotations

import json
import sys
from enum import Enum
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from websentinel import __version__
from websentinel.banner import GITHUB_URL, print_banner
from websentinel.core.http import DEFAULT_USER_AGENT
from websentinel.db.store import ScanStore, host_of
from websentinel.reports.compare import compare_scans
from websentinel.reports.html import export_html, export_pdf
from websentinel.scanner import normalize_url, run_scan

LEGAL_NOTICE = (
    "WebSentinel is a passive security configuration auditor for "
    "AUTHORISED targets only. Only scan websites you own or have explicit "
    "permission to test. It performs no exploitation, fuzzing or brute "
    "force. Unauthorised scanning may be illegal."
)

app = typer.Typer(
    name="websentinel",
    help="Passive website security configuration auditor (authorised "
         "targets only).",
    invoke_without_command=True,
    no_args_is_help=False,
)
console = Console()


class OutputFormat(str, Enum):
    """Report output formats."""

    TABLE = "table"
    JSON = "json"
    HTML = "html"
    PDF = "pdf"


def _is_quiet(ctx: typer.Context, local_quiet: bool = False) -> bool:
    global_quiet = bool((ctx.obj or {}).get("quiet")) if ctx else False
    return local_quiet or global_quiet


def _banner(ctx: typer.Context, local_quiet: bool, to_stderr: bool = False) -> None:
    print_banner(quiet=_is_quiet(ctx, local_quiet), stderr=to_stderr)


def _about_text() -> str:
    return (
        f"[bold cyan]WebSentinel {__version__}[/bold cyan] — Website "
        "Security Configuration Auditor\n"
        "Passive HTTPS, header, cookie, redirect, TLS and mixed-content "
        "checks with A-F scoring.\n\n"
        f"GitHub: [link={GITHUB_URL}]{GITHUB_URL}[/link]\n\n"
        f"[dim]{LEGAL_NOTICE}[/dim]"
    )


@app.callback(invoke_without_command=True)
def main_callback(
    ctx: typer.Context,
    quiet: bool = typer.Option(False, "--quiet", "-q",
                               help="Hide the startup banner."),
    about: bool = typer.Option(False, "--about",
                               help="Show banner + about information."),
    version: bool = typer.Option(False, "--version",
                                  help="Print version and exit."),
) -> None:
    """WebSentinel entry point. See ``--help`` for commands."""
    ctx.ensure_object(dict)
    ctx.obj["quiet"] = quiet
    if version:
        typer.echo(f"WebSentinel {__version__}")
        raise typer.Exit(0)
    if about:
        _banner(ctx, False)
        Console().print(Panel(_about_text(), border_style="cyan", expand=False))
        raise typer.Exit(0)
    if ctx.invoked_subcommand is None:
        _banner(ctx, False)
        typer.echo(ctx.get_help())
        raise typer.Exit(0)


@app.command()
def about() -> None:
    """Show the banner and about information (alias for ``--about``)."""
    print_banner()
    Console().print(Panel(_about_text(), border_style="cyan", expand=False))


def ensure_permission(to_stderr: bool = False) -> None:
    """Print the legal notice and require confirmation."""
    echo = (lambda msg: typer.echo(msg, err=True)) if to_stderr else typer.echo
    echo(LEGAL_NOTICE)
    if not typer.confirm("I have permission to scan this target. Continue?", default=False, err=to_stderr):
        typer.echo("Aborted: permission not confirmed.")
        raise typer.Exit(1)


def _status_style(status: str) -> str:
    return {"pass": "green", "warn": "yellow", "fail": "red"}.get(status, "cyan")


def render_table(scan: dict, target_console: Console | None = None) -> None:
    """Render a scan dict as a rich table (score header + per-check rows)."""
    out = target_console or console
    grade_style = {"A": "green", "B": "green", "C": "yellow",
                   "D": "yellow", "F": "red"}.get(scan.get("grade", "F"), "cyan")
    out.print(Panel(
        f"[bold {grade_style}]Score: {scan.get('score')} / 100   "
        f"Grade: {scan.get('grade')}[/bold {grade_style}]\n"
        f"URL: {scan.get('url')}\nFinal URL: {scan.get('final_url')}\n"
        f"Scanned: {scan.get('scanned_at')}  Status: {scan.get('status_code')}"
        + (f"\n[red]Error: {scan['error']}[/red]" if scan.get("error") else ""),
        title="[bold cyan]WebSentinel scan[/bold cyan]", expand=False))
    table = Table(title="Security configuration checks", show_lines=False)
    table.add_column("Check", style="cyan")
    table.add_column("Status")
    table.add_column("Points", justify="right")
    table.add_column("Detail")
    for check in scan.get("checks", []):
        status = str(check.get("status", ""))
        table.add_row(
            f"{check.get('name', check.get('id', ''))}\n[dim]{check.get('id','')}[/dim]",
            f"[bold {_status_style(status)}]{status.upper()}[/bold {_status_style(status)}]",
            f"{check.get('earned', 0)} / {check.get('weight', 0)}",
            str(check.get("detail", "")) +
            (f"\n[dim]Fix: {check['recommendation']}[/dim]"
             if check.get("recommendation") else ""))
    out.print(table)
    tls = scan.get("tls") or {}
    if tls and not tls.get("error"):
        out.print(
            f"[cyan]TLS:[/cyan] expires {tls.get('not_after')} "
            f"({tls.get('days_remaining')} days left), "
            f"hostname_match={tls.get('hostname_match')}, "
            f"self_signed={tls.get('self_signed')}, "
            f"key={tls.get('key_size')}-bit, protocol={tls.get('protocol_version')}")
    mixed = scan.get("mixed_content") or {}
    if mixed.get("count"):
        out.print(f"[red]Mixed content: {mixed['count']} finding(s)[/red]")


def _default_output_path(url: str, fmt: OutputFormat) -> Path:
    host = host_of(url).replace("/", "_") or "site"
    suffix = {"html": "html", "pdf": "pdf", "json": "json"}.get(fmt.value, "txt")
    return Path(f"websentinel-{host}.{suffix}")


@app.command()
def scan(
    ctx: typer.Context,
    url: str = typer.Argument(..., help="Target URL, e.g. https://example.com"),
    fmt: OutputFormat = typer.Option(OutputFormat.TABLE, "--format",
                                     help="Output format."),
    output: Optional[str] = typer.Option(None, "--output", "-o",
                                         help="Write report to this path."),
    timeout: float = typer.Option(10.0, "--timeout", help="HTTP timeout (s)."),
    user_agent: str = typer.Option(DEFAULT_USER_AGENT, "--user-agent",
                                   help="Configurable User-Agent header."),
    retries: int = typer.Option(2, "--retries", help="HTTP retry attempts."),
    max_hops: int = typer.Option(10, "--max-hops", help="Max redirect hops."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Hide banner."),
    no_history: bool = typer.Option(False, "--no-history",
                                    help="Do not store scan in history DB."),
    db: Optional[str] = typer.Option(None, "--db", help="History DB path."),
    no_verify: bool = typer.Option(False, "--no-verify",
                                   help="Skip TLS verification for the GET."),
) -> None:
    """Passively scan a website's security configuration."""
    to_stderr = fmt != OutputFormat.TABLE
    _banner(ctx, quiet, to_stderr=to_stderr)
    ensure_permission(to_stderr=to_stderr)
    try:
        target = normalize_url(url)
    except ValueError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(2) from exc
    result = run_scan(target, timeout=timeout, user_agent=user_agent,
                      retries=retries, max_hops=max_hops,
                      verify_tls=not no_verify)
    report = result.to_dict()

    if not no_history:
        try:
            store = ScanStore(db)
            store.save_scan(report)
            store.close()
        except Exception as exc:  # history must never fail a scan
            typer.echo(f"Warning: could not save to history DB: {exc}",
                       err=True)

    if fmt == OutputFormat.TABLE:
        if output:
            record_console = Console(record=True, width=140)
            render_table(report, record_console)
            Path(output).write_text(record_console.export_text(),
                                    encoding="utf-8")
            typer.echo(f"Report written to {output}")
        else:
            render_table(report)
    elif fmt == OutputFormat.JSON:
        text = json.dumps(report, indent=2)
        if output:
            Path(output).write_text(text + "\n", encoding="utf-8")
            typer.echo(f"Report written to {output}", err=True)
        else:
            typer.echo(text)
    else:
        out_path = Path(output) if output else _default_output_path(target, fmt)
        try:
            if fmt == OutputFormat.HTML:
                export_html(report, out_path)
            else:
                export_pdf(report, out_path)
        except RuntimeError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(1) from exc
        typer.echo(f"Report written to {out_path}", err=True)
    if result.error:
        raise typer.Exit(1)


@app.command()
def compare(
    ctx: typer.Context,
    old: str = typer.Argument(..., help="Old scan JSON file."),
    new: str = typer.Argument(..., help="New scan JSON file."),
    fmt: OutputFormat = typer.Option(OutputFormat.TABLE, "--format",
                                     help="table or json output."),
    output: Optional[str] = typer.Option(None, "--output", "-o",
                                         help="Write comparison to path."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Hide banner."),
    fail_on_regression: bool = typer.Option(
        False, "--fail-on-regression",
        help="Exit 1 if any check regressed (CI friendly)."),
) -> None:
    """Compare two scan JSON reports: regressions and improvements."""
    to_stderr = fmt == OutputFormat.JSON
    _banner(ctx, quiet, to_stderr=to_stderr)
    try:
        old_report = json.loads(Path(old).read_text(encoding="utf-8"))
        new_report = json.loads(Path(new).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        typer.echo(f"Error reading scan JSON: {exc}", err=True)
        raise typer.Exit(2) from exc
    diff = compare_scans(old_report, new_report)

    if fmt == OutputFormat.JSON:
        text = json.dumps(diff, indent=2)
        if output:
            Path(output).write_text(text + "\n", encoding="utf-8")
            typer.echo(f"Comparison written to {output}", err=True)
        else:
            typer.echo(text)
    else:
        out = Console(record=bool(output), width=140) if output else console
        grade_word = "improved" if diff["score_delta"] > 0 else (
            "regressed" if diff["score_delta"] < 0 else "unchanged")
        out.print(Panel(
            f"{old_report.get('url', new_report.get('url',''))}\n"
            f"Score: {diff['old_score']} ({diff['old_grade']}) -> "
            f"{diff['new_score']} ({diff['new_grade']})  "
            f"delta {diff['score_delta']:+} ({grade_word})",
            title="[bold cyan]Comparison[/bold cyan]", expand=False))
        for title, rows, style in (
            ("Regressions", diff["regressions"], "red"),
            ("Improvements", diff["improvements"], "green"),
        ):
            table = Table(title=title)
            table.add_column("Check", style="cyan")
            table.add_column("Was")
            table.add_column("Now")
            table.add_column("Detail")
            for row in rows:
                table.add_row(
                    f"{row['name']}\n[dim]{row['id']}[/dim]",
                    f"[bold {_status_style(str(row['old_status']))}]"
                    f"{str(row['old_status']).upper()}[/]",
                    f"[bold {_status_style(str(row['new_status']))}]"
                    f"{str(row['new_status']).upper()}[/]",
                    f"[bold {style}]{row['new_detail']}[/]")
            out.print(table if rows else f"No {title.lower()}.")
        if output:
            Path(output).write_text(out.export_text(), encoding="utf-8")
            typer.echo(f"Comparison written to {output}")
    if fail_on_regression and diff["regressions"]:
        raise typer.Exit(1)


@app.command()
def history(
    ctx: typer.Context,
    host: Optional[str] = typer.Argument(None, help="Host to filter by."),
    limit: int = typer.Option(20, "--limit", help="Max rows to show."),
    fmt: OutputFormat = typer.Option(OutputFormat.TABLE, "--format",
                                     help="table or json output."),
    db: Optional[str] = typer.Option(None, "--db", help="History DB path."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Hide banner."),
) -> None:
    """Show stored scan history (newest first)."""
    to_stderr = fmt == OutputFormat.JSON
    _banner(ctx, quiet, to_stderr=to_stderr)
    store = ScanStore(db)
    try:
        rows = store.list_history(host, limit=limit)
    finally:
        store.close()
    if fmt == OutputFormat.JSON:
        typer.echo(json.dumps(rows, indent=2))
        return
    table = Table(title=f"Scan history{f' for {host}' if host else ''}")
    table.add_column("ID", justify="right")
    table.add_column("Scanned")
    table.add_column("URL")
    table.add_column("Score", justify="right")
    table.add_column("Grade")
    table.add_column("Status")
    for row in rows:
        table.add_row(str(row["id"]), str(row["scanned_at"]), str(row["url"]),
                      str(row["score"]), str(row["grade"]),
                      str(row["status_code"]))
    console.print(table if rows else "No scans stored yet.")


@app.command()
def report(
    ctx: typer.Context,
    input_file: str = typer.Option(..., "--input", "-i",
                                   help="Existing scan JSON report."),
    fmt: OutputFormat = typer.Option(OutputFormat.TABLE, "--format",
                                     help="Output format to render."),
    output: Optional[str] = typer.Option(None, "--output", "-o",
                                         help="Write report to this path."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Hide banner."),
) -> None:
    """Re-render an existing scan JSON as table/json/html/pdf (no rescan)."""
    to_stderr = fmt != OutputFormat.TABLE
    _banner(ctx, quiet, to_stderr=to_stderr)
    try:
        scan_report = json.loads(Path(input_file).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        typer.echo(f"Error reading scan JSON: {exc}", err=True)
        raise typer.Exit(2) from exc
    if fmt == OutputFormat.TABLE:
        if output:
            record_console = Console(record=True, width=140)
            render_table(scan_report, record_console)
            Path(output).write_text(record_console.export_text(),
                                    encoding="utf-8")
            typer.echo(f"Report written to {output}")
        else:
            render_table(scan_report)
    elif fmt == OutputFormat.JSON:
        text = json.dumps(scan_report, indent=2)
        if output:
            Path(output).write_text(text + "\n", encoding="utf-8")
            typer.echo(f"Report written to {output}", err=True)
        else:
            typer.echo(text)
    else:
        out_path = (Path(output) if output else
                    _default_output_path(str(scan_report.get("url", "site")), fmt))
        try:
            if fmt == OutputFormat.HTML:
                export_html(scan_report, out_path)
            else:
                export_pdf(scan_report, out_path)
        except RuntimeError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(1) from exc
        typer.echo(f"Report written to {out_path}", err=True)


def main() -> None:
    """Console entry point (``websentinel`` command)."""
    app()


if __name__ == "__main__":
    main()
