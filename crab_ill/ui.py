"""Terminal UI helpers for crab-ill using Rich (ASCII prefixes, no emojis)."""

import time
from typing import Optional

from rich import box
from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

# Print UI output to stderr so stdout stays clean if piped later
console = Console(stderr=True)


def header(mode: str, rules_file_path: str, category_count: int) -> None:
    """Display the startup banner with active mode and rules info."""
    console.rule("[bold red]crab-ill[/bold red]")
    console.print(
        f"[#ff6347]mode:[/#ff6347] {mode}   "
        f"[blue]rules:[/blue] {rules_file_path} ({category_count} categories)\n"
    )


def stage_marker(step_number: int, total_steps: int, stage_title: str) -> None:
    """Print a numbered pipeline stage heading."""
    console.print(f"[bold cyan][{step_number}/{total_steps}] {stage_title}[/bold cyan]")


def info(message: str) -> None:
    """Print an informational status line."""
    console.print(f"  [cyan]\\[*][/cyan] {message}")


def ok(message: str) -> None:
    """Print a success status line."""
    console.print(f"  [green]\\[+][/green] {message}")


def warn(message: str) -> None:
    """Print a warning status line."""
    console.print(f"  [yellow]\\[!][/yellow] {message}")


def err(message: str, verbose: bool = True) -> None:
    """Print an error status line (optionally gated behind verbose)."""
    if verbose:
        console.print(f"  [red]\\[-][/red] {message}")


def result(message: str) -> None:
    """Print an arrow-prefixed summary/result line."""
    console.print(f"  [dim]->[/dim] {message}")


def discovery_line(source: str, count: int) -> None:
    """Print a single aligned discovery source count."""
    ok(f"{source:<14} {count} domain(s)")


def make_progress() -> Progress:
    """Create a Rich progress bar with a dots spinner and active task text."""
    return Progress(
        SpinnerColumn("dots", style="cyan"),
        TextColumn("[bold]{task.description}[/bold]"),
        BarColumn(bar_width=24),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=False,
    )


def summary(
    total_scanned: int,
    active_count: int,
    pivoted_count: int,
    error_count: int,
    output_path: str,
    duckdb_hint: Optional[str] = None,
) -> None:
    """Render the final scan summary table."""
    tbl = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    tbl.add_column("Metric", style="bold")
    tbl.add_column("Value")
    tbl.add_row("Scanned", str(total_scanned))
    tbl.add_row("Active (dnsx)", str(active_count))
    tbl.add_row("Pivoted (crt.sh)", str(pivoted_count))
    tbl.add_row("Errors", str(error_count))
    tbl.add_row("Saved", output_path)
    console.print(tbl)

    if duckdb_hint:
        result(duckdb_hint)


if __name__ == "__main__":
    # Quick local preview — run: python ui.py
    header(mode="passive", rules_file_path="search_rules.yaml", category_count=5)

    stage_marker(1, 3, "Discovery")
    discovery_line("ddgs", 42)
    discovery_line("urlscan.io", 18)
    discovery_line("commoncrawl", 11)
    result("58 unique domains queued (13 duplicates skipped)")
    console.print()

    stage_marker(2, 3, "Enrichment")
    fake_domains = ["example.com", "iana.org", "wikipedia.org", "example.org"]
    with make_progress() as progress:
        task = progress.add_task("starting...", total=len(fake_domains))
        for dom in fake_domains:
            progress.update(task, description=f"dnsx/asn/rdap {dom}")
            time.sleep(0.5)
            progress.advance(task)
        progress.update(task, description="done")
    warn("1 domain timed out on WHOIS (retry skipped)")
    err("sample error shown when --verbose is enabled", verbose=True)
    console.print()

    stage_marker(3, 3, "Summary")
    summary(
        total_scanned=4,
        active_count=3,
        pivoted_count=1,
        error_count=1,
        output_path="output/results.jsonl",
        duckdb_hint="Output Results : output/results.json",
    )
