"""Terminal UI helpers for crab-ill using Rich."""

from rich.console import Console

# Print UI output to stderr so stdout stays clean if piped later
console = Console(stderr=True)


def header(mode: str, rules_file_path: str, category_count: int) -> None:
    """Display the startup banner with active mode and rules info."""
    console.rule("[bold red]Crab-ill[/bold red]")
    console.print(
        f"[#ff6347]mode:[/#ff6347] {mode}   "
        f"[blue]rules:[/blue] {rules_file_path} ({category_count} categories)\n"
    )


def stage_marker(step_number: int, total_steps: int, stage_title: str) -> None:
    """Print a numbered pipeline stage heading."""
    console.print(f"[bold yellow][{step_number}/{total_steps}] {stage_title}[/bold yellow]")


def discovery_line(source: str, count: int) -> None:
    """Print a single aligned discovery source count."""
    console.print(f"  [green][+][/green] {source:<14} {count} domain(s)")


if __name__ == "__main__":
    header(mode="passive", rules_file_path="search_rules.yaml", category_count=5)
    stage_marker(step_number=1, total_steps=3, stage_title="Discovery")
    discovery_line("ddgs", 42)
    discovery_line("urlscan.io", 18)
    discovery_line("commoncrawl", 11)
