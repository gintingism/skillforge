"""Terminal User Interface (TUI) Dashboard for SkillForge.

Provides interactive and static visualization of token budgets, security audits,
and multi-assistant deployment posture using Rich.
"""

from __future__ import annotations

import shutil
import time
from pathlib import Path

from rich import box
from rich.console import Console
from rich.layout import Layout
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __version__
from .adapters import detect_adapters
from .registry import BuiltinRegistry
from .security import AuditReport, SkillAuditor
from .skill import discover_skill_packages


def create_token_bar(used_tokens: int, max_tokens: int, width: int = 24) -> str:
    """Create an ASCII/Unicode progress bar for context token usage."""
    if max_tokens <= 0:
        return "[--------------------] 0%"
    pct = min(1.0, max(0.0, used_tokens / max_tokens))
    filled_len = int(round(width * pct))
    empty_len = width - filled_len
    bar = "=" * filled_len + "-" * empty_len
    return f"[{bar}] {int(pct * 100)}%"


def render_dashboard(project_dir: Path, console: Console | None = None) -> Layout:
    """Generate the full SkillForge dashboard layout."""
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=4),
        Layout(name="metrics", size=10),
        Layout(name="skills", ratio=1),
        Layout(name="footer", size=3),
    )

    # 1. Header
    header_text = Text()
    header_text.append("SKILLFORGE ", style="bold cyan")
    header_text.append(f"v{__version__}", style="bold green")
    header_text.append("  :  Universal Agent Skill Manager & Security Sentinel\n", style="white")
    header_text.append(f"Workspace: {project_dir.resolve()}  ", style="dim")
    header_text.append("Status: Operational", style="bold green")

    layout["header"].update(Panel(header_text, box=box.ROUNDED, style="cyan"))

    # Discover installed packages via shared helper
    detected = detect_adapters(project_dir)
    auditor = SkillAuditor()
    search_dirs = (
        project_dir,
        project_dir / "skills",
        project_dir / ".claude" / "skills",
        project_dir / ".cursor" / "skills",
        project_dir / ".codex" / "skills",
        project_dir / ".agents" / "skills",
    )
    installed_packages = list(discover_skill_packages(search_dirs).values())

    builtin_reg = BuiltinRegistry()
    builtin_count = len(builtin_reg.search(""))
    total_tokens = sum(p.total_tokens for p in installed_packages)

    # Audit installed skills once and reuse reports below
    audit_reports: dict[str, AuditReport] = {}
    audit_scores: list[int] = []
    critical_findings = 0
    warn_findings = 0
    strict_issues = 0
    for pkg in installed_packages:
        report = auditor.audit_package(pkg)
        audit_reports[pkg.skill.name] = report
        audit_scores.append(report.score)
        critical_findings += sum(1 for f in report.findings if f.severity.value in ("CRITICAL", "HIGH"))
        warn_findings += sum(1 for f in report.findings if f.severity.value == "MEDIUM")
        strict_issues += len(pkg.skill.validate_strict_spec(source_dir=pkg.source_dir))

    avg_score = int(sum(audit_scores) / len(audit_scores)) if audit_scores else 100

    # 2. Metrics (Split horizontally: Token Budget | Security Posture | Targets)
    layout["metrics"].split_row(
        Layout(name="tokens", ratio=1),
        Layout(name="security", ratio=1),
        Layout(name="targets", ratio=1),
    )

    # Token Budget Panel
    token_table = Table(box=None, expand=True, padding=(0, 1))
    token_table.add_column("Window", style="bold")
    token_table.add_column("Budget", justify="right")
    token_table.add_column("Allocation", justify="right")

    b8k = create_token_bar(total_tokens, 8192, 16)
    b32k = create_token_bar(total_tokens, 32768, 16)
    b128k = create_token_bar(total_tokens, 128000, 16)

    token_table.add_row("8K Tools", f"{total_tokens:,} / 8,192", b8k)
    token_table.add_row("32K Prompt", f"{total_tokens:,} / 32,768", b32k)
    token_table.add_row("128K Claude", f"{total_tokens:,} / 128,000", b128k)

    layout["metrics"]["tokens"].update(
        Panel(token_table, title="Context Token Budget", box=box.ROUNDED, border_style="blue")
    )

    # Security Posture Panel
    grade = "A" if avg_score >= 90 else ("B" if avg_score >= 80 else ("C" if avg_score >= 70 else "F"))
    grade_color = "green" if grade in ("A", "B") else ("yellow" if grade == "C" else "red")

    sec_table = Table(box=None, expand=True, padding=(0, 1))
    sec_table.add_column("Metric", style="bold")
    sec_table.add_column("Value", justify="right")

    sandbox_label = "[green]bwrap available[/]" if shutil.which("bwrap") else "[yellow]local best-effort[/]"
    sec_table.add_row("Security Grade", f"[{grade_color} bold]{grade} ({avg_score}/100)[/]")
    sec_table.add_row("High / Critical Findings", f"[{'red bold' if critical_findings else 'green'}]{critical_findings}[/]")
    sec_table.add_row("Medium Warnings", f"[{'yellow' if warn_findings else 'green'}]{warn_findings}[/]")
    sec_table.add_row("Sandbox Backend", sandbox_label)

    layout["metrics"]["security"].update(
        Panel(sec_table, title="Security & Integrity Guard", box=box.ROUNDED, border_style=grade_color)
    )

    # Targets & Catalog Panel
    target_table = Table(box=None, expand=True, padding=(0, 1))
    target_table.add_column("Target Assistant", style="bold")
    target_table.add_column("State", justify="right")

    aaif_label = (
        "[dim]No local skills[/]"
        if not installed_packages
        else ("[green]Compliant[/]" if strict_issues == 0 else f"[yellow]{strict_issues} issue(s)[/]")
    )
    target_table.add_row("Detected Adapters", f"{len(detected)} detected")
    target_table.add_row("Local Skills Loaded", f"{len(installed_packages)} active")
    target_table.add_row("Built-in Catalog", f"{builtin_count} skills")
    target_table.add_row("Strict AAIF Spec", aaif_label)

    layout["metrics"]["targets"].update(
        Panel(target_table, title="Ecosystem & Adapters", box=box.ROUNDED, border_style="magenta")
    )

    # 3. Installed Skills Table
    skills_table = Table(box=box.SIMPLE_HEAVY, expand=True)
    skills_table.add_column("Skill Name", style="bold cyan", no_wrap=True)
    skills_table.add_column("Tokens", justify="right", style="yellow")
    skills_table.add_column("Disclosure Tier", justify="center")
    skills_table.add_column("Security", justify="right")
    skills_table.add_column("Description", style="white")

    if not installed_packages:
        # Show sample of built-ins if no local skills installed in workspace
        builtins = builtin_reg.search("")[:8]
        for b in builtins:
            b_pkg = builtin_reg.get_package(b.name)
            b_rep = auditor.audit_package(b_pkg)
            b_col = "green" if b_rep.score >= 90 else ("yellow" if b_rep.score >= 70 else "red")
            skills_table.add_row(
                b.name,
                f"{b.body_tokens:,}",
                "[green]Progressive[/]" if b_pkg.references or b.body_tokens < 2000 else "[yellow]Monolithic[/]",
                f"[{b_col}]{b_rep.score}/100[/]",
                (b.description[:65] + "...") if len(b.description) > 65 else b.description,
            )
    else:
        for pkg in installed_packages[:12]:
            t_est = pkg.total_tokens
            sec_rep = audit_reports[pkg.skill.name]
            sec_col = "green" if sec_rep.score >= 90 else ("yellow" if sec_rep.score >= 70 else "red")
            tier = "[green]Progressive[/]" if len(pkg.references) > 0 or t_est < 2000 else "[yellow]Monolithic[/]"
            skills_table.add_row(
                pkg.skill.name,
                f"{t_est:,}",
                tier,
                f"[{sec_col}]{sec_rep.score}/100[/]",
                (pkg.skill.description[:65] + "...") if len(pkg.skill.description) > 65 else pkg.skill.description,
            )

    layout["skills"].update(
        Panel(skills_table, title="Active Skills (Progressive Disclosure & Weight)", box=box.ROUNDED)
    )

    # 4. Footer
    footer_text = Text()
    footer_text.append("Commands: ", style="bold")
    footer_text.append("skillforge audit ", style="cyan")
    footer_text.append("| ")
    footer_text.append("skillforge search-remote ", style="cyan")
    footer_text.append("| ")
    footer_text.append("skillforge lsp ", style="cyan")
    footer_text.append("| ")
    footer_text.append("skillforge sign ", style="cyan")
    footer_text.append("  [Press Ctrl+C to exit]", style="dim")

    layout["footer"].update(Panel(footer_text, box=box.ROUNDED))

    return layout


def run_tui(project_dir: Path, watch: bool = False, refresh_interval: float = 2.0) -> None:
    """Run the TUI dashboard in either snapshot (static) or live watch mode."""
    console = Console()
    if not watch:
        layout = render_dashboard(project_dir, console)
        console.print(layout)
        return

    from rich.live import Live

    with Live(render_dashboard(project_dir, console), console=console, screen=True, refresh_per_second=4) as live:
        try:
            while True:
                time.sleep(refresh_interval)
                live.update(render_dashboard(project_dir, console))
        except KeyboardInterrupt:
            pass
