"""Rich terminal reporter for human-readable CryptoSpec scan output."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from cryptospec.models import CryptoFinding, PQCStatus, ScanReport, Severity

_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_SEVERITY_STYLES: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "bold blue",
}

_PQC_STYLES: dict[PQCStatus, str] = {
    PQCStatus.BROKEN: "bold red",
    PQCStatus.QUANTUM_VULNERABLE: "bold yellow",
    PQCStatus.SAFE: "bold green",
}


def _format_location(finding: CryptoFinding) -> str:
    loc = finding.location
    if loc.file_path:
        if loc.start_line is not None:
            return f"{loc.file_path}:{loc.start_line}"
        return loc.file_path
    if loc.target:
        return loc.target
    return "<unknown>"


def _sort_findings(findings: list[CryptoFinding]) -> list[CryptoFinding]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 99),
            f.location.file_path or f.location.target or "",
            f.location.start_line or 0,
            f.rule_id,
        ),
    )


def render_terminal_report(report: ScanReport, console: Console | None = None) -> None:
    """Render a ScanReport to the terminal using Rich panels and tables safely."""
    out = console or Console()
    sev_counts = report.severity_counts()
    pqc_counts = report.pqc_counts()

    summary_lines = [
        f"[bold]Target:[/bold] {escape(report.target)}",
        f"[bold]Files Scanned:[/bold] {report.files_scanned}   "
        f"[bold]Total Findings:[/bold] {len(report.findings)}   "
        f"[bold]Safe Assets:[/bold] {len(report.assets)}",
        (
            "[bold]Severity:[/bold] "
            f"[bold red]CRITICAL {sev_counts[Severity.CRITICAL]}[/bold red] · "
            f"[red]HIGH {sev_counts[Severity.HIGH]}[/red] · "
            f"[yellow]MEDIUM {sev_counts[Severity.MEDIUM]}[/yellow] · "
            f"[cyan]LOW {sev_counts[Severity.LOW]}[/cyan] · "
            f"[blue]INFO {sev_counts[Severity.INFO]}[/blue]"
        ),
        (
            "[bold]PQC Readiness:[/bold] "
            f"[bold red]BROKEN {pqc_counts[PQCStatus.BROKEN]}[/bold red] · "
            f"[bold yellow]QUANTUM_VULNERABLE {pqc_counts[PQCStatus.QUANTUM_VULNERABLE]}"
            "[/bold yellow] · "
            f"[bold green]SAFE {pqc_counts[PQCStatus.SAFE]}[/bold green]"
        ),
    ]

    border_style = "green"
    if pqc_counts[PQCStatus.BROKEN] > 0:
        border_style = "red"
    elif pqc_counts[PQCStatus.QUANTUM_VULNERABLE] > 0:
        border_style = "yellow"

    out.print(
        Panel(
            "\n".join(summary_lines),
            title="[bold]CryptoSpec Cryptography Audit[/bold]",
            border_style=border_style,
            expand=False,
        )
    )

    if not report.findings:
        out.print(
            "[bold green]✓ No cryptographic issues detected across scanned files.[/bold green]"
        )
    else:
        table = Table(
            show_header=True,
            header_style="bold white",
            show_lines=True,
            expand=True,
        )
        table.add_column("Rule / CWE", no_wrap=True, min_width=10)
        table.add_column("Severity", justify="center", no_wrap=True, min_width=8)
        table.add_column("PQC Status", justify="center", no_wrap=True, min_width=10)
        table.add_column("Location & Primitive", overflow="fold", ratio=2)
        table.add_column("Why Weak & Remediation", ratio=4)

        for finding in _sort_findings(report.findings):
            rule_text = Text.assemble(
                (finding.rule_id, "bold"),
                "\n",
                (finding.cwe_id or "—", "dim"),
            )
            sev_text = Text(finding.severity.value, style=_SEVERITY_STYLES[finding.severity])
            pqc_text = Text(finding.pqc_status.value, style=_PQC_STYLES[finding.pqc_status])
            loc_text = Text.assemble(
                (_format_location(finding), "cyan"),
                "\n",
                (finding.algorithm, "bold"),
            )
            detail_text = Text.assemble(
                (finding.title, "bold"),
                "\n",
                ("Why weak: ", "dim"),
                finding.why_weak,
                "\n",
                ("Fix: ", "green"),
                finding.remediation,
            )
            table.add_row(rule_text, sev_text, pqc_text, loc_text, detail_text)

        out.print(table)

    if report.errors:
        error_text = Text("\n".join(f"• {err}" for err in report.errors))
        out.print(
            Panel(
                error_text,
                title="[bold yellow]Scan Warnings / Errors[/bold yellow]",
                border_style="yellow",
                expand=False,
            )
        )
