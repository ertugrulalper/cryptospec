"""Rich terminal reporter for human-readable CryptoSpec scan output."""

from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from cryptospec.models import (
    CryptoFinding,
    PQCStatus,
    ScanReport,
    Severity,
    TLSMetadata,
    TokenMetadata,
)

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
    if loc.target and loc.component:
        return f"{loc.target} ({loc.component})"
    if loc.target:
        return loc.target
    if loc.component:
        return loc.component
    return "<unknown>"


def _sort_findings(findings: list[CryptoFinding]) -> list[CryptoFinding]:
    return sorted(
        findings,
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 99),
            f.location.file_path or f.location.target or "",
            f.location.start_line or 0,
            f.location.component or "",
            f.rule_id,
        ),
    )


def _render_tls_metadata_panel(meta: TLSMetadata, out: Console) -> None:
    lines: list[str] = [
        f"[bold]Endpoint:[/bold] {escape(meta.url)}   "
        f"[bold]HTTP Status:[/bold] {meta.http_status if meta.http_status is not None else '—'}"
    ]
    if meta.protocol_version or meta.cipher_suite:
        pfs_str = "Yes" if meta.has_pfs is True else ("No" if meta.has_pfs is False else "—")
        bits_str = f" ({meta.cipher_bits}-bit)" if meta.cipher_bits else ""
        lines.append(
            f"[bold]TLS Protocol:[/bold] {escape(meta.protocol_version or '—')}   "
            f"[bold]Cipher:[/bold] {escape(meta.cipher_suite or '—')}{escape(bits_str)}   "
            f"[bold]PFS:[/bold] {pfs_str}"
        )
    if meta.cert_subject or meta.cert_key_type:
        verified_str = (
            "[bold green]Verified[/bold green]"
            if meta.cert_verified is True
            else ("[bold red]Failed[/bold red]" if meta.cert_verified is False else "—")
        )
        key_str = meta.cert_key_type or "—"
        if meta.cert_key_bits:
            key_str = f"{key_str} ({meta.cert_key_bits}-bit)"
        lines.append(
            f"[bold]Certificate:[/bold] {verified_str}   "
            f"[bold]Key:[/bold] {escape(key_str)}   "
            f"[bold]Signature:[/bold] {escape(meta.cert_signature_algorithm or '—')}"
        )
        if meta.cert_subject:
            lines.append(f"[bold]Subject:[/bold] {escape(meta.cert_subject)}")
        if meta.cert_not_after:
            days_part = (
                f" ({meta.cert_days_remaining}d remaining)"
                if meta.cert_days_remaining is not None
                else ""
            )
            lines.append(
                f"[bold]Expires:[/bold] {escape(meta.cert_not_after)}{escape(days_part)}"
            )
    hsts_display = escape(meta.hsts_header) if meta.hsts_header else "Not set"
    lines.append(
        f"[bold]HSTS:[/bold] {hsts_display}   "
        f"[bold]Cookies Inspected:[/bold] {meta.cookies_inspected}"
    )
    if meta.redirect_note:
        lines.append(f"[bold]Redirect:[/bold] {escape(meta.redirect_note)}")

    out.print(
        Panel(
            "\n".join(lines),
            title="[bold]Passive TLS & HTTP Metadata[/bold]",
            border_style="cyan",
            expand=False,
        )
    )


def _render_token_metadata_panel(meta: TokenMetadata, out: Console) -> None:
    lines: list[str] = [
        f"[bold]Token Preview:[/bold] {escape(meta.masked_token)}   "
        f"[bold]Type:[/bold] {escape(meta.token_type)}   "
        f"[bold]Length:[/bold] {meta.length} chars",
        f"[bold]Alphabet:[/bold] {escape(meta.alphabet_name)}   "
        f"[bold]Shannon Entropy:[/bold] {meta.shannon_bits_per_char:.3f} bits/char "
        f"({meta.total_shannon_bits:.1f} total bits)   "
        f"[bold]Effective Entropy:[/bold] ~{meta.effective_entropy_bits:.1f} bits",
    ]
    if meta.jwt_algorithm:
        lines.append(f"[bold]JOSE Algorithm:[/bold] {escape(meta.jwt_algorithm)}")
    if meta.jwt_header_keys:
        lines.append(
            f"[bold]Header Keys:[/bold] {escape(', '.join(meta.jwt_header_keys))}"
        )
    if meta.jwt_claim_keys:
        lines.append(
            f"[bold]Claim Keys:[/bold] {escape(', '.join(meta.jwt_claim_keys))}"
        )
    if meta.jwt_expires_at:
        lines.append(f"[bold]Expires At (UTC):[/bold] {escape(meta.jwt_expires_at)}")

    out.print(
        Panel(
            "\n".join(lines),
            title="[bold]Token & Entropy Summary[/bold]",
            border_style="cyan",
            expand=False,
        )
    )


def render_terminal_report(report: ScanReport, console: Console | None = None) -> None:
    """Render a ScanReport to the terminal using Rich panels and tables safely."""
    out = console or Console()
    sev_counts = report.severity_counts()
    pqc_counts = report.pqc_counts()

    if report.scan_type == "code":
        metrics_line = (
            f"[bold]Files Scanned:[/bold] {report.files_scanned}   "
            f"[bold]Total Findings:[/bold] {len(report.findings)}   "
            f"[bold]Safe Assets:[/bold] {len(report.assets)}"
        )
    else:
        scan_label = "Web TLS & HTTP" if report.scan_type == "web" else "Token & JWT"
        metrics_line = (
            f"[bold]Scan Type:[/bold] {scan_label}   "
            f"[bold]Total Findings:[/bold] {len(report.findings)}   "
            f"[bold]Safe Assets:[/bold] {len(report.assets)}"
        )

    summary_lines = [
        f"[bold]Target:[/bold] {escape(report.target)}",
        metrics_line,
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
    if (
        pqc_counts[PQCStatus.BROKEN] > 0
        or sev_counts[Severity.CRITICAL] > 0
        or sev_counts[Severity.HIGH] > 0
    ):
        border_style = "red"
    elif (
        pqc_counts[PQCStatus.QUANTUM_VULNERABLE] > 0
        or sev_counts[Severity.MEDIUM] > 0
    ):
        border_style = "yellow"

    out.print(
        Panel(
            "\n".join(summary_lines),
            title="[bold]CryptoSpec Cryptography Audit[/bold]",
            border_style=border_style,
            expand=False,
        )
    )

    if report.tls_metadata is not None:
        _render_tls_metadata_panel(report.tls_metadata, out)
    if report.token_metadata is not None:
        _render_token_metadata_panel(report.token_metadata, out)

    if not report.findings:
        if report.scan_type == "web":
            ok_msg = "✓ No cryptographic issues detected on target endpoint."
        elif report.scan_type == "token":
            ok_msg = "✓ No cryptographic issues detected for inspected token."
        else:
            ok_msg = "✓ No cryptographic issues detected across scanned files."
        out.print(f"[bold green]{ok_msg}[/bold green]")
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
