"""Command-line interface for CryptoSpec."""

from __future__ import annotations

import io
import os
import stat
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from cryptospec import __version__
from cryptospec.analyzers import (
    DEFAULT_WEB_TIMEOUT,
    MAX_TOKEN_LENGTH,
    CodeAnalyzer,
    JsTsASTAnalyzer,
    PythonASTAnalyzer,
    analyze_token,
    analyze_web_tls,
    scan_code_path,
)
from cryptospec.mcp_server import run_mcp_server
from cryptospec.models import ScanReport
from cryptospec.reporters import (
    render_cbom_json,
    render_fix_prompt,
    render_json_report,
    render_terminal_report,
)


class OutputFormat(StrEnum):
    """Supported CLI output formats across CryptoSpec scan commands."""

    TERMINAL = "terminal"
    JSON = "json"
    CBOM = "cbom"
    PROMPT = "prompt"


app = typer.Typer(
    name="cryptospec",
    help=(
        "AI-native cryptography auditing CLI, lightweight CycloneDX CBOM generator, "
        "and MCP server."
    ),
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"cryptospec {__version__}")
        raise typer.Exit()


def _render_report_text(report: ScanReport, output_format: OutputFormat) -> str:
    """Render a ScanReport to plain UTF-8 text for the requested format."""
    if output_format == OutputFormat.JSON:
        rendered = f"{render_json_report(report)}\n"
    elif output_format == OutputFormat.CBOM:
        rendered = f"{render_cbom_json(report)}\n"
    elif output_format == OutputFormat.PROMPT:
        rendered = render_fix_prompt(report)
    else:
        buffer = io.StringIO()
        plain_console = Console(
            file=buffer,
            force_terminal=False,
            color_system=None,
            no_color=True,
            width=120,
        )
        render_terminal_report(report, console=plain_console)
        rendered = buffer.getvalue()
    return rendered.encode("utf-8", errors="replace").decode("utf-8")


def _write_output_safely(output: Path, content: str, output_format: OutputFormat) -> None:
    """Safely write UTF-8 report content to a regular file without following symlinks."""
    if output.is_symlink():
        typer.echo(
            f"Error: Refusing to overwrite symlink output path: {output}",
            err=True,
        )
        raise typer.Exit(code=2)

    try:
        pre_st = os.lstat(output)
    except FileNotFoundError:
        pre_st = None
    except OSError as exc:
        typer.echo(f"Error: Failed to inspect output path {output}: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    if pre_st is not None:
        if stat.S_ISDIR(pre_st.st_mode):
            typer.echo(
                f"Error: Output path is a directory, not a file: {output}",
                err=True,
            )
            raise typer.Exit(code=2)
        if not stat.S_ISREG(pre_st.st_mode):
            typer.echo(
                f"Error: Refusing to write to non-regular output path: {output}",
                err=True,
            )
            raise typer.Exit(code=2)

    parent = output.parent
    if parent.exists() and not parent.is_dir():
        typer.echo(
            f"Error: Parent path is not a directory: {parent}",
            err=True,
        )
        raise typer.Exit(code=2)

    try:
        if not parent.exists():
            parent.mkdir(parents=True, exist_ok=True)
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        fd = os.open(output, flags, 0o600)
        fd_owned = True
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                typer.echo(
                    f"Error: Refusing to write to non-regular output path: {output}",
                    err=True,
                )
                raise typer.Exit(code=2)
            os.ftruncate(fd, 0)
            fd_owned = False
            with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as handle:
                handle.write(content)
        finally:
            if fd_owned:
                os.close(fd)
    except typer.Exit:
        raise
    except OSError as exc:
        typer.echo(f"Error: Failed to write output to {output}: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    typer.echo(f"Wrote {output_format.value} report to {output}", err=True)


def _emit_report(
    report: ScanReport,
    *,
    output_format: OutputFormat,
    output: Path | None,
) -> None:
    """Emit a ScanReport to stdout or a file with zero ANSI noise on structured outputs."""
    if output is not None:
        content = _render_report_text(report, output_format)
        _write_output_safely(output, content, output_format)
        return

    if output_format == OutputFormat.TERMINAL:
        render_terminal_report(report)
        return

    content = _render_report_text(report, output_format)
    sys.stdout.write(content)
    sys.stdout.flush()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show the CryptoSpec version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """CryptoSpec cryptography auditing toolkit."""
    _ = version


@app.command("scan-code")
def scan_code(
    path: Annotated[
        Path,
        typer.Argument(
            help="File or directory path to statically scan for cryptographic weaknesses.",
            exists=True,
            readable=True,
        ),
    ],
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            case_sensitive=False,
            help="Output format: terminal, json, cbom, or prompt.",
        ),
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Write report output to a UTF-8 file instead of stdout.",
        ),
    ] = None,
    no_fail: Annotated[
        bool,
        typer.Option(
            "--no-fail",
            help="Exit with code 0 even when actionable cryptographic findings are detected.",
        ),
    ] = False,
) -> None:
    """Statically scan Python and JS/TS source code for cryptographic flaws."""
    analyzers: list[CodeAnalyzer] = [PythonASTAnalyzer(), JsTsASTAnalyzer()]
    report = scan_code_path(path, analyzers=analyzers)
    _emit_report(report, output_format=output_format, output=output)
    if not no_fail and report.has_actionable_findings():
        raise typer.Exit(code=1)


@app.command("scan-web")
def scan_web(
    url: Annotated[
        str,
        typer.Argument(
            help="Target http:// or https:// URL to passively audit for TLS and header security.",
        ),
    ],
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            min=0.1,
            help="Network timeout in seconds for passive TLS and HTTP requests.",
        ),
    ] = DEFAULT_WEB_TIMEOUT,
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            case_sensitive=False,
            help="Output format: terminal, json, cbom, or prompt.",
        ),
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Write report output to a UTF-8 file instead of stdout.",
        ),
    ] = None,
    no_fail: Annotated[
        bool,
        typer.Option(
            "--no-fail",
            help="Exit with code 0 even when actionable cryptographic findings are detected.",
        ),
    ] = False,
) -> None:
    """Passively audit a web endpoint's TLS protocol, certificate, HSTS, and cookies."""
    report = analyze_web_tls(url, timeout=timeout)
    _emit_report(report, output_format=output_format, output=output)
    if not no_fail and report.has_actionable_findings():
        raise typer.Exit(code=1)


@app.command("scan-token")
def scan_token(
    token: Annotated[
        str | None,
        typer.Argument(
            help="JWT, JWE, or opaque token to inspect (or '-' to read from stdin).",
        ),
    ] = None,
    stdin: Annotated[
        bool,
        typer.Option(
            "--stdin",
            help="Read the token from standard input to avoid saving it in shell history.",
        ),
    ] = False,
    output_format: Annotated[
        OutputFormat,
        typer.Option(
            "--format",
            "-f",
            case_sensitive=False,
            help="Output format: terminal, json, cbom, or prompt.",
        ),
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Write report output to a UTF-8 file instead of stdout.",
        ),
    ] = None,
    no_fail: Annotated[
        bool,
        typer.Option(
            "--no-fail",
            help="Exit with code 0 even when actionable cryptographic findings are detected.",
        ),
    ] = False,
) -> None:
    """Passively inspect a JWT/JWE or opaque token for structural flaws and entropy."""
    if stdin or token == "-":
        raw_token = sys.stdin.read(MAX_TOKEN_LENGTH + 1)
    elif token is not None:
        raw_token = token
    elif not sys.stdin.isatty():
        raw_token = sys.stdin.read(MAX_TOKEN_LENGTH + 1)
    else:
        typer.echo(
            "Error: Provide a token argument, pass '-', or use --stdin to pipe a token.",
            err=True,
        )
        raise typer.Exit(code=2)

    report = analyze_token(raw_token)
    _emit_report(report, output_format=output_format, output=output)
    if not no_fail and report.has_actionable_findings():
        raise typer.Exit(code=1)


@app.command("mcp")
def mcp_command(
    root: Annotated[
        Path | None,
        typer.Option(
            "--root",
            "-r",
            help=(
                "Workspace directory boundary restricting audit_path and generate_cbom "
                "to files inside this directory (defaults to the current working directory; "
                "pass --root / to allow full filesystem access)."
            ),
        ),
    ] = None,
    allow_private_ips: Annotated[
        bool,
        typer.Option(
            "--allow-private-ips",
            help=(
                "Allow audit_web_tls to connect to loopback, private, link-local, "
                "and internal IP addresses (blocked by default for SSRF protection)."
            ),
        ),
    ] = False,
) -> None:
    """Run the CryptoSpec MCP server over stdio for AI coding agents."""
    target_root = root if root is not None else Path.cwd()
    if not target_root.exists():
        typer.echo(f"Error: --root path does not exist: {target_root}", err=True)
        raise typer.Exit(code=2)
    if not target_root.is_dir():
        typer.echo(f"Error: --root path is not a directory: {target_root}", err=True)
        raise typer.Exit(code=2)
    try:
        resolved_root = target_root.resolve(strict=True)
    except OSError as exc:
        typer.echo(f"Error: Unable to resolve --root path {target_root}: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    run_mcp_server(
        allowed_root=resolved_root,
        allow_private_ips=allow_private_ips,
    )
