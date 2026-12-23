"""Command-line interface for CryptoSpec."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from cryptospec import __version__
from cryptospec.analyzers import CodeAnalyzer, JsTsASTAnalyzer, PythonASTAnalyzer, scan_code_path
from cryptospec.reporters import render_terminal_report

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
    render_terminal_report(report)
    if not no_fail and report.has_actionable_findings():
        raise typer.Exit(code=1)
