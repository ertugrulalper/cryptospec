"""Command-line interface for CryptoSpec."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated

import typer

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
    render_terminal_report(report)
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
    render_terminal_report(report)
    if not no_fail and report.has_actionable_findings():
        raise typer.Exit(code=1)
