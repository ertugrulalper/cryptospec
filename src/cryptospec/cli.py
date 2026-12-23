"""Command-line interface for CryptoSpec."""

from __future__ import annotations

from typing import Annotated

import typer

from cryptospec import __version__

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


@app.callback(invoke_without_command=True)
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
