"""Baseline CLI tests for CryptoSpec Phase 0 scaffolding."""

from __future__ import annotations

from typer.testing import CliRunner

from cryptospec import __version__
from cryptospec.cli import app

runner = CliRunner()


def test_cli_version_flag() -> None:
    """--version outputs the package version and exits cleanly."""
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.output.strip() == f"cryptospec {__version__}"


def test_cli_short_version_flag() -> None:
    """-V outputs the package version and exits cleanly."""
    result = runner.invoke(app, ["-V"])
    assert result.exit_code == 0
    assert result.output.strip() == f"cryptospec {__version__}"


def test_cli_help() -> None:
    """--help prints usage text and exits cleanly."""
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "CryptoSpec" in result.output
    assert "--version" in result.output
