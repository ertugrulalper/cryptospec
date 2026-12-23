"""CLI tests for CryptoSpec."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from cryptospec import __version__
from cryptospec.cli import app

REPO_ROOT = Path(__file__).resolve().parent.parent
CLI_ENV = {"COLUMNS": "160"}
runner = CliRunner()


def test_cli_version_flag() -> None:
    """--version outputs the package version and exits cleanly."""
    result = runner.invoke(app, ["--version"], env=CLI_ENV)
    assert result.exit_code == 0
    assert result.output.strip() == f"cryptospec {__version__}"


def test_cli_short_version_flag() -> None:
    """-V outputs the package version and exits cleanly."""
    result = runner.invoke(app, ["-V"], env=CLI_ENV)
    assert result.exit_code == 0
    assert result.output.strip() == f"cryptospec {__version__}"


def test_cli_help() -> None:
    """--help prints usage text and lists scan-code."""
    result = runner.invoke(app, ["--help"], env=CLI_ENV)
    assert result.exit_code == 0
    assert "CryptoSpec" in result.output
    assert "--version" in result.output
    assert "scan-code" in result.output


def test_cli_scan_code_vulnerable_exits_nonzero_by_default() -> None:
    """scan-code exits with code 1 when actionable findings exist."""
    target = REPO_ROOT / "fixtures" / "vulnerable"
    result = runner.invoke(app, ["scan-code", str(target)], env=CLI_ENV)
    assert result.exit_code == 1
    assert "CryptoSpec Cryptography Audit" in result.output
    assert "CS-PY-001" in result.output
    assert "CS-JS-001" in result.output
    assert "BROKEN" in result.output
    assert "QUANTUM_VULNERABLE" in result.output


def test_cli_scan_code_no_fail_exits_zero() -> None:
    """--no-fail forces exit code 0 even when actionable findings exist."""
    target = REPO_ROOT / "fixtures" / "vulnerable"
    result = runner.invoke(app, ["scan-code", "--no-fail", str(target)], env=CLI_ENV)
    assert result.exit_code == 0
    assert "CS-PY-001" in result.output


def test_cli_scan_code_safe_fixtures_exits_zero() -> None:
    """scan-code reports zero findings and safe assets on compliant fixtures."""
    target = REPO_ROOT / "fixtures" / "safe"
    result = runner.invoke(app, ["scan-code", str(target)], env=CLI_ENV)
    assert result.exit_code == 0
    assert "No cryptographic issues detected" in result.output
    assert "Safe Assets:" in result.output


def test_cli_scan_code_info_only_exits_zero(tmp_path: Path) -> None:
    """INFO-only PQC inventory findings do not trigger non-zero exit code."""
    src = tmp_path / "pqc_only.py"
    src.write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["scan-code", str(src)], env=CLI_ENV)
    assert result.exit_code == 0
    assert "CS-PY-014" in result.output
