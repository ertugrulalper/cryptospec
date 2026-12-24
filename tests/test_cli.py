"""CLI tests for CryptoSpec."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from cryptospec import __version__
from cryptospec.cli import app
from cryptospec.models import (
    CryptoAsset,
    CryptoCategory,
    CryptoFinding,
    Location,
    PQCStatus,
    ScanReport,
    Severity,
    TLSMetadata,
)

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
    """--help prints usage text and lists scan-code, scan-web, and scan-token."""
    result = runner.invoke(app, ["--help"], env=CLI_ENV)
    assert result.exit_code == 0
    assert "CryptoSpec" in result.output
    assert "--version" in result.output
    assert "scan-code" in result.output
    assert "scan-web" in result.output
    assert "scan-token" in result.output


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


def test_cli_scan_web_actionable_and_no_fail() -> None:
    """scan-web passes --timeout, renders metadata, and respects --no-fail."""
    mock_report = ScanReport(
        target="https://example.test:443",
        scan_type="web",
        tls_metadata=TLSMetadata(
            url="https://example.test:443",
            scheme="https",
            host="example.test",
            port=443,
            protocol_version="TLSv1.0",
            cipher_suite="RC4-SHA",
            has_pfs=False,
            http_status=200,
        ),
        findings=[
            CryptoFinding(
                rule_id="CS-TLS-002",
                title="Deprecated TLS/SSL Protocol Version (TLSv1.0)",
                severity=Severity.CRITICAL,
                pqc_status=PQCStatus.BROKEN,
                category=CryptoCategory.PROTOCOL,
                cwe_id="CWE-327",
                algorithm="TLSv1.0",
                location=Location(target="https://example.test:443", component="TLS Handshake"),
                why_weak="TLSv1.0 is deprecated.",
                remediation="Enforce TLS 1.3.",
                ai_fix_prompt="Upgrade TLS configuration to TLS 1.3.",
            )
        ],
    )

    with patch("cryptospec.cli.analyze_web_tls", return_value=mock_report) as mock_fn:
        res_fail = runner.invoke(
            app,
            ["scan-web", "https://example.test", "--timeout", "4.5"],
            env=CLI_ENV,
        )
        assert res_fail.exit_code == 1
        assert "CS-TLS-002" in res_fail.output
        assert "Passive TLS & HTTP Metadata" in res_fail.output
        mock_fn.assert_called_once_with("https://example.test", timeout=4.5)

    with patch("cryptospec.cli.analyze_web_tls", return_value=mock_report):
        res_ok = runner.invoke(
            app,
            ["scan-web", "--no-fail", "https://example.test"],
            env=CLI_ENV,
        )
        assert res_ok.exit_code == 0


def test_cli_scan_web_safe_exits_zero() -> None:
    """scan-web exits 0 when no actionable findings are present."""
    safe_report = ScanReport(
        target="https://safe.test:443",
        scan_type="web",
        tls_metadata=TLSMetadata(
            url="https://safe.test:443",
            scheme="https",
            host="safe.test",
            port=443,
            protocol_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            has_pfs=True,
            cert_verified=True,
            http_status=200,
            hsts_header="max-age=31536000",
        ),
        assets=[
            CryptoAsset(
                algorithm="TLS 1.3",
                category=CryptoCategory.PROTOCOL,
                pqc_status=PQCStatus.SAFE,
                location=Location(target="https://safe.test:443", component="TLS Handshake"),
            )
        ],
    )
    with patch("cryptospec.cli.analyze_web_tls", return_value=safe_report):
        result = runner.invoke(app, ["scan-web", "https://safe.test"], env=CLI_ENV)
    assert result.exit_code == 0
    assert "No cryptographic issues detected on target endpoint" in result.output


def test_cli_scan_token_positional_stdin_and_masking() -> None:
    """scan-token supports positional arg, --stdin, '-', --no-fail, and masks raw tokens."""
    # Weak timestamp token -> exit code 1
    res_weak = runner.invoke(app, ["scan-token", "1717243200"], env=CLI_ENV)
    assert res_weak.exit_code == 1
    assert "CS-TOK-010" in res_weak.output
    assert "1717243200" not in res_weak.output
    assert "<redacted>" in res_weak.output

    # --no-fail -> exit code 0
    res_no_fail = runner.invoke(app, ["scan-token", "--no-fail", "1717243200"], env=CLI_ENV)
    assert res_no_fail.exit_code == 0

    # High-entropy token via --stdin -> exit code 0 and masked
    strong_token = "9f4a2e8c1b7d0365ae418c2f6d0b5a9e7712b4c8d0e3f6a1"
    res_stdin = runner.invoke(
        app,
        ["scan-token", "--stdin"],
        input=f"{strong_token}\n",
        env=CLI_ENV,
    )
    assert res_stdin.exit_code == 0
    assert "No cryptographic issues detected for inspected token" in res_stdin.output
    assert strong_token not in res_stdin.output
    assert "9f4a...f6a1" in res_stdin.output

    # Dash '-' reads from stdin
    res_dash = runner.invoke(app, ["scan-token", "-"], input=f"{strong_token}\n", env=CLI_ENV)
    assert res_dash.exit_code == 0
    assert strong_token not in res_dash.output

    # Oversized stdin input is bounded and rejected cleanly without leaking
    oversized = "A" * 70_000
    res_huge = runner.invoke(app, ["scan-token", "--stdin"], input=oversized, env=CLI_ENV)
    assert res_huge.exit_code == 0
    assert "exceeds maximum supported length" in res_huge.output
    assert "<redacted>" in res_huge.output
