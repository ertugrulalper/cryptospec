"""CLI tests for CryptoSpec."""

from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from unittest.mock import patch

import pytest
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
CLI_ENV: dict[str, str] = {
    "NO_COLOR": "1",
    "TERM": "dumb",
    "COLUMNS": "120",
    "FORCE_COLOR": "",
    "CLICOLOR_FORCE": "",
}
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
runner = CliRunner()


def _strip_ansi(text: str) -> str:
    """Strip ANSI CSI escape sequences for deterministic CLI text assertions."""
    return _ANSI_ESCAPE_RE.sub("", text)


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
    """--help prints usage text and lists scan-code, scan-web, scan-token, and mcp."""
    result = runner.invoke(app, ["--help"], env=CLI_ENV)
    assert result.exit_code == 0
    plain_output = _strip_ansi(result.output)
    assert "CryptoSpec" in plain_output
    assert "--version" in plain_output
    assert "scan-code" in plain_output
    assert "scan-web" in plain_output
    assert "scan-token" in plain_output
    assert "mcp" in plain_output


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


def test_cli_scan_code_formats_and_zero_ansi_stdout() -> None:
    """scan-code supports json, cbom, and prompt on clean stdout with zero ANSI escapes."""
    target = REPO_ROOT / "fixtures" / "vulnerable"

    # --format json (actionable -> exit code 1)
    res_json = runner.invoke(app, ["scan-code", str(target), "--format", "json"], env=CLI_ENV)
    assert res_json.exit_code == 1
    assert "\x1b" not in res_json.stdout
    parsed_report = ScanReport.model_validate_json(res_json.stdout)
    assert parsed_report.scan_type == "code"
    assert len(parsed_report.findings) > 0

    # --format cbom with --no-fail -> exit code 0 and valid CycloneDX v1.6 JSON
    res_cbom = runner.invoke(
        app,
        ["scan-code", str(target), "-f", "cbom", "--no-fail"],
        env=CLI_ENV,
    )
    assert res_cbom.exit_code == 0
    assert "\x1b" not in res_cbom.stdout
    cbom = json.loads(res_cbom.stdout)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) > 0
    assert len(cbom["vulnerabilities"]) > 0

    # --format prompt -> clean Markdown on stdout with zero ANSI escapes
    res_prompt = runner.invoke(
        app,
        ["scan-code", str(target), "--format", "prompt", "--no-fail"],
        env=CLI_ENV,
    )
    assert res_prompt.exit_code == 0
    assert "\x1b" not in res_prompt.stdout
    assert res_prompt.stdout.startswith("# CryptoSpec Cryptographic Remediation Prompt")
    assert "## Priority: CRITICAL" in res_prompt.stdout


def test_cli_scan_web_formats_and_output_file(tmp_path: Path) -> None:
    """scan-web supports --format json/cbom/prompt and --output with clean stdout."""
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
            cert_subject="CN=example.test",
            cert_issuer="CN=Example CA",
            cert_signature_algorithm="sha256WithRSAEncryption",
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

    cbom_file = tmp_path / "nested" / "web-cbom.json"
    with patch("cryptospec.cli.analyze_web_tls", return_value=mock_report):
        res_file = runner.invoke(
            app,
            ["scan-web", "https://example.test", "--format", "cbom", "--output", str(cbom_file)],
            env=CLI_ENV,
        )
    assert res_file.exit_code == 1
    assert res_file.stdout == ""
    assert "Wrote cbom report" in res_file.stderr
    written_cbom = json.loads(cbom_file.read_text(encoding="utf-8"))
    assert written_cbom["bomFormat"] == "CycloneDX"
    assert written_cbom["specVersion"] == "1.6"

    with patch("cryptospec.cli.analyze_web_tls", return_value=mock_report):
        res_json = runner.invoke(
            app,
            ["scan-web", "https://example.test", "-f", "json", "--no-fail"],
            env=CLI_ENV,
        )
    assert res_json.exit_code == 0
    assert "\x1b" not in res_json.stdout
    assert ScanReport.model_validate_json(res_json.stdout).scan_type == "web"

    with patch("cryptospec.cli.analyze_web_tls", return_value=mock_report):
        res_prompt = runner.invoke(
            app,
            ["scan-web", "https://example.test", "-f", "prompt", "--no-fail"],
            env=CLI_ENV,
        )
    assert res_prompt.exit_code == 0
    assert "\x1b" not in res_prompt.stdout
    assert "`CS-TLS-002`" in res_prompt.stdout


def test_cli_scan_token_formats_and_output_file(tmp_path: Path) -> None:
    """scan-token supports --format json/cbom/prompt and --output without leaking raw tokens."""
    raw_token = "1717243200"

    res_cbom = runner.invoke(
        app,
        ["scan-token", raw_token, "--format", "cbom"],
        env=CLI_ENV,
    )
    assert res_cbom.exit_code == 1
    assert "\x1b" not in res_cbom.stdout
    assert raw_token not in res_cbom.stdout
    cbom = json.loads(res_cbom.stdout)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["metadata"]["component"]["type"] == "data"

    prompt_file = tmp_path / "token-fix.md"
    res_prompt = runner.invoke(
        app,
        ["scan-token", raw_token, "-f", "prompt", "-o", str(prompt_file), "--no-fail"],
        env=CLI_ENV,
    )
    assert res_prompt.exit_code == 0
    assert res_prompt.stdout == ""
    assert "Wrote prompt report" in res_prompt.stderr
    content = prompt_file.read_text(encoding="utf-8")
    assert raw_token not in content
    assert "`CS-TOK-010`" in content

    res_json = runner.invoke(
        app,
        ["scan-token", raw_token, "-f", "json", "--no-fail"],
        env=CLI_ENV,
    )
    assert res_json.exit_code == 0
    assert "\x1b" not in res_json.stdout
    assert raw_token not in res_json.stdout
    assert ScanReport.model_validate_json(res_json.stdout).scan_type == "token"


def test_cli_output_file_terminal_and_safety_guards(tmp_path: Path) -> None:
    """--output writes plain UTF-8 for terminal format and refuses symlinks or directories."""
    safe_dir = REPO_ROOT / "fixtures" / "safe"

    # Terminal format to --output strips ANSI codes
    term_file = tmp_path / "report.txt"
    res_term = runner.invoke(
        app,
        ["scan-code", str(safe_dir), "--format", "terminal", "--output", str(term_file)],
        env=CLI_ENV,
    )
    assert res_term.exit_code == 0
    assert res_term.stdout == ""
    assert "Wrote terminal report" in res_term.stderr
    term_text = term_file.read_text(encoding="utf-8")
    assert "\x1b" not in term_text
    assert "CryptoSpec Cryptography Audit" in term_text

    # Symlink output path is rejected without overwriting target
    victim = tmp_path / "victim.txt"
    victim.write_text("DO_NOT_OVERWRITE", encoding="utf-8")
    symlink_out = tmp_path / "out-link.json"
    symlink_out.symlink_to(victim)

    res_symlink = runner.invoke(
        app,
        ["scan-code", str(safe_dir), "--format", "json", "--output", str(symlink_out)],
        env=CLI_ENV,
    )
    assert res_symlink.exit_code == 2
    assert "symlink" in res_symlink.stderr.lower()
    assert victim.read_text(encoding="utf-8") == "DO_NOT_OVERWRITE"

    # Directory output path is rejected cleanly
    out_dir = tmp_path / "existing_dir"
    out_dir.mkdir()
    res_dir = runner.invoke(
        app,
        ["scan-code", str(safe_dir), "--format", "json", "--output", str(out_dir)],
        env=CLI_ENV,
    )
    assert res_dir.exit_code == 2
    assert "directory" in res_dir.stderr.lower()


def test_cli_mcp_help_and_root_validation(tmp_path: Path) -> None:
    """cryptospec mcp exposes --root and --allow-private-ips and validates --root strictly."""
    help_res = runner.invoke(app, ["mcp", "--help"], env=CLI_ENV)
    assert help_res.exit_code == 0
    plain_help = _strip_ansi(help_res.output)
    assert "--root" in plain_help
    assert "--allow-private-ips" in plain_help

    # Non-existent --root fails cleanly on stderr with exit code 2
    missing_dir = tmp_path / "does_not_exist"
    with patch("cryptospec.cli.run_mcp_server") as mock_run:
        res_missing = runner.invoke(app, ["mcp", "--root", str(missing_dir)], env=CLI_ENV)
    assert res_missing.exit_code == 2
    assert res_missing.stdout == ""
    assert "does not exist" in res_missing.stderr.lower()
    mock_run.assert_not_called()

    # File path as --root fails cleanly on stderr with exit code 2
    not_a_dir = tmp_path / "plain.txt"
    not_a_dir.write_text("hello", encoding="utf-8")
    with patch("cryptospec.cli.run_mcp_server") as mock_run:
        res_file = runner.invoke(app, ["mcp", "-r", str(not_a_dir)], env=CLI_ENV)
    assert res_file.exit_code == 2
    assert res_file.stdout == ""
    assert "not a directory" in res_file.stderr.lower()
    mock_run.assert_not_called()

    # Valid --root and --allow-private-ips forward cleanly to run_mcp_server
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    with patch("cryptospec.cli.run_mcp_server") as mock_run:
        res_ok = runner.invoke(
            app,
            ["mcp", "--root", str(workspace), "--allow-private-ips"],
            env=CLI_ENV,
        )
    assert res_ok.exit_code == 0
    assert res_ok.stdout == ""
    mock_run.assert_called_once_with(
        allowed_root=workspace.resolve(strict=True),
        allow_private_ips=True,
    )


def test_cli_mcp_defaults_root_to_cwd_and_allows_root_slash(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """cryptospec mcp defaults --root to cwd; passing --root / opts into full access."""
    monkeypatch.chdir(tmp_path)
    with patch("cryptospec.cli.run_mcp_server") as mock_run:
        res_default = runner.invoke(app, ["mcp"], env=CLI_ENV)
    assert res_default.exit_code == 0
    mock_run.assert_called_once_with(
        allowed_root=tmp_path.resolve(strict=True),
        allow_private_ips=False,
    )

    with patch("cryptospec.cli.run_mcp_server") as mock_run:
        res_root = runner.invoke(app, ["mcp", "--root", "/"], env=CLI_ENV)
    assert res_root.exit_code == 0
    mock_run.assert_called_once_with(
        allowed_root=Path("/").resolve(strict=True),
        allow_private_ips=False,
    )


def test_cli_output_rejects_fifo_sets_0600_and_handles_surrogates(tmp_path: Path) -> None:
    """--output rejects FIFOs without blocking, creates 0o600 files, and handles surrogates."""
    safe_dir = REPO_ROOT / "fixtures" / "safe"

    # Regular output file is created with 0o600 permissions
    out_file = tmp_path / "secure.json"
    res_ok = runner.invoke(
        app,
        ["scan-code", str(safe_dir), "--format", "json", "--output", str(out_file)],
        env=CLI_ENV,
    )
    assert res_ok.exit_code == 0
    if os.name == "posix":
        assert stat.S_IMODE(out_file.stat().st_mode) == 0o600

    # FIFO path is rejected cleanly without blocking
    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "output.fifo"
        os.mkfifo(fifo_path)
        res_fifo = runner.invoke(
            app,
            ["scan-code", str(safe_dir), "--format", "json", "--output", str(fifo_path)],
            env=CLI_ENV,
        )
        assert res_fifo.exit_code == 2
        assert "non-regular" in res_fifo.stderr.lower()

    # Surrogate characters in report fields never crash CLI UTF-8 writes
    surrogate_report = ScanReport(
        target="bad\ud800.py",
        scan_type="code",
        files_scanned=1,
        errors=["Failed to read bad\ud800.py"],
    )
    surrogate_out = tmp_path / "surrogate.md"
    with patch("cryptospec.cli.scan_code_path", return_value=surrogate_report):
        res_surr = runner.invoke(
            app,
            ["scan-code", str(safe_dir), "--format", "prompt", "--output", str(surrogate_out)],
            env=CLI_ENV,
        )
    assert res_surr.exit_code == 0
    written = surrogate_out.read_text(encoding="utf-8")
    assert "bad?.py" in written
