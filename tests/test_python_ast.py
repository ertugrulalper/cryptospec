"""Unit tests for the Python AST cryptography analyzer."""

from __future__ import annotations

from pathlib import Path

import pytest

from cryptospec.analyzers import PythonASTAnalyzer, discover_files, scan_code_path
from cryptospec.models import CryptoFinding, PQCStatus, Severity

REPO_ROOT = Path(__file__).resolve().parent.parent
VULN_DIR = REPO_ROOT / "fixtures" / "vulnerable"
SAFE_DIR = REPO_ROOT / "fixtures" / "safe"
SAFE_PY_FIXTURES = sorted(SAFE_DIR.glob("*.py"))


def _summary_tuples(
    findings: list[CryptoFinding],
) -> list[tuple[str, Severity, PQCStatus, int | None]]:
    return [
        (f.rule_id, f.severity, f.pqc_status, f.location.start_line)
        for f in findings
    ]


def test_python_hashing_and_passwords_true_positives() -> None:
    analyzer = PythonASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "hashing_passwords.py")

    assert _summary_tuples(findings) == [
        ("CS-PY-001", Severity.MEDIUM, PQCStatus.BROKEN, 13),
        ("CS-PY-001", Severity.HIGH, PQCStatus.BROKEN, 18),
        ("CS-PY-001", Severity.MEDIUM, PQCStatus.BROKEN, 23),
        ("CS-PY-002", Severity.CRITICAL, PQCStatus.BROKEN, 28),
        ("CS-PY-003", Severity.HIGH, PQCStatus.BROKEN, 33),
        ("CS-PY-003", Severity.HIGH, PQCStatus.BROKEN, 38),
    ]
    assert findings[0].algorithm == "MD5"
    assert findings[1].algorithm == "SHA-1"
    assert findings[2].algorithm == "MD5"
    assert findings[3].algorithm == "SHA256"


def test_python_symmetric_ciphers_true_positives() -> None:
    analyzer = PythonASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "symmetric_ciphers.py")

    assert _summary_tuples(findings) == [
        ("CS-PY-004", Severity.CRITICAL, PQCStatus.BROKEN, 16),
        ("CS-PY-005", Severity.HIGH, PQCStatus.BROKEN, 22),
        ("CS-PY-004", Severity.HIGH, PQCStatus.BROKEN, 29),
        ("CS-PY-004", Severity.CRITICAL, PQCStatus.BROKEN, 36),
        ("CS-PY-004", Severity.HIGH, PQCStatus.BROKEN, 43),
        ("CS-PY-006", Severity.HIGH, PQCStatus.BROKEN, 50),
        ("CS-PY-006", Severity.HIGH, PQCStatus.BROKEN, 57),
        ("CS-PY-006", Severity.CRITICAL, PQCStatus.BROKEN, 65),
    ]
    assert [f.algorithm for f in findings[:5]] == [
        "DES",
        "AES-ECB",
        "3DES",
        "RC4",
        "Blowfish",
    ]


def test_python_insecure_random_true_positives() -> None:
    analyzer = PythonASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "insecure_random.py")

    assert _summary_tuples(findings) == [
        ("CS-PY-007", Severity.HIGH, PQCStatus.BROKEN, 12),
        ("CS-PY-007", Severity.HIGH, PQCStatus.BROKEN, 17),
        ("CS-PY-007", Severity.HIGH, PQCStatus.BROKEN, 22),
        ("CS-PY-007", Severity.HIGH, PQCStatus.BROKEN, 27),
    ]


def test_python_jwt_misconfig_true_positives() -> None:
    analyzer = PythonASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "jwt_misconfig.py")

    assert _summary_tuples(findings) == [
        ("CS-PY-008", Severity.CRITICAL, PQCStatus.BROKEN, 14),
        ("CS-PY-009", Severity.CRITICAL, PQCStatus.BROKEN, 19),
        ("CS-PY-010", Severity.MEDIUM, PQCStatus.BROKEN, 28),
        ("CS-PY-011", Severity.CRITICAL, PQCStatus.BROKEN, 34),
        ("CS-PY-011", Severity.CRITICAL, PQCStatus.BROKEN, 39),
    ]


def test_python_timing_attacks_true_positives() -> None:
    analyzer = PythonASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "timing_attacks.py")

    assert _summary_tuples(findings) == [
        ("CS-PY-012", Severity.MEDIUM, PQCStatus.BROKEN, 12),
        ("CS-PY-012", Severity.MEDIUM, PQCStatus.BROKEN, 17),
        ("CS-PY-012", Severity.MEDIUM, PQCStatus.BROKEN, 23),
        ("CS-PY-012", Severity.MEDIUM, PQCStatus.BROKEN, 28),
    ]


def test_python_asymmetric_and_pqc_tracking() -> None:
    analyzer = PythonASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "asymmetric_pqc.py")

    assert _summary_tuples(findings) == [
        ("CS-PY-013", Severity.HIGH, PQCStatus.BROKEN, 14),
        ("CS-PY-013", Severity.HIGH, PQCStatus.BROKEN, 19),
        ("CS-PY-014", Severity.INFO, PQCStatus.QUANTUM_VULNERABLE, 24),
        ("CS-PY-014", Severity.INFO, PQCStatus.QUANTUM_VULNERABLE, 29),
        ("CS-PY-014", Severity.INFO, PQCStatus.QUANTUM_VULNERABLE, 37),
    ]
    assert findings[0].algorithm == "RSA-1024"
    assert findings[1].algorithm == "DSA"
    assert findings[2].algorithm == "RSA-2048"
    assert findings[3].algorithm == "ECC-SECP256R1"
    assert findings[4].algorithm == "ECDH"
    assert "ML-KEM" in findings[2].remediation or "ML-DSA" in findings[2].remediation


@pytest.mark.parametrize(
    "fixture_path",
    SAFE_PY_FIXTURES,
    ids=lambda path: path.name,
)
def test_python_safe_fixtures_have_zero_false_positives(fixture_path: Path) -> None:
    analyzer = PythonASTAnalyzer()
    findings = analyzer.analyze_file(fixture_path)
    assert findings == [], f"Unexpected findings in safe fixture {fixture_path.name}: {findings}"


def test_python_usedforsecurity_false_is_ignored() -> None:
    analyzer = PythonASTAnalyzer()
    source = "import hashlib\nchecksum = hashlib.md5(b'data', usedforsecurity=False).hexdigest()\n"
    assert analyzer.analyze_source(source, "checksum.py") == []


def test_python_syntax_error_handled_gracefully() -> None:
    analyzer = PythonASTAnalyzer()
    assert analyzer.analyze_source("def broken_func(:\n    pass\n", "broken.py") == []


def test_file_discovery_skips_ignored_directories(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    for ignored in (".git", ".venv", "node_modules", "__pycache__"):
        d = tmp_path / ignored
        d.mkdir()
        (d / "ignored.py").write_text("import hashlib\nhashlib.md5(b'y')\n", encoding="utf-8")

    discovered = discover_files(tmp_path, frozenset({".py"}))
    assert discovered == [tmp_path / "app.py"]

    report = scan_code_path(tmp_path, analyzers=[PythonASTAnalyzer()])
    assert report.files_scanned == 1
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "CS-PY-001"
