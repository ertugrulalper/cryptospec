"""Unit tests for the Tree-sitter JavaScript/TypeScript cryptography analyzer."""

from __future__ import annotations

from pathlib import Path

import pytest

from cryptospec.analyzers import JsTsASTAnalyzer
from cryptospec.models import CryptoFinding, PQCStatus, Severity

REPO_ROOT = Path(__file__).resolve().parent.parent
VULN_DIR = REPO_ROOT / "fixtures" / "vulnerable"
SAFE_DIR = REPO_ROOT / "fixtures" / "safe"
SAFE_JS_TS_FIXTURES = sorted([*SAFE_DIR.glob("*.js"), *SAFE_DIR.glob("*.ts")])


def _summary_tuples(
    findings: list[CryptoFinding],
) -> list[tuple[str, Severity, PQCStatus, int | None]]:
    return [
        (f.rule_id, f.severity, f.pqc_status, f.location.start_line)
        for f in findings
    ]


def test_js_hashing_and_passwords_true_positives() -> None:
    analyzer = JsTsASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "hashing_passwords.js")

    assert _summary_tuples(findings) == [
        ("CS-JS-001", Severity.MEDIUM, PQCStatus.BROKEN, 7),
        ("CS-JS-001", Severity.HIGH, PQCStatus.BROKEN, 12),
        ("CS-JS-002", Severity.CRITICAL, PQCStatus.BROKEN, 17),
        ("CS-JS-003", Severity.HIGH, PQCStatus.BROKEN, 22),
    ]
    assert findings[0].algorithm == "MD5"
    assert findings[1].algorithm == "SHA-1"
    assert findings[2].algorithm == "SHA256"


def test_js_symmetric_ciphers_true_positives() -> None:
    analyzer = JsTsASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "symmetric_ciphers.js")

    assert _summary_tuples(findings) == [
        ("CS-JS-005", Severity.HIGH, PQCStatus.BROKEN, 10),
        ("CS-JS-004", Severity.CRITICAL, PQCStatus.BROKEN, 16),
        ("CS-JS-004", Severity.HIGH, PQCStatus.BROKEN, 22),
        ("CS-JS-004", Severity.CRITICAL, PQCStatus.BROKEN, 28),
        ("CS-JS-004", Severity.HIGH, PQCStatus.BROKEN, 34),
        ("CS-JS-006", Severity.HIGH, PQCStatus.BROKEN, 40),
        ("CS-JS-006", Severity.HIGH, PQCStatus.BROKEN, 46),
        ("CS-JS-006", Severity.CRITICAL, PQCStatus.BROKEN, 52),
    ]
    assert [f.algorithm for f in findings[:5]] == [
        "AES-ECB",
        "DES",
        "3DES",
        "RC4",
        "Blowfish",
    ]


def test_ts_insecure_random_true_positives() -> None:
    analyzer = JsTsASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "insecure_random.ts")

    assert _summary_tuples(findings) == [
        ("CS-JS-007", Severity.HIGH, PQCStatus.BROKEN, 5),
        ("CS-JS-007", Severity.HIGH, PQCStatus.BROKEN, 10),
        ("CS-JS-007", Severity.HIGH, PQCStatus.BROKEN, 19),
        ("CS-JS-007", Severity.HIGH, PQCStatus.BROKEN, 26),
    ]


def test_ts_jwt_misconfig_true_positives() -> None:
    analyzer = JsTsASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "jwt_misconfig.ts")

    assert _summary_tuples(findings) == [
        ("CS-JS-008", Severity.CRITICAL, PQCStatus.BROKEN, 9),
        ("CS-JS-009", Severity.MEDIUM, PQCStatus.BROKEN, 14),
        ("CS-JS-010", Severity.MEDIUM, PQCStatus.BROKEN, 19),
        ("CS-JS-011", Severity.CRITICAL, PQCStatus.BROKEN, 24),
        ("CS-JS-011", Severity.CRITICAL, PQCStatus.BROKEN, 29),
    ]


def test_ts_timing_attacks_true_positives() -> None:
    analyzer = JsTsASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "timing_attacks.ts")

    assert _summary_tuples(findings) == [
        ("CS-JS-012", Severity.MEDIUM, PQCStatus.BROKEN, 15),
        ("CS-JS-012", Severity.MEDIUM, PQCStatus.BROKEN, 20),
        ("CS-JS-012", Severity.MEDIUM, PQCStatus.BROKEN, 28),
        ("CS-JS-012", Severity.MEDIUM, PQCStatus.BROKEN, 33),
    ]


def test_ts_asymmetric_and_pqc_tracking() -> None:
    analyzer = JsTsASTAnalyzer()
    findings = analyzer.analyze_file(VULN_DIR / "asymmetric_pqc.ts")

    assert _summary_tuples(findings) == [
        ("CS-JS-013", Severity.HIGH, PQCStatus.BROKEN, 9),
        ("CS-JS-013", Severity.HIGH, PQCStatus.BROKEN, 18),
        ("CS-JS-014", Severity.INFO, PQCStatus.QUANTUM_VULNERABLE, 28),
        ("CS-JS-014", Severity.INFO, PQCStatus.QUANTUM_VULNERABLE, 37),
        ("CS-JS-014", Severity.INFO, PQCStatus.QUANTUM_VULNERABLE, 46),
    ]
    assert findings[0].algorithm == "RSA-1024"
    assert findings[1].algorithm == "DSA"
    assert findings[2].algorithm == "RSA-2048"
    assert findings[3].algorithm == "ECC-prime256v1"
    assert findings[4].algorithm == "ECDH-prime256v1"
    assert "ML-KEM" in findings[2].remediation or "ML-DSA" in findings[2].remediation


@pytest.mark.parametrize(
    "fixture_path",
    SAFE_JS_TS_FIXTURES,
    ids=lambda path: path.name,
)
def test_js_ts_safe_fixtures_have_zero_false_positives(fixture_path: Path) -> None:
    analyzer = JsTsASTAnalyzer()
    findings = analyzer.analyze_file(fixture_path)
    assert findings == [], f"Unexpected findings in safe fixture {fixture_path.name}: {findings}"


def test_commonjs_require_and_tsx_supported() -> None:
    analyzer = JsTsASTAnalyzer()
    cjs_source = (
        'const { createHash } = require("node:crypto");\n'
        'export const digest = createHash("md5").update("abc").digest("hex");\n'
    )
    cjs_findings = analyzer.analyze_source(cjs_source, "legacy.js")
    assert _summary_tuples(cjs_findings) == [
        ("CS-JS-001", Severity.MEDIUM, PQCStatus.BROKEN, 2),
    ]

    tsx_source = (
        "export function TokenBadge() {\n"
        "  const sessionToken = Math.random().toString(36);\n"
        "  return <span>{sessionToken}</span>;\n"
        "}\n"
    )
    tsx_findings = analyzer.analyze_source(tsx_source, "TokenBadge.tsx")
    assert _summary_tuples(tsx_findings) == [
        ("CS-JS-007", Severity.HIGH, PQCStatus.BROKEN, 2),
    ]
