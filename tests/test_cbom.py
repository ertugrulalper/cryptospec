"""Unit tests for the CycloneDX v1.6 CBOM reporter."""

from __future__ import annotations

import base64
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from cryptospec import __version__
from cryptospec.analyzers import (
    JsTsASTAnalyzer,
    PythonASTAnalyzer,
    analyze_token,
    scan_code_path,
)
from cryptospec.models import (
    Confidence,
    CryptoAsset,
    CryptoCategory,
    CryptoFinding,
    Location,
    PQCStatus,
    ScanReport,
    Severity,
    TLSMetadata,
)
from cryptospec.reporters.cbom import build_cbom, render_cbom_json

REPO_ROOT = Path(__file__).resolve().parent.parent
UUID_URN_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _props_map(item: dict[str, Any]) -> dict[str, str]:
    return {prop["name"]: prop["value"] for prop in item.get("properties", [])}


def _make_jwt(header: dict[str, Any], payload: dict[str, Any], sig: str = "sigdata") -> str:
    def _enc(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_enc(header)}.{_enc(payload)}.{sig}"


def test_cbom_code_vulnerable_structure_and_bom_ref_integrity() -> None:
    """Vulnerable code scan emits valid CycloneDX v1.6 CBOM with linked vulnerabilities."""
    report = scan_code_path(
        REPO_ROOT / "fixtures" / "vulnerable",
        analyzers=[PythonASTAnalyzer(), JsTsASTAnalyzer()],
    )
    raw_json = render_cbom_json(report)
    data = json.loads(raw_json)

    assert data["$schema"] == "http://cyclonedx.org/schema/bom-1.6.schema.json"
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.6"
    assert UUID_URN_RE.match(data["serialNumber"])
    assert data["version"] == 1

    meta = data["metadata"]
    assert ISO_UTC_RE.match(meta["timestamp"])
    tool_components = meta["tools"]["components"]
    assert len(tool_components) == 1
    assert tool_components[0]["name"] == "cryptospec"
    assert tool_components[0]["version"] == __version__
    assert meta["component"]["type"] == "application"
    assert "vulnerable" in meta["component"]["name"]

    meta_props = _props_map(meta)
    assert meta_props["cryptospec:scan-type"] == "code"
    assert int(meta_props["cryptospec:summary:broken"]) > 0
    assert int(meta_props["cryptospec:summary:quantum-vulnerable"]) > 0

    components = data["components"]
    assert len(components) > 0
    bom_refs = [c["bom-ref"] for c in components]
    assert len(bom_refs) == len(set(bom_refs)), "Component bom-ref values must be unique"
    bom_ref_set = set(bom_refs)

    pqc_statuses_seen: set[str] = set()
    for comp in components:
        assert comp["type"] == "cryptographic-asset"
        cp = comp["cryptoProperties"]
        assert cp["assetType"] in {
            "algorithm",
            "certificate",
            "protocol",
            "related-crypto-material",
        }
        if cp["assetType"] == "algorithm":
            alg_props = cp["algorithmProperties"]
            assert alg_props["primitive"]
            assert isinstance(alg_props.get("cryptoFunctions"), list)
        props = _props_map(comp)
        assert "cryptospec:pqc-status" in props
        pqc_statuses_seen.add(props["cryptospec:pqc-status"])
        if props["cryptospec:pqc-status"] == "QUANTUM_VULNERABLE":
            assert "cryptospec:nist-pqc-guidance" in props
            assert "NIST IR 8547" in props["cryptospec:nist-pqc-guidance"]
        if "cryptospec:rule-id" in props:
            assert "cryptospec:severity" in props
            assert "cryptospec:confidence" in props
        assert comp["evidence"]["occurrences"], "Each component should include evidence"
        for occ in comp["evidence"]["occurrences"]:
            assert occ["location"]
            assert isinstance(occ.get("line"), int)

    assert "BROKEN" in pqc_statuses_seen
    assert "QUANTUM_VULNERABLE" in pqc_statuses_seen

    # Verify AES-ECB mode inference
    ecb_comps = [c for c in components if c["name"] == "AES-ECB"]
    assert len(ecb_comps) == 1
    assert ecb_comps[0]["cryptoProperties"]["algorithmProperties"]["mode"] == "ecb"
    assert ecb_comps[0]["cryptoProperties"]["algorithmProperties"]["primitive"] == "block-cipher"

    # Verify vulnerabilities only cover actionable severities and reference valid bom-refs
    vulns = data["vulnerabilities"]
    assert len(vulns) > 0
    for vuln in vulns:
        assert vuln["id"].startswith("CS-")
        assert vuln["ratings"][0]["severity"] in {"critical", "high", "medium"}
        assert vuln["description"]
        assert vuln["recommendation"]
        if "cwes" in vuln:
            assert isinstance(vuln["cwes"], list)
            assert all(isinstance(c, int) and c > 0 for c in vuln["cwes"])
        assert vuln["affects"]
        for affect in vuln["affects"]:
            assert affect["ref"] in bom_ref_set

    # INFO-only PQC findings (CS-PY-014 / CS-JS-014) must not appear in vulnerabilities
    vuln_ids = {v["id"] for v in vulns}
    assert "CS-PY-014" not in vuln_ids
    assert "CS-JS-014" not in vuln_ids

    # Stable bom-refs across repeated builds
    cbom_second = build_cbom(report)
    refs_second = [c.bom_ref for c in cbom_second.components]
    assert bom_refs == refs_second

    # Hardcoded secret literals from vulnerable fixtures must not leak into CBOM
    assert "example-weak-secret-for-testing" not in raw_json
    assert "hardcoded-jwt-secret" not in raw_json


def test_cbom_code_safe_fixtures_inventories_safe_assets_only() -> None:
    """Safe fixtures emit SAFE cryptographic-asset components and zero vulnerabilities."""
    report = scan_code_path(
        REPO_ROOT / "fixtures" / "safe",
        analyzers=[PythonASTAnalyzer(), JsTsASTAnalyzer()],
    )
    data = json.loads(render_cbom_json(report))

    assert data["vulnerabilities"] == []
    assert len(data["components"]) > 0
    for comp in data["components"]:
        assert comp["type"] == "cryptographic-asset"
        props = _props_map(comp)
        assert props["cryptospec:pqc-status"] == "SAFE"
        assert "cryptospec:rule-id" not in props

    aes_gcm = [c for c in data["components"] if "AES-256-GCM" in c["name"].upper()]
    assert aes_gcm
    alg_props = aes_gcm[0]["cryptoProperties"]["algorithmProperties"]
    assert alg_props["primitive"] == "ae"
    assert alg_props["mode"] == "gcm"
    assert alg_props["parameterSetIdentifier"] == "256"


def test_cbom_web_tls_and_certificate_properties_and_redaction() -> None:
    """scan-web CBOM includes protocolProperties, certificateProperties, and redacts creds."""
    report = ScanReport(
        target="https://admin:super-secret-pass@example.test:443/login?api_key=RAW_QUERY_SECRET",
        scan_type="web",
        tls_metadata=TLSMetadata(
            url="https://admin:super-secret-pass@example.test:443/login?api_key=RAW_QUERY_SECRET",
            scheme="https",
            host="example.test",
            port=443,
            protocol_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            cipher_bits=256,
            has_pfs=True,
            cert_verified=True,
            cert_subject="CN=example.test",
            cert_issuer="CN=Example Root CA",
            cert_key_type="RSA",
            cert_key_bits=2048,
            cert_signature_algorithm="sha256WithRSAEncryption",
            cert_not_after="2027-06-01T00:00:00+00:00",
            cert_days_remaining=180,
            http_status=200,
        ),
        assets=[
            CryptoAsset(
                algorithm="TLS 1.3",
                category=CryptoCategory.PROTOCOL,
                pqc_status=PQCStatus.QUANTUM_VULNERABLE,
                location=Location(
                    target="https://admin:super-secret-pass@example.test:443",
                    component="TLS Handshake",
                ),
                primitive="transport-protocol",
            ),
            CryptoAsset(
                algorithm="TLS_AES_256_GCM_SHA384",
                category=CryptoCategory.CIPHER,
                pqc_status=PQCStatus.SAFE,
                location=Location(
                    target="https://example.test:443",
                    component="TLS Handshake",
                ),
                primitive="aead-cipher",
            ),
        ],
        findings=[
            CryptoFinding(
                rule_id="CS-TLS-010",
                title="Quantum-Vulnerable TLS Certificate Public Key (RSA-2048)",
                severity=Severity.INFO,
                pqc_status=PQCStatus.QUANTUM_VULNERABLE,
                category=CryptoCategory.ASYMMETRIC,
                confidence=Confidence.HIGH,
                cwe_id=None,
                algorithm="RSA-2048",
                location=Location(
                    target="https://example.test:443",
                    component="X.509 Certificate",
                ),
                why_weak="RSA-2048 is vulnerable to Shor's algorithm.",
                remediation="Plan migration to ML-DSA / ML-KEM.",
                ai_fix_prompt="Document RSA-2048 certificate for PQC migration.",
            ),
            CryptoFinding(
                rule_id="CS-TLS-011",
                title="Missing Strict-Transport-Security (HSTS) Header",
                severity=Severity.MEDIUM,
                pqc_status=PQCStatus.BROKEN,
                category=CryptoCategory.PROTOCOL,
                confidence=Confidence.HIGH,
                cwe_id="CWE-319",
                algorithm="HSTS",
                location=Location(
                    target="https://example.test:443",
                    component="Header: Strict-Transport-Security",
                ),
                why_weak="Missing HSTS allows SSL stripping.",
                remediation="Set Strict-Transport-Security header.",
                ai_fix_prompt="Configure HSTS header.",
            ),
        ],
    )

    fixed_ts = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
    raw_json = render_cbom_json(
        report,
        timestamp=fixed_ts,
        serial_number="urn:uuid:11111111-2222-4333-8444-555555555555",
    )
    data = json.loads(raw_json)

    assert data["metadata"]["timestamp"] == "2026-12-24T12:00:00Z"
    assert data["metadata"]["component"]["type"] == "service"
    assert data["metadata"]["component"]["name"] == "https://example.test:443/login"

    # Zero credential or query-string secret leakage
    assert "super-secret-pass" not in raw_json
    assert "RAW_QUERY_SECRET" not in raw_json
    assert "admin@" not in raw_json

    bom_refs = {c["bom-ref"] for c in data["components"]}

    # Protocol component has TLS protocolProperties with version and cipherSuites
    tls_comps = [
        c
        for c in data["components"]
        if c["cryptoProperties"]["assetType"] == "protocol" and "TLS" in c["name"]
    ]
    assert len(tls_comps) == 1
    proto_props = tls_comps[0]["cryptoProperties"]["protocolProperties"]
    assert proto_props["type"] == "tls"
    assert proto_props["version"] == "1.3"
    assert proto_props["cipherSuites"] == [{"name": "TLS_AES_256_GCM_SHA384"}]

    # Certificate component has certificateProperties and valid signatureAlgorithmRef
    cert_comps = [
        c for c in data["components"] if c["cryptoProperties"]["assetType"] == "certificate"
    ]
    assert len(cert_comps) == 1
    cert_props = cert_comps[0]["cryptoProperties"]["certificateProperties"]
    assert cert_props["subjectName"] == "CN=example.test"
    assert cert_props["issuerName"] == "CN=Example Root CA"
    assert cert_props["notValidAfter"] == "2027-06-01T00:00:00+00:00"
    assert cert_props["certificateFormat"] == "X.509"
    assert cert_props["signatureAlgorithmRef"] in bom_refs
    cert_meta_props = _props_map(cert_comps[0])
    assert cert_meta_props["cryptospec:cert-verified"] == "true"
    assert cert_meta_props["cryptospec:pqc-status"] == "QUANTUM_VULNERABLE"

    # TLS 1.3 protocol component carries QUANTUM_VULNERABLE PQC status
    assert _props_map(tls_comps[0])["cryptospec:pqc-status"] == "QUANTUM_VULNERABLE"

    # Actionable HSTS finding appears in vulnerabilities with parsed CWE [319]
    assert len(data["vulnerabilities"]) == 1
    vuln = data["vulnerabilities"][0]
    assert vuln["id"] == "CS-TLS-011"
    assert vuln["cwes"] == [319]
    assert vuln["ratings"][0]["severity"] == "medium"
    assert vuln["affects"][0]["ref"] in bom_refs


def test_cbom_token_jwt_and_opaque_never_leak_raw_token() -> None:
    """scan-token CBOM maps JWT/token assets cleanly without leaking raw tokens or secrets."""
    secret_password_value = "UltraSecretPlaintextPassword999"
    jwt_token = _make_jwt(
        {"alg": "none", "typ": "JWT"},
        {"sub": "user-42", "password": secret_password_value},
        sig="",
    )
    jwt_report = analyze_token(jwt_token)
    jwt_cbom_raw = render_cbom_json(jwt_report)
    jwt_cbom = json.loads(jwt_cbom_raw)

    assert jwt_cbom["metadata"]["component"]["type"] == "data"
    assert jwt_token not in jwt_cbom_raw
    assert secret_password_value not in jwt_cbom_raw
    assert len(jwt_cbom["vulnerabilities"]) >= 2
    bom_refs = {c["bom-ref"] for c in jwt_cbom["components"]}
    for vuln in jwt_cbom["vulnerabilities"]:
        for affect in vuln["affects"]:
            assert affect["ref"] in bom_refs

    # High-entropy opaque token -> related-crypto-material asset with size
    opaque_secret = "9f4a2e8c1b7d0365ae418c2f6d0b5a9e7712b4c8d0e3f6a1"
    opaque_report = analyze_token(opaque_secret)
    opaque_cbom_raw = render_cbom_json(opaque_report)
    opaque_cbom = json.loads(opaque_cbom_raw)

    assert opaque_secret not in opaque_cbom_raw
    assert opaque_cbom["vulnerabilities"] == []
    token_comps = [
        c
        for c in opaque_cbom["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    ]
    assert len(token_comps) == 1
    rcm = token_comps[0]["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert rcm["type"] == "token"
    assert isinstance(rcm["size"], int) and rcm["size"] >= 128


def test_cbom_omits_cwes_when_finding_has_no_cwe() -> None:
    """Vulnerabilities omit `cwes` key when finding.cwe_id is None."""
    report = ScanReport(
        target="app.py",
        scan_type="code",
        files_scanned=1,
        findings=[
            CryptoFinding(
                rule_id="CS-PY-099",
                title="Custom Medium Issue Without CWE",
                severity=Severity.MEDIUM,
                pqc_status=PQCStatus.BROKEN,
                category=CryptoCategory.CIPHER,
                cwe_id=None,
                algorithm="CUSTOM-CIPHER",
                location=Location(file_path="app.py", start_line=10),
                why_weak="Custom cipher lacks peer review.",
                remediation="Use AES-256-GCM.",
                ai_fix_prompt="Replace CUSTOM-CIPHER with AES-256-GCM.",
            )
        ],
    )
    data = json.loads(render_cbom_json(report))
    assert len(data["vulnerabilities"]) == 1
    assert "cwes" not in data["vulnerabilities"][0]


def test_cbom_non_crypto_prng_is_other_and_bom_refs_use_64bit_digests() -> None:
    """Non-cryptographic PRNGs map to primitive='other' and bom-refs use 16-hex-char digests."""
    report = scan_code_path(
        REPO_ROOT / "fixtures" / "vulnerable",
        analyzers=[PythonASTAnalyzer(), JsTsASTAnalyzer()],
    )
    data = json.loads(render_cbom_json(report))

    prng_comps = [
        c
        for c in data["components"]
        if c["name"].startswith("random.") or c["name"] == "Math.random"
    ]
    assert len(prng_comps) >= 2
    for comp in prng_comps:
        assert comp["cryptoProperties"]["algorithmProperties"]["primitive"] == "other"

    for comp in data["components"]:
        suffix = comp["bom-ref"].rsplit("-", 1)[-1]
        assert re.fullmatch(r"[0-9a-f]{16}", suffix), comp["bom-ref"]
    for vuln in data["vulnerabilities"]:
        suffix = vuln["bom-ref"].rsplit("-", 1)[-1]
        assert re.fullmatch(r"[0-9a-f]{16}", suffix), vuln["bom-ref"]


def test_cbom_relativizes_local_directory_paths_without_leaking_host_prefix(
    tmp_path: Path,
) -> None:
    """Scanning a local directory emits relative paths in metadata and evidence occurrences."""
    proj = tmp_path / "my-project"
    sub = proj / "auth"
    sub.mkdir(parents=True)
    (sub / "login.py").write_text(
        "import hashlib\ndef h(password):\n    return hashlib.md5(password).hexdigest()\n",
        encoding="utf-8",
    )

    report = scan_code_path(proj, analyzers=[PythonASTAnalyzer()])
    raw = render_cbom_json(report)
    data = json.loads(raw)

    assert data["metadata"]["component"]["name"] == "my-project"
    assert str(tmp_path) not in raw
    locs = {
        occ["location"]
        for comp in data["components"]
        for occ in comp["evidence"]["occurrences"]
    }
    assert "auth/login.py" in locs


def test_cbom_serial_number_validation() -> None:
    """Custom serial_number overrides must match CycloneDX urn:uuid:<lowercase-uuid>."""
    report = ScanReport(target="app.py", scan_type="code", files_scanned=1)

    valid = build_cbom(report, serial_number="urn:uuid:11111111-2222-4333-8444-555555555555")
    assert valid.serialNumber == "urn:uuid:11111111-2222-4333-8444-555555555555"

    for bad in ("not-a-uuid", "urn:uuid:1234", "urn:uuid:11111111-2222-4333-8444-55555555555Z"):
        with pytest.raises(ValueError, match="serial_number"):
            build_cbom(report, serial_number=bad)


def test_cbom_unknown_cert_algorithms_and_unverified_cert_separation() -> None:
    """Unknown cert key/sig types are UNKNOWN (not SAFE); trust failures stay distinct."""
    # Case 1: Unknown key & signature types -> UNKNOWN, not SAFE
    unknown_report = ScanReport(
        target="https://mystery.test:443",
        scan_type="web",
        tls_metadata=TLSMetadata(
            url="https://mystery.test:443",
            scheme="https",
            host="mystery.test",
            port=443,
            protocol_version="TLSv1.2",
            cert_verified=True,
            cert_subject="CN=mystery.test",
            cert_key_type="EXOTIC_CUSTOM_KEY",
            cert_signature_algorithm="customExperimentalSig",
        ),
    )
    unknown_data = json.loads(render_cbom_json(unknown_report))
    cert_comp = next(
        c for c in unknown_data["components"] if c["cryptoProperties"]["assetType"] == "certificate"
    )
    sig_comp = next(c for c in unknown_data["components"] if c["name"] == "customExperimentalSig")
    proto_comp = next(
        c for c in unknown_data["components"] if c["cryptoProperties"]["assetType"] == "protocol"
    )
    assert _props_map(cert_comp)["cryptospec:pqc-status"] == "UNKNOWN"
    assert _props_map(sig_comp)["cryptospec:pqc-status"] == "UNKNOWN"
    assert _props_map(proto_comp)["cryptospec:pqc-status"] == "QUANTUM_VULNERABLE"

    # Case 2: Unverified RSA-2048 cert with CS-TLS-005 keeps key PQC status QUANTUM_VULNERABLE
    unverified_report = ScanReport(
        target="https://selfsigned.test:443",
        scan_type="web",
        tls_metadata=TLSMetadata(
            url="https://selfsigned.test:443",
            scheme="https",
            host="selfsigned.test",
            port=443,
            protocol_version="TLSv1.3",
            cert_verified=False,
            cert_subject="CN=selfsigned.test",
            cert_key_type="RSA",
            cert_key_bits=2048,
            cert_signature_algorithm="sha256WithRSAEncryption",
        ),
        findings=[
            CryptoFinding(
                rule_id="CS-TLS-005",
                title="TLS Certificate Trust or Hostname Verification Failed",
                severity=Severity.HIGH,
                pqc_status=PQCStatus.BROKEN,
                category=CryptoCategory.CERTIFICATE,
                cwe_id="CWE-295",
                algorithm="X.509",
                location=Location(
                    target="https://selfsigned.test:443",
                    component="X.509 Certificate",
                ),
                why_weak="Self-signed certificate.",
                remediation="Use a trusted CA.",
                ai_fix_prompt="Deploy a CA-signed certificate.",
            )
        ],
    )
    unv_data = json.loads(render_cbom_json(unverified_report))
    unv_cert = next(
        c for c in unv_data["components"] if c["cryptoProperties"]["assetType"] == "certificate"
    )
    unv_props = _props_map(unv_cert)
    assert unv_props["cryptospec:pqc-status"] == "QUANTUM_VULNERABLE"
    assert unv_props["cryptospec:cert-verified"] == "false"
    assert any(
        v["id"] == "CS-TLS-005" and v["affects"] == [{"ref": unv_cert["bom-ref"]}]
        for v in unv_data["vulnerabilities"]
    )
