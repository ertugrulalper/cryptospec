"""CycloneDX v1.6 Cryptography Bill of Materials (CBOM) JSON exporter."""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from cryptospec import __version__
from cryptospec.analyzers.rules import sanitize_display_text, sanitize_prompt_path
from cryptospec.models import (
    Confidence,
    CryptoCategory,
    CryptoFinding,
    Location,
    PQCStatus,
    ScanReport,
    Severity,
    TLSMetadata,
)
from cryptospec.reporters._sanitize import (
    redact_embedded_urls,
    sanitize_location_target,
    sanitize_report_target,
)

CYCLONEDX_SCHEMA_URL = "http://cyclonedx.org/schema/bom-1.6.schema.json"

AssetType = Literal["algorithm", "certificate", "protocol", "related-crypto-material"]
VulnSeverity = Literal["critical", "high", "medium", "low", "info", "none", "unknown"]

_ACTIONABLE_SEVERITIES: frozenset[Severity] = frozenset(
    {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}
)

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

_CONFIDENCE_RANK: dict[Confidence, int] = {
    Confidence.HIGH: 0,
    Confidence.MEDIUM: 1,
    Confidence.LOW: 2,
}

_PQC_RANK: dict[PQCStatus | None, int] = {
    PQCStatus.BROKEN: 0,
    PQCStatus.QUANTUM_VULNERABLE: 1,
    PQCStatus.SAFE: 2,
    None: 3,
}

_SERIAL_NUMBER_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

_SEVERITY_TO_CDX: dict[Severity, VulnSeverity] = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
    Severity.INFO: "info",
}

_CATEGORY_TO_ASSET_TYPE: dict[CryptoCategory, AssetType] = {
    CryptoCategory.HASH: "algorithm",
    CryptoCategory.CIPHER: "algorithm",
    CryptoCategory.KDF: "algorithm",
    CryptoCategory.SIGNATURE: "algorithm",
    CryptoCategory.ASYMMETRIC: "algorithm",
    CryptoCategory.PRNG: "algorithm",
    CryptoCategory.JWT: "algorithm",
    CryptoCategory.COMPARISON: "algorithm",
    CryptoCategory.PROTOCOL: "protocol",
    CryptoCategory.CERTIFICATE: "certificate",
    CryptoCategory.TOKEN: "related-crypto-material",
}

_CWE_RE = re.compile(r"(?i)^\s*(?:CWE-)?(\d+)\s*$")
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_TLS_VERSION_RE = re.compile(r"(?i)\b(?:TLS|SSL)\s*v?\s*(\d+(?:\.\d+)?)\b")
_KEY_BITS_RE = re.compile(r"(?i)(?:RSA|DSA|AES|SHA|HS|RS|PS|ES)[-_ ]?(\d{3,4})\b")
_CURVE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(?:secp256r1|prime256v1|p-?256)\b"), "P-256"),
    (re.compile(r"(?i)\b(?:secp384r1|p-?384)\b"), "P-384"),
    (re.compile(r"(?i)\b(?:secp521r1|p-?521)\b"), "P-521"),
    (re.compile(r"(?i)\b(?:secp256k1)\b"), "secp256k1"),
    (re.compile(r"(?i)\b(?:secp192r1|prime192v1|p-?192)\b"), "P-192"),
    (re.compile(r"(?i)\b(?:secp160r1)\b"), "secp160r1"),
    (re.compile(r"(?i)\bed25519\b"), "Ed25519"),
    (re.compile(r"(?i)\bed448\b"), "Ed448"),
    (re.compile(r"(?i)\bx25519\b"), "X25519"),
    (re.compile(r"(?i)\bx448\b"), "X448"),
)
_MODE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(?:^|[-_/ ])ECB(?:$|[-_/ ])"), "ecb"),
    (re.compile(r"(?i)(?:^|[-_/ ])GCM(?:$|[-_/ ])"), "gcm"),
    (re.compile(r"(?i)(?:^|[-_/ ])CBC(?:$|[-_/ ])"), "cbc"),
    (re.compile(r"(?i)(?:^|[-_/ ])CTR(?:$|[-_/ ])"), "ctr"),
    (re.compile(r"(?i)(?:^|[-_/ ])CCM8?(?:$|[-_/ ])"), "ccm"),
    (re.compile(r"(?i)(?:^|[-_/ ])CFB(?:$|[-_/ ])"), "cfb"),
    (re.compile(r"(?i)(?:^|[-_/ ])OFB(?:$|[-_/ ])"), "ofb"),
)


class CBOMProperty(BaseModel):
    """CycloneDX key-value property entry."""

    name: str
    value: str


class CBOMOccurrence(BaseModel):
    """CycloneDX v1.6 evidence occurrence."""

    location: str
    line: int | None = None
    additionalContext: str | None = None


class CBOMEvidence(BaseModel):
    """CycloneDX evidence container holding observed occurrences."""

    occurrences: list[CBOMOccurrence] = Field(default_factory=list)


class CBOMAlgorithmProperties(BaseModel):
    """CycloneDX v1.6 cryptoProperties.algorithmProperties."""

    primitive: str
    parameterSetIdentifier: str | None = None
    mode: str | None = None
    cryptoFunctions: list[str] | None = None


class CBOMCipherSuite(BaseModel):
    """CycloneDX v1.6 protocolProperties.cipherSuites entry."""

    name: str


class CBOMProtocolProperties(BaseModel):
    """CycloneDX v1.6 cryptoProperties.protocolProperties."""

    type: str
    version: str | None = None
    cipherSuites: list[CBOMCipherSuite] | None = None


class CBOMCertificateProperties(BaseModel):
    """CycloneDX v1.6 cryptoProperties.certificateProperties."""

    subjectName: str | None = None
    issuerName: str | None = None
    notValidAfter: str | None = None
    signatureAlgorithmRef: str | None = None
    certificateFormat: str | None = None


class CBOMRelatedCryptoMaterialProperties(BaseModel):
    """CycloneDX v1.6 cryptoProperties.relatedCryptoMaterialProperties."""

    type: str
    size: int | None = None


class CBOMCryptoProperties(BaseModel):
    """CycloneDX v1.6 cryptoProperties block for cryptographic-asset components."""

    assetType: AssetType
    algorithmProperties: CBOMAlgorithmProperties | None = None
    protocolProperties: CBOMProtocolProperties | None = None
    certificateProperties: CBOMCertificateProperties | None = None
    relatedCryptoMaterialProperties: CBOMRelatedCryptoMaterialProperties | None = None


class CBOMComponent(BaseModel):
    """CycloneDX v1.6 cryptographic-asset component."""

    bom_ref: str = Field(serialization_alias="bom-ref")
    type: Literal["cryptographic-asset"] = "cryptographic-asset"
    name: str
    cryptoProperties: CBOMCryptoProperties
    evidence: CBOMEvidence | None = None
    properties: list[CBOMProperty] = Field(default_factory=list)


class CBOMMetadataToolComponent(BaseModel):
    """CycloneDX v1.6 metadata.tools.components entry."""

    type: Literal["application"] = "application"
    name: str = "cryptospec"
    version: str
    description: str


class CBOMMetadataTools(BaseModel):
    """CycloneDX v1.6 metadata.tools container."""

    components: list[CBOMMetadataToolComponent]


class CBOMSubjectComponent(BaseModel):
    """CycloneDX v1.6 metadata.component describing the scanned subject."""

    bom_ref: str = Field(serialization_alias="bom-ref")
    type: Literal["application", "service", "data"]
    name: str


class CBOMMetadata(BaseModel):
    """CycloneDX v1.6 top-level metadata block."""

    timestamp: str
    tools: CBOMMetadataTools
    component: CBOMSubjectComponent
    properties: list[CBOMProperty] = Field(default_factory=list)


class CBOMVulnerabilitySource(BaseModel):
    """Source attribution for a CycloneDX vulnerability."""

    name: str = "CryptoSpec"


class CBOMVulnerabilityRating(BaseModel):
    """CycloneDX vulnerability severity rating."""

    severity: VulnSeverity
    method: Literal["other"] = "other"


class CBOMVulnerabilityAffect(BaseModel):
    """CycloneDX vulnerability target reference linking to a component bom-ref."""

    ref: str


class CBOMVulnerability(BaseModel):
    """CycloneDX v1.6 vulnerability entry linked to cryptographic components."""

    bom_ref: str = Field(serialization_alias="bom-ref")
    id: str
    source: CBOMVulnerabilitySource = Field(default_factory=CBOMVulnerabilitySource)
    ratings: list[CBOMVulnerabilityRating]
    cwes: list[int] | None = None
    description: str
    recommendation: str
    affects: list[CBOMVulnerabilityAffect]


class CycloneDXCBOM(BaseModel):
    """Top-level CycloneDX v1.6 CBOM document model."""

    schema_url: str = Field(default=CYCLONEDX_SCHEMA_URL, serialization_alias="$schema")
    bomFormat: Literal["CycloneDX"] = "CycloneDX"
    specVersion: Literal["1.6"] = "1.6"
    serialNumber: str
    version: int = 1
    metadata: CBOMMetadata
    components: list[CBOMComponent] = Field(default_factory=list)
    vulnerabilities: list[CBOMVulnerability] = Field(default_factory=list)


@dataclass
class _ComponentBucket:
    """Internal deduplication accumulator for a cryptographic-asset component."""

    bom_ref: str
    name: str
    category: CryptoCategory
    asset_type: AssetType
    pqc_status: PQCStatus | None
    primitive_hint: str | None = None
    rule_ids: set[str] = field(default_factory=set)
    highest_severity: Severity | None = None
    highest_confidence: Confidence | None = None
    occurrences: dict[tuple[str, int | None, str | None], CBOMOccurrence] = field(
        default_factory=dict
    )
    signature_alg_ref: str | None = None
    cert_metadata: TLSMetadata | None = None
    protocol_metadata: TLSMetadata | None = None
    token_entropy_bits: int | None = None

    def add_occurrence(
        self,
        location: Location,
        scan_type: str,
        *,
        resolved_root: Path | None = None,
        raw_root: Path | None = None,
    ) -> None:
        loc_str = _relativize_occurrence_location(
            location,
            scan_type,
            resolved_root=resolved_root,
            raw_root=raw_root,
        )
        line = (
            location.start_line
            if location.file_path and location.start_line is not None
            else None
        )
        additional = (
            sanitize_display_text(location.component, max_length=120)
            if location.component
            else None
        )
        key = (loc_str, line, additional)
        if key not in self.occurrences:
            self.occurrences[key] = CBOMOccurrence(
                location=loc_str,
                line=line,
                additionalContext=additional,
            )

    def record_finding_meta(self, finding: CryptoFinding) -> None:
        self.rule_ids.add(sanitize_display_text(finding.rule_id, max_length=32))
        if (
            self.highest_severity is None
            or _SEVERITY_RANK[finding.severity] < _SEVERITY_RANK[self.highest_severity]
        ):
            self.highest_severity = finding.severity
        if (
            self.highest_confidence is None
            or _CONFIDENCE_RANK[finding.confidence] < _CONFIDENCE_RANK[self.highest_confidence]
        ):
            self.highest_confidence = finding.confidence


@dataclass
class _VulnBucket:
    """Internal deduplication accumulator for a CycloneDX vulnerability."""

    bom_ref: str
    rule_id: str
    severity: Severity
    cwes: set[int] = field(default_factory=set)
    description: str = ""
    recommendation: str = ""
    affected_refs: set[str] = field(default_factory=set)


def _slugify(value: str, max_len: int = 36) -> str:
    slug = _SLUG_RE.sub("-", value.lower()).strip("-")
    if len(slug) > max_len:
        slug = slug[:max_len].rstrip("-")
    return slug or "asset"


def _resolve_code_scan_root(report: ScanReport) -> tuple[str, Path | None, Path | None]:
    """Derive a non-leaking subject name and scan root for relativizing code CBOM paths."""
    if (
        report.scan_type != "code"
        or "://" in report.target
        or report.target.strip().startswith("<")
    ):
        return sanitize_report_target(report), None, None

    raw_target = Path(report.target)
    try:
        exists = raw_target.exists()
    except OSError:
        exists = False

    if exists:
        if raw_target.is_dir():
            resolved_root = raw_target.resolve()
            subject_name = sanitize_prompt_path(raw_target.name or resolved_root.name or "/")
            return subject_name, resolved_root, raw_target
        resolved_root = raw_target.resolve().parent
        subject_name = sanitize_prompt_path(raw_target.name)
        return subject_name, resolved_root, raw_target.parent

    if raw_target.is_absolute():
        subject_name = sanitize_prompt_path(raw_target.name or "/")
        return subject_name, None, raw_target
    return sanitize_prompt_path(report.target), None, raw_target


def _relativize_occurrence_location(
    location: Location,
    scan_type: str,
    *,
    resolved_root: Path | None,
    raw_root: Path | None,
) -> str:
    """Return a sanitized occurrence location, relativized against the scan root when possible."""
    if scan_type == "code" and location.file_path:
        fp = Path(location.file_path)
        if resolved_root is not None:
            try:
                rel = fp.resolve().relative_to(resolved_root)
                return sanitize_prompt_path(rel.as_posix())
            except (OSError, ValueError):
                pass
        if raw_root is not None:
            try:
                rel = fp.relative_to(raw_root)
                return sanitize_prompt_path(rel.as_posix())
            except ValueError:
                pass
    return sanitize_location_target(location, scan_type)


def _make_component_bom_ref(
    asset_type: AssetType,
    name: str,
    category: CryptoCategory,
    pqc_status: PQCStatus | None,
) -> str:
    pqc_val = pqc_status.value if pqc_status is not None else "UNKNOWN"
    canonical = f"{asset_type}|{name.lower()}|{category.value}|{pqc_val}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"crypto-{asset_type}-{_slugify(name)}-{digest}"


def _make_vuln_bom_ref(rule_id: str, component_bom_ref: str) -> str:
    canonical = f"{rule_id}|{component_bom_ref}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"vuln-{_slugify(rule_id, max_len=24)}-{digest}"


def _parse_cwe_id(cwe_id: str | None) -> int | None:
    if not cwe_id:
        return None
    match = _CWE_RE.match(cwe_id)
    if match is None:
        return None
    parsed = int(match.group(1))
    return parsed if parsed > 0 else None


def _nist_pqc_guidance(algorithm: str, category: CryptoCategory) -> str:
    upper = algorithm.upper()
    if any(tok in upper for tok in ("ECDH", "X25519", "X448", "DH")):
        return (
            "NIST IR 8547 (deprecated 2030, disallowed 2035): "
            "migrate to NIST ML-KEM (FIPS 203) or hybrid X25519MLKEM768."
        )
    if (
        category == CryptoCategory.SIGNATURE
        or any(
            tok in upper
            for tok in (
                "ECDSA",
                "ED25519",
                "ED448",
                "EDDSA",
                "ES256",
                "ES384",
                "ES512",
                "PS256",
                "PS384",
                "PS512",
            )
        )
    ):
        return (
            "NIST IR 8547 (deprecated 2030, disallowed 2035): "
            "migrate to NIST ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
        )
    return (
        "NIST IR 8547 (deprecated 2030, disallowed 2035): "
        "migrate to NIST ML-KEM (FIPS 203) for key establishment and "
        "ML-DSA (FIPS 204) for signatures."
    )


def _extract_parameter_set(algorithm: str) -> str | None:
    for pattern, canonical in _CURVE_PATTERNS:
        if pattern.search(algorithm):
            return canonical

    upper = algorithm.upper()
    if "A256" in upper or "AES-256" in upper or "AES_256" in upper or "AES256" in upper:
        return "256"
    if "A192" in upper or "AES-192" in upper or "AES_192" in upper or "AES192" in upper:
        return "192"
    if "A128" in upper or "AES-128" in upper or "AES_128" in upper or "AES128" in upper:
        return "128"
    if "SHA-1" in upper or "SHA1" in upper:
        return "160"
    if "MD5" in upper:
        return "128"

    match = _KEY_BITS_RE.search(algorithm)
    if match is not None:
        return match.group(1)
    return None


def _extract_cipher_mode(algorithm: str) -> str | None:
    for pattern, mode in _MODE_PATTERNS:
        if pattern.search(algorithm):
            return mode
    upper = algorithm.upper()
    if "GCM" in upper:
        return "gcm"
    if "ECB" in upper:
        return "ecb"
    if "CBC" in upper:
        return "cbc"
    if "CTR" in upper:
        return "ctr"
    if "CCM" in upper:
        return "ccm"
    return None


def _infer_algorithm_properties(
    algorithm: str,
    category: CryptoCategory,
    primitive_hint: str | None = None,
) -> CBOMAlgorithmProperties:
    upper = algorithm.upper()
    hint = (primitive_hint or "").lower()

    primitive: str
    if category == CryptoCategory.HASH:
        primitive = "mac" if "HMAC" in upper or hint == "mac" else "hash"
    elif category == CryptoCategory.KDF:
        primitive = "kdf"
    elif category == CryptoCategory.PRNG:
        is_non_crypto_prng = (
            upper == "RANDOM"
            or upper.startswith("RANDOM.")
            or "MATH.RANDOM" in upper
            or "MERSENNE" in upper
            or "XORSHIFT" in upper
            or "LCG" in upper
        )
        primitive = "other" if is_non_crypto_prng else "drbg"
    elif category == CryptoCategory.SIGNATURE:
        primitive = "signature"
    elif category == CryptoCategory.COMPARISON:
        primitive = "other"
    elif category == CryptoCategory.CIPHER:
        if (
            any(tok in upper for tok in ("GCM", "CCM", "POLY1305", "AEAD"))
            or hint in {"aead-cipher", "authenticated-encryption", "ae"}
        ):
            primitive = "ae"
        elif any(tok in upper for tok in ("RC4", "CHACHA20", "SALSA20")):
            primitive = "stream-cipher"
        else:
            primitive = "block-cipher"
    elif category == CryptoCategory.ASYMMETRIC:
        if any(tok in upper for tok in ("ECDH", "X25519", "X448", "DH")):
            primitive = "key-agree"
        elif any(tok in upper for tok in ("ED25519", "ED448", "ECDSA", "DSA")):
            primitive = "signature"
        else:
            primitive = "pke"
    elif category == CryptoCategory.JWT:
        if hint == "mac" or any(tok in upper for tok in ("HS256", "HS384", "HS512", "HMAC")):
            primitive = "mac"
        elif hint == "authenticated-encryption" or "JWE" in upper or "GCM" in upper:
            primitive = "ae"
        elif any(tok in upper for tok in ("ECDH",)):
            primitive = "key-agree"
        elif any(
            tok in upper
            for tok in (
                "RS256",
                "RS384",
                "RS512",
                "PS256",
                "PS384",
                "PS512",
                "ES256",
                "ES384",
                "ES512",
                "EDDSA",
            )
        ):
            primitive = "signature"
        elif "RSA-OAEP" in upper:
            primitive = "pke"
        else:
            primitive = "other"
    else:
        primitive = "other"

    functions_map: dict[str, list[str]] = {
        "hash": ["digest"],
        "mac": ["tag", "verify"],
        "kdf": ["keyderive"],
        "drbg": ["generate"],
        "ae": ["encrypt", "decrypt"],
        "block-cipher": ["encrypt", "decrypt"],
        "stream-cipher": ["encrypt", "decrypt"],
        "signature": ["sign", "verify"],
        "key-agree": ["keygen"],
        "pke": ["keygen", "encrypt", "decrypt"],
        "other": ["other"],
    }

    mode = _extract_cipher_mode(algorithm) if primitive in {"ae", "block-cipher"} else None
    param_set = _extract_parameter_set(algorithm)
    return CBOMAlgorithmProperties(
        primitive=primitive,
        parameterSetIdentifier=param_set,
        mode=mode,
        cryptoFunctions=functions_map.get(primitive, ["other"]),
    )


def _infer_protocol_properties(
    algorithm: str,
    tls_metadata: TLSMetadata | None,
) -> CBOMProtocolProperties:
    upper = algorithm.upper()
    is_tls = "TLS" in upper or "SSL" in upper
    proto_type = "tls" if is_tls else "other"

    version: str | None = None
    match = _TLS_VERSION_RE.search(algorithm)
    if match is not None:
        version = match.group(1)
    elif is_tls and tls_metadata is not None and tls_metadata.protocol_version:
        meta_match = _TLS_VERSION_RE.search(tls_metadata.protocol_version)
        if meta_match is not None:
            version = meta_match.group(1)

    cipher_suites: list[CBOMCipherSuite] | None = None
    if is_tls and tls_metadata is not None and tls_metadata.cipher_suite:
        safe_cipher = sanitize_display_text(tls_metadata.cipher_suite, max_length=80)
        if safe_cipher:
            cipher_suites = [CBOMCipherSuite(name=safe_cipher)]

    return CBOMProtocolProperties(
        type=proto_type,
        version=version,
        cipherSuites=cipher_suites,
    )


def _infer_certificate_properties(
    tls_metadata: TLSMetadata | None,
    signature_alg_ref: str | None,
) -> CBOMCertificateProperties:
    if tls_metadata is None:
        return CBOMCertificateProperties(
            signatureAlgorithmRef=signature_alg_ref,
            certificateFormat="X.509",
        )
    subject = (
        sanitize_display_text(tls_metadata.cert_subject, max_length=160)
        if tls_metadata.cert_subject
        else None
    )
    issuer = (
        sanitize_display_text(tls_metadata.cert_issuer, max_length=160)
        if tls_metadata.cert_issuer
        else None
    )
    not_after = (
        sanitize_display_text(tls_metadata.cert_not_after, max_length=64)
        if tls_metadata.cert_not_after
        else None
    )
    return CBOMCertificateProperties(
        subjectName=subject,
        issuerName=issuer,
        notValidAfter=not_after,
        signatureAlgorithmRef=signature_alg_ref,
        certificateFormat="X.509",
    )


def _cert_sig_pqc_status(sig_alg: str) -> PQCStatus | None:
    lowered = sig_alg.lower()
    if any(weak in lowered for weak in ("md2", "md4", "md5", "sha1", "sha-1")):
        return PQCStatus.BROKEN
    if any(
        pqc in lowered
        for pqc in ("ml-dsa", "slh-dsa", "dilithium", "sphincs", "falcon", "lms", "xmss")
    ):
        return PQCStatus.SAFE
    if any(asym in lowered for asym in ("rsa", "ecdsa", "ed25519", "ed448", "dsa")):
        return PQCStatus.QUANTUM_VULNERABLE
    return None


def _cert_key_pqc_status(tls_metadata: TLSMetadata) -> PQCStatus | None:
    key_type = (tls_metadata.cert_key_type or "").upper()
    if not key_type:
        return None
    if any(
        pqc in key_type
        for pqc in ("ML-DSA", "ML-KEM", "SLH-DSA", "DILITHIUM", "KYBER", "FALCON")
    ):
        return PQCStatus.SAFE
    if "DSA" in key_type and "ECDSA" not in key_type and "ED" not in key_type:
        return PQCStatus.BROKEN
    if (
        "RSA" in key_type
        and tls_metadata.cert_key_bits is not None
        and tls_metadata.cert_key_bits < 2048
    ):
        return PQCStatus.BROKEN
    if (
        ("EC" in key_type or "ECDSA" in key_type)
        and "ED" not in key_type
        and tls_metadata.cert_key_bits is not None
        and tls_metadata.cert_key_bits < 224
    ):
        return PQCStatus.BROKEN
    if any(
        asym in key_type
        for asym in ("RSA", "ECDSA", "EC", "ED25519", "ED448", "X25519", "X448")
    ):
        return PQCStatus.QUANTUM_VULNERABLE
    return None


def _has_certificate_metadata(meta: TLSMetadata) -> bool:
    return any(
        val is not None
        for val in (
            meta.cert_subject,
            meta.cert_issuer,
            meta.cert_not_after,
            meta.cert_signature_algorithm,
            meta.cert_key_type,
        )
    )


def build_cbom(
    report: ScanReport,
    *,
    timestamp: datetime | None = None,
    serial_number: str | None = None,
) -> CycloneDXCBOM:
    """Build a spec-compliant CycloneDX v1.6 CBOM Pydantic model from a ScanReport."""
    ts = timestamp if timestamp is not None else datetime.now(UTC)
    ts = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
    timestamp_iso = ts.strftime("%Y-%m-%dT%H:%M:%SZ")

    if serial_number is not None:
        if not _SERIAL_NUMBER_RE.match(serial_number):
            raise ValueError(
                "Invalid CycloneDX serial_number: must match "
                "'urn:uuid:<lowercase-rfc4122-uuid>'."
            )
        resolved_serial = serial_number
    else:
        resolved_serial = f"urn:uuid:{uuid.uuid4()}"

    safe_target, resolved_root, raw_root = _resolve_code_scan_root(report)

    subject_type: Literal["application", "service", "data"]
    if report.scan_type == "web":
        subject_type = "service"
    elif report.scan_type == "token":
        subject_type = "data"
    else:
        subject_type = "application"

    pqc_counts = report.pqc_counts()
    meta_props: list[CBOMProperty] = [
        CBOMProperty(
            name="cryptospec:scan-type",
            value=sanitize_display_text(report.scan_type, 32),
        ),
        CBOMProperty(name="cryptospec:summary:broken", value=str(pqc_counts[PQCStatus.BROKEN])),
        CBOMProperty(
            name="cryptospec:summary:quantum-vulnerable",
            value=str(pqc_counts[PQCStatus.QUANTUM_VULNERABLE]),
        ),
        CBOMProperty(name="cryptospec:summary:safe", value=str(pqc_counts[PQCStatus.SAFE])),
        CBOMProperty(name="cryptospec:summary:findings", value=str(len(report.findings))),
        CBOMProperty(name="cryptospec:summary:assets", value=str(len(report.assets))),
    ]
    if report.scan_type == "code":
        meta_props.append(
            CBOMProperty(name="cryptospec:files-scanned", value=str(report.files_scanned))
        )

    buckets: dict[tuple[AssetType, str, CryptoCategory, PQCStatus | None], _ComponentBucket] = {}

    def get_or_create_bucket(
        algorithm: str,
        category: CryptoCategory,
        pqc_status: PQCStatus | None,
        *,
        primitive_hint: str | None = None,
    ) -> _ComponentBucket:
        safe_alg = sanitize_display_text(algorithm, max_length=80) or "UNKNOWN"
        asset_type = _CATEGORY_TO_ASSET_TYPE[category]
        key = (asset_type, safe_alg.lower(), category, pqc_status)
        bucket = buckets.get(key)
        if bucket is None:
            bom_ref = _make_component_bom_ref(asset_type, safe_alg, category, pqc_status)
            bucket = _ComponentBucket(
                bom_ref=bom_ref,
                name=safe_alg,
                category=category,
                asset_type=asset_type,
                pqc_status=pqc_status,
                primitive_hint=primitive_hint,
            )
            buckets[key] = bucket
        elif primitive_hint and not bucket.primitive_hint:
            bucket.primitive_hint = primitive_hint
        return bucket

    token_bits: int | None = None
    if report.token_metadata is not None and report.token_metadata.effective_entropy_bits > 0:
        token_bits = round(report.token_metadata.effective_entropy_bits)

    # 1. Inventory SAFE (and any other) assets
    for asset in report.assets:
        bucket = get_or_create_bucket(
            asset.algorithm,
            asset.category,
            asset.pqc_status,
            primitive_hint=asset.primitive,
        )
        bucket.add_occurrence(
            asset.location,
            report.scan_type,
            resolved_root=resolved_root,
            raw_root=raw_root,
        )
        if bucket.asset_type == "related-crypto-material" and token_bits is not None:
            bucket.token_entropy_bits = token_bits
        if bucket.asset_type == "protocol" and report.tls_metadata is not None:
            bucket.protocol_metadata = report.tls_metadata

    # 2. Inventory findings and accumulate actionable vulnerabilities
    vuln_buckets: dict[tuple[str, str], _VulnBucket] = {}

    for finding in report.findings:
        # Keep certificate trust/hostname verification failures distinct from algorithm PQC strength
        if finding.category == CryptoCategory.CERTIFICATE and finding.rule_id == "CS-TLS-005":
            finding_pqc: PQCStatus | None = (
                _cert_key_pqc_status(report.tls_metadata)
                if report.tls_metadata is not None
                else None
            )
        else:
            finding_pqc = finding.pqc_status

        bucket = get_or_create_bucket(
            finding.algorithm,
            finding.category,
            finding_pqc,
        )
        bucket.add_occurrence(
            finding.location,
            report.scan_type,
            resolved_root=resolved_root,
            raw_root=raw_root,
        )
        bucket.record_finding_meta(finding)
        if bucket.asset_type == "related-crypto-material" and token_bits is not None:
            bucket.token_entropy_bits = token_bits
        if bucket.asset_type == "protocol" and report.tls_metadata is not None:
            bucket.protocol_metadata = report.tls_metadata
        if bucket.asset_type == "certificate" and report.tls_metadata is not None:
            bucket.cert_metadata = report.tls_metadata

        if finding.severity in _ACTIONABLE_SEVERITIES:
            rule_id_clean = sanitize_display_text(finding.rule_id, max_length=32)
            vkey = (rule_id_clean, bucket.bom_ref)
            vbucket = vuln_buckets.get(vkey)
            cwe_num = _parse_cwe_id(finding.cwe_id)
            if vbucket is None:
                vbucket = _VulnBucket(
                    bom_ref=_make_vuln_bom_ref(rule_id_clean, bucket.bom_ref),
                    rule_id=rule_id_clean,
                    severity=finding.severity,
                    description=redact_embedded_urls(finding.why_weak, max_length=512),
                    recommendation=redact_embedded_urls(finding.remediation, max_length=512),
                )
                vuln_buckets[vkey] = vbucket
            elif _SEVERITY_RANK[finding.severity] < _SEVERITY_RANK[vbucket.severity]:
                vbucket.severity = finding.severity
                vbucket.description = redact_embedded_urls(finding.why_weak, max_length=512)
                vbucket.recommendation = redact_embedded_urls(finding.remediation, max_length=512)
            if cwe_num is not None:
                vbucket.cwes.add(cwe_num)
            vbucket.affected_refs.add(bucket.bom_ref)

    # 3. Enrich TLS protocol and X.509 certificate metadata for scan-web reports
    if report.tls_metadata is not None:
        tls_meta = report.tls_metadata
        tls_target_loc = Location(target=safe_target, component="TLS Handshake")

        # Ensure negotiated TLS protocol is inventoried (e.g., TLSv1.2 has no finding/asset)
        if tls_meta.protocol_version:
            has_tls_protocol = any(
                b.asset_type == "protocol"
                and ("tls" in b.name.lower() or "ssl" in b.name.lower())
                for b in buckets.values()
            )
            if not has_tls_protocol:
                proto_pqc = (
                    PQCStatus.BROKEN
                    if tls_meta.protocol_version
                    in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
                    else PQCStatus.QUANTUM_VULNERABLE
                )
                proto_bucket = get_or_create_bucket(
                    tls_meta.protocol_version,
                    CryptoCategory.PROTOCOL,
                    proto_pqc,
                    primitive_hint="transport-protocol",
                )
                proto_bucket.add_occurrence(tls_target_loc, report.scan_type)
                proto_bucket.protocol_metadata = tls_meta

        # Resolve or create signature algorithm component for X.509 certificate
        sig_alg_ref: str | None = None
        if tls_meta.cert_signature_algorithm:
            safe_sig = sanitize_display_text(tls_meta.cert_signature_algorithm, max_length=64)
            existing_sig = next(
                (
                    b
                    for b in buckets.values()
                    if b.category == CryptoCategory.SIGNATURE
                    and b.name.lower() == safe_sig.lower()
                ),
                None,
            )
            if existing_sig is not None:
                sig_alg_ref = existing_sig.bom_ref
            elif safe_sig:
                sig_bucket = get_or_create_bucket(
                    safe_sig,
                    CryptoCategory.SIGNATURE,
                    _cert_sig_pqc_status(safe_sig),
                    primitive_hint="signature",
                )
                sig_bucket.add_occurrence(
                    Location(target=safe_target, component="X.509 Certificate"),
                    report.scan_type,
                )
                sig_alg_ref = sig_bucket.bom_ref

        if _has_certificate_metadata(tls_meta):
            cert_buckets = [b for b in buckets.values() if b.asset_type == "certificate"]
            if cert_buckets:
                for cb in cert_buckets:
                    cb.cert_metadata = tls_meta
                    cb.signature_alg_ref = sig_alg_ref
            else:
                cert_bucket = get_or_create_bucket(
                    "X.509 Certificate",
                    CryptoCategory.CERTIFICATE,
                    _cert_key_pqc_status(tls_meta),
                )
                cert_bucket.add_occurrence(
                    Location(target=safe_target, component="X.509 Certificate"),
                    report.scan_type,
                )
                cert_bucket.cert_metadata = tls_meta
                cert_bucket.signature_alg_ref = sig_alg_ref

    # 4. Materialize sorted CBOM components
    sorted_buckets = sorted(
        buckets.values(),
        key=lambda b: (
            _PQC_RANK[b.pqc_status],
            b.asset_type,
            b.name.lower(),
            b.bom_ref,
        ),
    )

    components: list[CBOMComponent] = []
    for bucket in sorted_buckets:
        crypto_props: CBOMCryptoProperties
        if bucket.asset_type == "algorithm":
            crypto_props = CBOMCryptoProperties(
                assetType="algorithm",
                algorithmProperties=_infer_algorithm_properties(
                    bucket.name,
                    bucket.category,
                    bucket.primitive_hint,
                ),
            )
        elif bucket.asset_type == "protocol":
            crypto_props = CBOMCryptoProperties(
                assetType="protocol",
                protocolProperties=_infer_protocol_properties(
                    bucket.name,
                    bucket.protocol_metadata,
                ),
            )
        elif bucket.asset_type == "certificate":
            crypto_props = CBOMCryptoProperties(
                assetType="certificate",
                certificateProperties=_infer_certificate_properties(
                    bucket.cert_metadata,
                    bucket.signature_alg_ref,
                ),
            )
        else:
            crypto_props = CBOMCryptoProperties(
                assetType="related-crypto-material",
                relatedCryptoMaterialProperties=CBOMRelatedCryptoMaterialProperties(
                    type="token",
                    size=bucket.token_entropy_bits,
                ),
            )

        sorted_occurrences = sorted(
            bucket.occurrences.values(),
            key=lambda o: (o.location, o.line or 0, o.additionalContext or ""),
        )
        evidence = CBOMEvidence(occurrences=sorted_occurrences) if sorted_occurrences else None

        pqc_prop_val = bucket.pqc_status.value if bucket.pqc_status is not None else "UNKNOWN"
        props: list[CBOMProperty] = [
            CBOMProperty(name="cryptospec:pqc-status", value=pqc_prop_val),
            CBOMProperty(name="cryptospec:category", value=bucket.category.value),
        ]
        if (
            bucket.asset_type == "certificate"
            and bucket.cert_metadata is not None
            and bucket.cert_metadata.cert_verified is not None
        ):
            props.append(
                CBOMProperty(
                    name="cryptospec:cert-verified",
                    value="true" if bucket.cert_metadata.cert_verified else "false",
                )
            )
        if bucket.highest_severity is not None:
            props.append(
                CBOMProperty(name="cryptospec:severity", value=bucket.highest_severity.value)
            )
        if bucket.rule_ids:
            props.append(
                CBOMProperty(name="cryptospec:rule-id", value=",".join(sorted(bucket.rule_ids)))
            )
        if bucket.highest_confidence is not None:
            props.append(
                CBOMProperty(name="cryptospec:confidence", value=bucket.highest_confidence.value)
            )
        if bucket.pqc_status == PQCStatus.QUANTUM_VULNERABLE:
            props.append(
                CBOMProperty(
                    name="cryptospec:nist-pqc-guidance",
                    value=_nist_pqc_guidance(bucket.name, bucket.category),
                )
            )

        components.append(
            CBOMComponent(
                bom_ref=bucket.bom_ref,
                name=bucket.name,
                cryptoProperties=crypto_props,
                evidence=evidence,
                properties=props,
            )
        )

    # 5. Materialize sorted CBOM vulnerabilities
    sorted_vulns = sorted(
        vuln_buckets.values(),
        key=lambda v: (_SEVERITY_RANK[v.severity], v.rule_id, v.bom_ref),
    )

    vulnerabilities: list[CBOMVulnerability] = []
    for vbucket in sorted_vulns:
        cwes_list = sorted(vbucket.cwes) if vbucket.cwes else None
        affects = [CBOMVulnerabilityAffect(ref=ref) for ref in sorted(vbucket.affected_refs)]
        vulnerabilities.append(
            CBOMVulnerability(
                bom_ref=vbucket.bom_ref,
                id=vbucket.rule_id,
                ratings=[CBOMVulnerabilityRating(severity=_SEVERITY_TO_CDX[vbucket.severity])],
                cwes=cwes_list,
                description=vbucket.description,
                recommendation=vbucket.recommendation,
                affects=affects,
            )
        )

    metadata = CBOMMetadata(
        timestamp=timestamp_iso,
        tools=CBOMMetadataTools(
            components=[
                CBOMMetadataToolComponent(
                    version=__version__,
                    description=(
                        "AI-native cryptography auditing CLI, CycloneDX CBOM generator, "
                        "and MCP server"
                    ),
                )
            ]
        ),
        component=CBOMSubjectComponent(
            bom_ref="target-subject",
            type=subject_type,
            name=safe_target,
        ),
        properties=meta_props,
    )

    return CycloneDXCBOM(
        serialNumber=resolved_serial,
        metadata=metadata,
        components=components,
        vulnerabilities=vulnerabilities,
    )


def render_cbom_json(
    report: ScanReport,
    *,
    timestamp: datetime | None = None,
    serial_number: str | None = None,
) -> str:
    """Serialize a ScanReport as formatted CycloneDX v1.6 CBOM JSON."""
    cbom = build_cbom(report, timestamp=timestamp, serial_number=serial_number)
    return cbom.model_dump_json(indent=2, by_alias=True, exclude_none=True)
