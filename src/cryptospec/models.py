"""Core Pydantic v2 data models for CryptoSpec findings, assets, and scan reports."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Severity rating for a cryptographic finding."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class PQCStatus(StrEnum):
    """Post-Quantum Cryptography readiness classification."""

    BROKEN = "BROKEN"
    QUANTUM_VULNERABLE = "QUANTUM_VULNERABLE"
    SAFE = "SAFE"


class Confidence(StrEnum):
    """Analyzer confidence level for a cryptographic finding."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class CryptoCategory(StrEnum):
    """High-level cryptographic primitive category (used for findings and CBOM)."""

    HASH = "HASH"
    CIPHER = "CIPHER"
    KDF = "KDF"
    SIGNATURE = "SIGNATURE"
    ASYMMETRIC = "ASYMMETRIC"
    PRNG = "PRNG"
    JWT = "JWT"
    COMPARISON = "COMPARISON"
    PROTOCOL = "PROTOCOL"


class Location(BaseModel):
    """Source code or endpoint location associated with a finding or asset."""

    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    snippet: str | None = None
    target: str | None = None


class CryptoFinding(BaseModel):
    """Unified normalized cryptographic finding produced by all analyzers."""

    rule_id: str
    title: str
    severity: Severity
    pqc_status: PQCStatus
    category: CryptoCategory
    confidence: Confidence = Confidence.HIGH
    cwe_id: str | None = None
    algorithm: str
    location: Location
    why_weak: str
    remediation: str
    ai_fix_prompt: str


class CryptoAsset(BaseModel):
    """Inventoried cryptographic primitive (primarily SAFE usages for CBOM export)."""

    algorithm: str
    category: CryptoCategory
    pqc_status: PQCStatus = PQCStatus.SAFE
    location: Location
    primitive: str | None = None


class FileAnalysisResult(BaseModel):
    """Structured per-file output from a static analyzer."""

    findings: list[CryptoFinding] = Field(default_factory=list)
    assets: list[CryptoAsset] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    parsed: bool = True


_ACTIONABLE_SEVERITIES: frozenset[Severity] = frozenset(
    {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}
)


class ScanReport(BaseModel):
    """Aggregated result of a CryptoSpec scan."""

    target: str
    scan_type: str = "code"
    files_scanned: int = 0
    findings: list[CryptoFinding] = Field(default_factory=list)
    assets: list[CryptoAsset] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)

    def severity_counts(self) -> dict[Severity, int]:
        """Return counts of findings grouped by severity."""
        counts: dict[Severity, int] = {severity: 0 for severity in Severity}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def pqc_counts(self) -> dict[PQCStatus, int]:
        """Return counts of findings and inventoried assets grouped by PQC status."""
        counts: dict[PQCStatus, int] = {status: 0 for status in PQCStatus}
        for finding in self.findings:
            counts[finding.pqc_status] += 1
        for asset in self.assets:
            counts[asset.pqc_status] += 1
        return counts

    def has_actionable_findings(self) -> bool:
        """Return True if any finding has CRITICAL, HIGH, or MEDIUM severity."""
        return any(f.severity in _ACTIONABLE_SEVERITIES for f in self.findings)
