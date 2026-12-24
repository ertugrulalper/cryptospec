"""Passive JWT, JWE, and opaque token entropy & predictability analyzer."""

from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from cryptospec.analyzers.base import tokenize_identifier
from cryptospec.analyzers.rules import (
    RuleKey,
    build_finding,
    safe_prompt_label,
    sanitize_display_text,
)
from cryptospec.models import (
    CryptoAsset,
    CryptoCategory,
    Location,
    PQCStatus,
    ScanReport,
    Severity,
    TokenMetadata,
)

MAX_JWT_LIFETIME_DAYS: int = 30
MAX_JWT_LIFETIME_SECONDS: int = MAX_JWT_LIFETIME_DAYS * 86_400
MAX_CLAIM_WALK_DEPTH: int = 8

_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-([0-9a-fA-F])[0-9a-fA-F]{3}-"
    r"([0-9a-fA-F])[0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_NIL_UUID = "00000000-0000-0000-0000-000000000000"

_SYMMETRIC_JWS_ALGS: frozenset[str] = frozenset({"HS256", "HS384", "HS512"})
_ASYMMETRIC_JWS_ALGS: frozenset[str] = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "ES256",
        "ES384",
        "ES512",
        "ES256K",
        "EDDSA",
    }
)

_SAFE_JWE_ENC_ALGS: frozenset[str] = frozenset(
    {
        "A128GCM",
        "A192GCM",
        "A256GCM",
        "A128CBC-HS256",
        "A192CBC-HS384",
        "A256CBC-HS512",
    }
)
_ASYMMETRIC_JWE_ALGS: frozenset[str] = frozenset(
    {
        "RSA-OAEP",
        "RSA-OAEP-256",
        "RSA-OAEP-384",
        "RSA-OAEP-512",
        "ECDH-ES",
        "ECDH-ES+A128KW",
        "ECDH-ES+A192KW",
        "ECDH-ES+A256KW",
    }
)
_WEAK_JWE_ALGS: frozenset[str] = frozenset({"RSA1_5", "NONE"})

_SENSITIVE_CLAIM_EXACT: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "password_hash",
        "hashed_password",
        "secret",
        "client_secret",
        "api_secret",
        "shared_secret",
        "totp_secret",
        "mfa_secret",
        "private_key",
        "privkey",
        "signing_key",
        "encryption_key",
        "master_key",
        "secret_key",
        "ssn",
        "social_security",
        "social_security_number",
        "credit_card",
        "card_number",
        "cc_number",
        "pan",
        "cvv",
        "cvc",
        "card_cvv",
        "api_key",
        "apikey",
        "access_secret",
        "db_password",
        "pin",
    }
)

_SENSITIVE_CLAIM_TOKENS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "secret",
        "ssn",
        "cvv",
        "cvc",
        "privkey",
        "apikey",
    }
)

_SENSITIVE_CLAIM_PAIRS: tuple[tuple[str, str], ...] = (
    ("private", "key"),
    ("signing", "key"),
    ("encryption", "key"),
    ("master", "key"),
    ("api", "key"),
    ("credit", "card"),
    ("card", "number"),
    ("social", "security"),
)

_DANGEROUS_KID_MARKERS: tuple[str, ...] = (
    "..",
    "/",
    "\\",
    "\x00",
    "http://",
    "https://",
    "file://",
    "|",
    ";",
    "'",
    '"',
    "$",
)


@dataclass(frozen=True)
class EntropyMetrics:
    """Shannon and alphabet-based effective entropy metrics for a token."""

    length: int
    shannon_bits_per_char: float
    total_shannon_bits: float
    alphabet_name: str
    alphabet_size: int
    effective_entropy_bits: float


def mask_token(token: str) -> str:
    """Return a safely redacted display preview without exposing the full raw token."""
    cleaned = token.strip()
    if len(cleaned) <= 12:
        return "<redacted>"
    prefix = sanitize_display_text(cleaned[:6], max_length=6)
    suffix = sanitize_display_text(cleaned[-4:], max_length=4)
    if not prefix or not suffix:
        return "<redacted>"
    return f"{prefix}...{suffix}"


def _strip_bearer_prefix(raw_token: str) -> str:
    """Strip an optional leading 'Bearer ' prefix from copied Authorization headers."""
    stripped = raw_token.strip()
    if len(stripped) > 7 and stripped[:7].lower() == "bearer ":
        candidate = stripped[7:].strip()
        if candidate:
            return candidate
    return stripped


def _classify_alphabet(token: str) -> tuple[str, int, int]:
    """Classify the character alphabet, returning (name, alphabet_size, effective_len)."""
    if not token:
        return "empty", 0, 0

    chars = set(token)
    if all("0" <= c <= "9" for c in chars):
        return "numeric", 10, len(token)
    if all(c in "0123456789abcdef" for c in chars) or all(c in "0123456789ABCDEF" for c in chars):
        return "hex", 16, len(token)
    if all(c in "0123456789abcdefABCDEF" for c in chars):
        return "hex", 16, len(token)
    if all("a" <= c <= "z" for c in chars) or all("A" <= c <= "Z" for c in chars):
        return "alpha", 26, len(token)
    if all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=" for c in chars):
        return "base32", 32, len(token.rstrip("="))
    if all(c.isalnum() and c.isascii() for c in chars):
        return "alphanumeric", 62, len(token)
    if all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=" for c in chars):
        return "base64url", 64, len(token.rstrip("="))
    if all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for c in chars):
        return "base64", 64, len(token.rstrip("="))
    return "ascii", 94, len(token)


def calculate_entropy(token: str) -> EntropyMetrics:
    """Calculate Shannon entropy (per-char and total) plus alphabet-based effective entropy."""
    length = len(token)
    if length == 0:
        return EntropyMetrics(
            length=0,
            shannon_bits_per_char=0.0,
            total_shannon_bits=0.0,
            alphabet_name="empty",
            alphabet_size=0,
            effective_entropy_bits=0.0,
        )

    counts = Counter(token)
    shannon_per_char = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    total_shannon = shannon_per_char * length

    alphabet_name, alphabet_size, effective_len = _classify_alphabet(token)
    if alphabet_size <= 1 or effective_len == 0 or shannon_per_char <= 0.0:
        effective_bits = 0.0
    else:
        alphabet_capacity = effective_len * math.log2(alphabet_size)
        # Expected distinct symbols in `effective_len` uniform draws from `alphabet_size`
        miss_prob = ((alphabet_size - 1.0) / alphabet_size) ** effective_len
        expected_distinct = alphabet_size * (1.0 - miss_prob)
        expected_shannon = math.log2(max(expected_distinct, 1.0))
        baseline = max(0.90 * expected_shannon, 0.5)
        uniformity_ratio = min(1.0, shannon_per_char / baseline)
        effective_bits = alphabet_capacity * uniformity_ratio

    return EntropyMetrics(
        length=length,
        shannon_bits_per_char=round(shannon_per_char, 3),
        total_shannon_bits=round(total_shannon, 2),
        alphabet_name=alphabet_name,
        alphabet_size=alphabet_size,
        effective_entropy_bits=round(effective_bits, 2),
    )


def _b64url_decode_json_dict(segment: str) -> dict[str, Any] | None:
    """Safely base64url-decode a JWT/JWE segment into a JSON object without verifying signatures."""
    if not segment or not _BASE64URL_RE.match(segment):
        return None
    padding = "=" * ((4 - len(segment) % 4) % 4)
    try:
        decoded_bytes = base64.urlsafe_b64decode(segment + padding)
        parsed = json.loads(decoded_bytes.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def _is_sensitive_claim_key(key: str) -> bool:
    """Return True if a JWT payload claim key indicates secrets, credentials, or sensitive PII."""
    lowered = key.strip().lower()
    if lowered in _SENSITIVE_CLAIM_EXACT:
        return True
    tokens = tokenize_identifier(lowered)
    if any(tok in _SENSITIVE_CLAIM_TOKENS for tok in tokens):
        return True
    for first, second in _SENSITIVE_CLAIM_PAIRS:
        for idx in range(len(tokens) - 1):
            if tokens[idx] == first and tokens[idx + 1] == second:
                return True
    return False


def _find_sensitive_claim_keys(
    payload: dict[str, Any],
    *,
    prefix: str = "",
    depth: int = 0,
) -> list[str]:
    """Recursively locate sensitive claim key names in a JWT payload without returning values."""
    if depth > MAX_CLAIM_WALK_DEPTH:
        return []
    found: list[str] = []
    for raw_key, value in payload.items():
        key_str = str(raw_key)
        qualified = f"{prefix}.{key_str}" if prefix else key_str
        if _is_sensitive_claim_key(key_str):
            found.append(sanitize_display_text(qualified, max_length=48))
        elif isinstance(value, dict):
            found.extend(_find_sensitive_claim_keys(value, prefix=qualified, depth=depth + 1))
    return found


def _inspect_jose_header_parameters(
    header: dict[str, Any],
    *,
    masked: str,
    component: str,
    report: ScanReport,
) -> None:
    """Check JWT/JWE headers for dangerous key-resolution parameters (jku, x5u, jwk, kid)."""
    reasons: list[str] = []
    flagged_params: list[str] = []

    if "jku" in header:
        flagged_params.append("jku")
        reasons.append("`jku` (remote JWK Set URL)")
    if "x5u" in header:
        flagged_params.append("x5u")
        reasons.append("`x5u` (remote X.509 certificate URL)")
    if "jwk" in header:
        flagged_params.append("jwk")
        reasons.append("embedded `jwk` key")

    kid_val = header.get("kid")
    if isinstance(kid_val, str) and any(
        marker in kid_val.lower() for marker in _DANGEROUS_KID_MARKERS
    ):
        flagged_params.append("kid")
        reasons.append("path-traversal/injection-like `kid`")

    if reasons:
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_DANGEROUS_HEADER,
                language="tok",
                location=Location(target=masked, component=component),
                algorithm=", ".join(flagged_params),
                context={"detail": ", ".join(reasons)},
            )
        )


def _format_unix_timestamp(ts: int | float) -> str | None:
    """Format a numeric Unix timestamp to ISO-8601 UTC safely."""
    try:
        dt = datetime.fromtimestamp(float(ts), tz=UTC)
        return dt.isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _audit_jwe(
    header: dict[str, Any],
    *,
    masked: str,
    metrics: EntropyMetrics,
    report: ScanReport,
) -> TokenMetadata:
    """Audit a 5-part JWE compact-serialization token cleanly without misparsing as JWS."""
    raw_alg = str(header.get("alg", "")) if header.get("alg") is not None else ""
    raw_enc = str(header.get("enc", "")) if header.get("enc") is not None else ""
    safe_alg = sanitize_display_text(raw_alg, max_length=48) or "UNKNOWN"
    safe_enc = sanitize_display_text(raw_enc, max_length=48) or "UNKNOWN"
    alg_upper = safe_alg.upper()
    enc_upper = safe_enc.upper()

    header_keys = [sanitize_display_text(str(k), max_length=32) for k in header][:20]
    header_loc = Location(target=masked, component="JWE Header")

    _inspect_jose_header_parameters(header, masked=masked, component="JWE Header", report=report)

    if alg_upper in _WEAK_JWE_ALGS:
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_WEAK_ALG,
                language="tok",
                location=header_loc,
                algorithm=safe_alg,
            )
        )
    elif alg_upper in _ASYMMETRIC_JWE_ALGS:
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_QUANTUM_VULNERABLE,
                language="tok",
                location=header_loc,
                algorithm=safe_alg,
                context={"pqc_alternative": "NIST ML-KEM (FIPS 203)"},
            )
        )

    if enc_upper in _SAFE_JWE_ENC_ALGS:
        report.assets.append(
            CryptoAsset(
                algorithm=f"JWE ({safe_enc})",
                category=CryptoCategory.JWT,
                pqc_status=PQCStatus.SAFE,
                location=header_loc,
                primitive="authenticated-encryption",
            )
        )
    else:
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_WEAK_ALG,
                language="tok",
                location=header_loc,
                algorithm=safe_enc,
            )
        )

    return TokenMetadata(
        masked_token=masked,
        token_type="JWE",
        length=metrics.length,
        shannon_bits_per_char=metrics.shannon_bits_per_char,
        total_shannon_bits=metrics.total_shannon_bits,
        alphabet_name=metrics.alphabet_name,
        effective_entropy_bits=metrics.effective_entropy_bits,
        jwt_algorithm=f"{safe_alg}/{safe_enc}",
        jwt_header_keys=header_keys,
    )


def _audit_jwt(
    header: dict[str, Any],
    payload: dict[str, Any],
    *,
    signature_present: bool,
    masked: str,
    metrics: EntropyMetrics,
    report: ScanReport,
    now: datetime,
) -> TokenMetadata:
    """Audit a 3-part JWS or 2-part unsecured JWT without verifying against unknown secrets."""
    raw_alg = header.get("alg")
    alg_str = sanitize_display_text(str(raw_alg), max_length=48) if raw_alg is not None else ""
    alg_upper = alg_str.upper()

    header_keys = [sanitize_display_text(str(k), max_length=32) for k in header][:20]
    claim_keys = [sanitize_display_text(str(k), max_length=32) for k in payload][:30]

    header_loc = Location(target=masked, component="JWT Header")
    payload_loc = Location(target=masked, component="JWT Payload")

    # 1. alg: none or missing signature
    if not alg_str or alg_upper == "NONE" or not signature_present:
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_ALG_NONE,
                language="tok",
                location=header_loc,
                algorithm=alg_str or "none",
            )
        )
    elif alg_upper in _SYMMETRIC_JWS_ALGS:
        report.assets.append(
            CryptoAsset(
                algorithm=alg_upper,
                category=CryptoCategory.JWT,
                pqc_status=PQCStatus.SAFE,
                location=header_loc,
                primitive="mac",
            )
        )
    elif alg_upper in _ASYMMETRIC_JWS_ALGS:
        display_alg = "EdDSA" if alg_upper == "EDDSA" else alg_upper
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_QUANTUM_VULNERABLE,
                language="tok",
                location=header_loc,
                algorithm=display_alg,
                context={"pqc_alternative": "NIST ML-DSA (FIPS 204)"},
            )
        )
    else:
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_WEAK_ALG,
                language="tok",
                location=header_loc,
                algorithm=alg_str,
            )
        )

    # 2. Dangerous header parameters (jku, x5u, jwk, traversal kid)
    _inspect_jose_header_parameters(header, masked=masked, component="JWT Header", report=report)

    # 3. Expiration (`exp`) and lifetime (`exp - iat`) checks
    exp_raw = payload.get("exp")
    iat_raw = payload.get("iat")
    expires_at_iso: str | None = None
    now_ts = now.timestamp()

    if not isinstance(exp_raw, (int, float)) or isinstance(exp_raw, bool):
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_MISSING_EXP,
                language="tok",
                location=payload_loc,
                algorithm=alg_str or "JWT",
            )
        )
    else:
        expires_at_iso = _format_unix_timestamp(exp_raw)
        if exp_raw < now_ts:
            report.findings.append(
                build_finding(
                    RuleKey.TOK_JWT_EXPIRED,
                    language="tok",
                    location=payload_loc,
                    algorithm=alg_str or "JWT",
                    context={"expires_at": expires_at_iso or str(int(exp_raw))},
                )
            )

        lifetime_seconds: float | None = None
        if isinstance(iat_raw, (int, float)) and not isinstance(iat_raw, bool):
            lifetime_seconds = float(exp_raw) - float(iat_raw)
        elif exp_raw > now_ts:
            lifetime_seconds = float(exp_raw) - now_ts

        if lifetime_seconds is not None and lifetime_seconds > MAX_JWT_LIFETIME_SECONDS:
            lifetime_days = max(MAX_JWT_LIFETIME_DAYS + 1, round(lifetime_seconds / 86_400))
            report.findings.append(
                build_finding(
                    RuleKey.TOK_JWT_LONG_LIVED,
                    language="tok",
                    location=payload_loc,
                    algorithm=alg_str or "JWT",
                    context={"lifetime_days": str(lifetime_days)},
                )
            )

    # 4. Sensitive plaintext payload fields
    sensitive_keys = _find_sensitive_claim_keys(payload)
    if sensitive_keys:
        safe_keys_display = ", ".join(
            safe_prompt_label(k, fallback="<sensitive_key>") for k in sensitive_keys[:10]
        )
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_SENSITIVE_CLAIM,
                language="tok",
                location=payload_loc,
                algorithm="JWT Payload (Unencrypted)",
                context={"claim_keys": safe_keys_display},
            )
        )

    return TokenMetadata(
        masked_token=masked,
        token_type="JWT",
        length=metrics.length,
        shannon_bits_per_char=metrics.shannon_bits_per_char,
        total_shannon_bits=metrics.total_shannon_bits,
        alphabet_name=metrics.alphabet_name,
        effective_entropy_bits=metrics.effective_entropy_bits,
        jwt_algorithm=alg_str or "none",
        jwt_header_keys=header_keys,
        jwt_claim_keys=claim_keys,
        jwt_expires_at=expires_at_iso,
    )


def _is_raw_unix_timestamp(token: str) -> str | None:
    """Return 'seconds' or 'milliseconds' if token is a raw Unix timestamp (2001-2100)."""
    if not token.isdigit():
        return None
    if len(token) == 10:
        val = int(token)
        if 1_000_000_000 <= val <= 4_102_444_800:
            return "seconds"
    if len(token) == 13:
        val = int(token)
        if 1_000_000_000_000 <= val <= 4_102_444_800_000:
            return "milliseconds"
    return None


def _detect_predictable_pattern(token: str, metrics: EntropyMetrics) -> tuple[str, Severity] | None:
    """Detect repeating, sequential, or low-keyspace numeric-only opaque token patterns."""
    n = len(token)
    if n >= 4:
        max_period = min(8, n // 3)
        for period in range(1, max_period + 1):
            matches = sum(1 for i in range(n) if token[i] == token[i % period])
            if matches / n >= 0.85:
                return (
                    f"repeating {period}-character pattern across {n} characters",
                    Severity.CRITICAL,
                )

    if n >= 6:
        seq_steps = sum(1 for i in range(n - 1) if abs(ord(token[i + 1]) - ord(token[i])) == 1)
        if seq_steps / (n - 1) >= 0.75:
            return (
                f"sequential character progression across {n} characters",
                Severity.CRITICAL,
            )

    if token.isdigit() and metrics.effective_entropy_bits < 128.0:
        sev = Severity.CRITICAL if metrics.effective_entropy_bits < 64.0 else Severity.HIGH
        return (
            f"numeric-only token ({n} digits, ~{metrics.effective_entropy_bits:.1f} bits)",
            sev,
        )

    return None


def _audit_opaque_token(
    token: str,
    *,
    masked: str,
    metrics: EntropyMetrics,
    report: ScanReport,
) -> TokenMetadata:
    """Audit an opaque (non-JWT/JWE) token for UUID version, timestamps, patterns, and entropy."""
    loc = Location(target=masked, component="Opaque Token")
    token_type = "Opaque"

    # 1. Canonical hyphenated UUID detection (avoids false positives on random 32-hex tokens)
    uuid_match = _UUID_RE.match(token)
    if uuid_match is not None:
        if token.lower() == _NIL_UUID:
            token_type = "UUID (Nil)"
            report.findings.append(
                build_finding(
                    RuleKey.TOK_PREDICTABLE_PATTERN,
                    language="tok",
                    location=loc,
                    algorithm="Nil UUID",
                    severity=Severity.CRITICAL,
                    context={"pattern_detail": "all-zero nil UUID has 0 bits of entropy"},
                )
            )
            return _build_opaque_metadata(masked, token_type, metrics)

        version_nibble = uuid_match.group(1).lower()
        variant_nibble = uuid_match.group(2).lower()
        if version_nibble == "1":
            token_type = "UUIDv1"
            report.findings.append(
                build_finding(
                    RuleKey.TOK_UUIDV1,
                    language="tok",
                    location=loc,
                    algorithm="UUIDv1",
                )
            )
            return _build_opaque_metadata(masked, token_type, metrics)

        if version_nibble == "4" and variant_nibble in {"8", "9", "a", "b"}:
            token_type = "UUIDv4"
            report.assets.append(
                CryptoAsset(
                    algorithm="UUIDv4 (122-bit CSPRNG)",
                    category=CryptoCategory.TOKEN,
                    pqc_status=PQCStatus.SAFE,
                    location=loc,
                    primitive="csprng-token",
                )
            )
            return _build_opaque_metadata(masked, token_type, metrics)

    # 2. Raw Unix timestamp detection
    ts_precision = _is_raw_unix_timestamp(token)
    if ts_precision is not None:
        token_type = "Timestamp"
        report.findings.append(
            build_finding(
                RuleKey.TOK_TIMESTAMP,
                language="tok",
                location=loc,
                algorithm=f"Unix Timestamp ({ts_precision})",
                context={"precision": ts_precision},
            )
        )
        return _build_opaque_metadata(masked, token_type, metrics)

    # 3. Repeating / sequential / numeric-only predictable structures
    pattern_hit = _detect_predictable_pattern(token, metrics)
    if pattern_hit is not None:
        pattern_detail, pattern_sev = pattern_hit
        token_type = "Predictable Opaque"
        report.findings.append(
            build_finding(
                RuleKey.TOK_PREDICTABLE_PATTERN,
                language="tok",
                location=loc,
                algorithm="Predictable Token",
                severity=pattern_sev,
                context={"pattern_detail": pattern_detail},
            )
        )
        return _build_opaque_metadata(masked, token_type, metrics)

    # 4. Entropy threshold evaluation
    eff_bits = metrics.effective_entropy_bits
    if eff_bits < 128.0:
        if eff_bits < 64.0:
            sev = Severity.CRITICAL
        elif eff_bits < 96.0:
            sev = Severity.HIGH
        else:
            sev = Severity.MEDIUM

        report.findings.append(
            build_finding(
                RuleKey.TOK_LOW_ENTROPY,
                language="tok",
                location=loc,
                algorithm=f"Opaque Token ({metrics.alphabet_name})",
                severity=sev,
                context={
                    "effective_bits": f"{eff_bits:.1f}",
                    "shannon_total": f"{metrics.total_shannon_bits:.1f}",
                    "length": str(metrics.length),
                    "alphabet": metrics.alphabet_name,
                },
            )
        )
    else:
        report.assets.append(
            CryptoAsset(
                algorithm=(
                    f"High-Entropy Token ({metrics.alphabet_name}, ~{round(eff_bits)} bits)"
                ),
                category=CryptoCategory.TOKEN,
                pqc_status=PQCStatus.SAFE,
                location=loc,
                primitive="opaque-token",
            )
        )

    return _build_opaque_metadata(masked, token_type, metrics)


def _build_opaque_metadata(
    masked: str,
    token_type: str,
    metrics: EntropyMetrics,
) -> TokenMetadata:
    return TokenMetadata(
        masked_token=masked,
        token_type=token_type,
        length=metrics.length,
        shannon_bits_per_char=metrics.shannon_bits_per_char,
        total_shannon_bits=metrics.total_shannon_bits,
        alphabet_name=metrics.alphabet_name,
        effective_entropy_bits=metrics.effective_entropy_bits,
    )


def analyze_token(raw_token: str, *, now: datetime | None = None) -> ScanReport:
    """Passively audit a JWT, JWE, or opaque security token without brute-forcing or leaking it."""
    token = _strip_bearer_prefix(raw_token)
    masked = mask_token(token)
    report = ScanReport(target=masked, scan_type="token")

    if not token:
        report.errors.append("Empty token input provided.")
        return report

    current_time = now or datetime.now(UTC)
    metrics = calculate_entropy(token)
    parts = token.split(".")

    # 1. Detect 5-part JWE compact serialization
    if len(parts) == 5 and all(_BASE64URL_RE.match(part) for part in parts):
        jwe_header = _b64url_decode_json_dict(parts[0])
        if jwe_header is not None and "enc" in jwe_header:
            report.token_metadata = _audit_jwe(
                jwe_header,
                masked=masked,
                metrics=metrics,
                report=report,
            )
            return report

    # 2. Detect 3-part JWS or 2-part unsecured JWT
    if len(parts) in (2, 3):
        jwt_header = _b64url_decode_json_dict(parts[0])
        jwt_payload = _b64url_decode_json_dict(parts[1])
        is_jose_header = jwt_header is not None and bool(
            set(jwt_header.keys()) & {"alg", "typ", "kid", "jku", "x5u", "jwk"}
        )
        sig_valid_b64 = len(parts) == 2 or bool(_BASE64URL_RE.match(parts[2]))
        if is_jose_header and jwt_header is not None and jwt_payload is not None and sig_valid_b64:
            signature_present = len(parts) == 3 and len(parts[2]) > 0
            report.token_metadata = _audit_jwt(
                jwt_header,
                jwt_payload,
                signature_present=signature_present,
                masked=masked,
                metrics=metrics,
                report=report,
                now=current_time,
            )
            return report

    # 3. Opaque token entropy & structure analysis
    report.token_metadata = _audit_opaque_token(
        token,
        masked=masked,
        metrics=metrics,
        report=report,
    )
    return report
