"""Passive JWT, JWE, and opaque token entropy & predictability analyzer."""

from __future__ import annotations

import base64
import itertools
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
MAX_CLAIM_WALK_NODES: int = 500
MAX_TOKEN_LENGTH: int = 65_536

_BEARER_PREFIX_RE = re.compile(r"(?i)^bearer\s+")
_BASE64URL_JOSE_PART_RE = re.compile(r"^[A-Za-z0-9_-]*={0,2}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-([0-9a-fA-F])[0-9a-fA-F]{3}-"
    r"([0-9a-fA-F])[0-9a-fA-F]{3}-[0-9a-fA-F]{12}$"
)
_NIL_UUID = "00000000-0000-0000-0000-000000000000"
_MAX_UUID = "ffffffff-ffff-ffff-ffff-ffffffffffff"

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
_SYMMETRIC_JWE_ALGS: frozenset[str] = frozenset(
    {
        "DIR",
        "A128KW",
        "A192KW",
        "A256KW",
        "A128GCMKW",
        "A192GCMKW",
        "A256GCMKW",
        "PBES2-HS256+A128KW",
        "PBES2-HS384+A192KW",
        "PBES2-HS512+A256KW",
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
    """Return a safely redacted display preview without exposing short or raw tokens."""
    sanitized = sanitize_display_text(token, max_length=min(len(token), MAX_TOKEN_LENGTH) + 1)
    cleaned = sanitized.strip()
    if len(cleaned) < 24:
        return "<redacted>"
    prefix = cleaned[:4]
    suffix = cleaned[-4:]
    if not prefix or not suffix:
        return "<redacted>"
    return f"{prefix}...{suffix}"


def _strip_bearer_prefix(raw_token: str) -> str:
    """Strip an optional leading 'Bearer' prefix (including tabs/whitespace variants)."""
    leading_stripped = raw_token.lstrip()
    match = _BEARER_PREFIX_RE.match(leading_stripped)
    if match is not None:
        return leading_stripped[match.end() :].strip()
    return leading_stripped.strip()


def _classify_alphabet(token: str) -> tuple[str, int, int]:
    """Classify the character alphabet, returning (name, alphabet_size, effective_len)."""
    if not token:
        return "empty", 0, 0

    chars = set(token)
    if any(c.isspace() for c in chars):
        return "whitespace", 0, len(token)
    if all("0" <= c <= "9" for c in chars):
        return "numeric", 10, len(token)
    if all(c in "0123456789abcdef" for c in chars) or all(c in "0123456789ABCDEF" for c in chars):
        return "hex", 16, len(token)
    if all(c in "0123456789abcdefABCDEF" for c in chars):
        return "hex", 16, len(token)
    if all("a" <= c <= "z" for c in chars) or all("A" <= c <= "Z" for c in chars):
        return "alpha", 26, len(token)
    stripped_pad = token.rstrip("=")
    pad_valid = "=" not in stripped_pad
    if (
        pad_valid
        and stripped_pad
        and all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" for c in stripped_pad)
    ):
        return "base32", 32, len(stripped_pad)
    if all(("a" <= c <= "z" or "0" <= c <= "9") for c in chars) or all(
        ("A" <= c <= "Z" or "0" <= c <= "9") for c in chars
    ):
        return "alphanumeric-single-case", 36, len(token)
    # Single-case strings with '-' or '_' separators (e.g., kebab-case/snake_case prose)
    # must not be misclassified as 64-character base64url.
    if all(("a" <= c <= "z" or "0" <= c <= "9" or c in "-_") for c in chars) or all(
        ("A" <= c <= "Z" or "0" <= c <= "9" or c in "-_") for c in chars
    ):
        non_sep = [c for c in token if c not in "-_"]
        has_digits = any("0" <= c <= "9" for c in non_sep)
        return "slug", (36 if has_digits else 26), len(non_sep)
    if all(c.isalnum() and c.isascii() for c in chars):
        return "alphanumeric", 62, len(token)
    if pad_valid and stripped_pad and all(
        c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        for c in stripped_pad
    ):
        return "base64url", 64, len(stripped_pad)
    if pad_valid and stripped_pad and all(
        c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        for c in stripped_pad
    ):
        return "base64", 64, len(stripped_pad)
    if all(33 <= ord(c) <= 126 for c in chars):
        return "ascii", 94, len(token)
    return "unicode", 94, len(token)


def _expected_uniform_shannon(alphabet_size: int, sample_len: int) -> float:
    """Compute exact finite-sample expected Shannon entropy (bits/char) for uniform i.i.d. draws."""
    if alphabet_size <= 1 or sample_len <= 1:
        return 0.0
    if sample_len > 400:
        return max(
            0.0,
            math.log2(alphabet_size) - (alphabet_size - 1) / (2.0 * sample_len * math.log(2.0)),
        )
    p = 1.0 / alphabet_size
    q = 1.0 - p
    log_p = math.log(p)
    log_q = math.log(q)
    lg_n1 = math.lgamma(sample_len + 1)
    total = 0.0
    for count in range(1, sample_len + 1):
        log_prob = (
            lg_n1
            - math.lgamma(count + 1)
            - math.lgamma(sample_len - count + 1)
            + count * log_p
            + (sample_len - count) * log_q
        )
        if log_prob > -50.0:
            prob = math.exp(log_prob)
            frac = count / sample_len
            total -= prob * frac * math.log2(frac)
    return alphabet_size * total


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
        expected_shannon = _expected_uniform_shannon(alphabet_size, effective_len)
        # 0.80 margin (~3.5+ sigma below exact finite-sample E[H]) eliminates false positives
        # on genuine 128-bit CSPRNG hex/base64url draws while still penalizing skewed tokens.
        baseline = max(0.80 * expected_shannon, 0.5)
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


def _reject_json_constant(constant: str) -> Any:
    """Reject non-RFC-8259 JSON constants (NaN, Infinity, -Infinity)."""
    raise ValueError(f"Non-standard JSON constant not allowed: {constant}")


def _b64url_decode_json_dict(segment: str) -> dict[str, Any] | None:
    """Safely base64url-decode a JWT/JWE segment into a JSON object without verifying signatures."""
    if not segment or not _BASE64URL_JOSE_PART_RE.match(segment):
        return None
    unpadded = segment.rstrip("=")
    if not unpadded or len(unpadded) % 4 == 1:
        return None
    # If padding is present, ensure total length is a valid multiple of 4
    if len(unpadded) != len(segment) and len(segment) % 4 != 0:
        return None
    padding = "=" * ((4 - len(unpadded) % 4) % 4)
    try:
        decoded_bytes = base64.urlsafe_b64decode(unpadded + padding)
        parsed = json.loads(
            decoded_bytes.decode("utf-8"),
            parse_constant=_reject_json_constant,
        )
    except (ValueError, UnicodeDecodeError, RecursionError):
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
    visited: list[int] | None = None,
) -> list[str]:
    """Recursively locate sensitive claim key names in a JWT payload without returning values."""
    if depth > MAX_CLAIM_WALK_DEPTH:
        return []
    counter = visited if visited is not None else [0]
    found: list[str] = []
    for raw_key, value in payload.items():
        if counter[0] >= MAX_CLAIM_WALK_NODES:
            break
        counter[0] += 1
        key_str = str(raw_key)
        qualified = f"{prefix}.{key_str}" if prefix else key_str
        if _is_sensitive_claim_key(key_str):
            found.append(sanitize_display_text(qualified, max_length=48))
        elif isinstance(value, dict):
            found.extend(
                _find_sensitive_claim_keys(
                    value,
                    prefix=qualified,
                    depth=depth + 1,
                    visited=counter,
                )
            )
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
    raw_alg = header.get("alg")
    raw_enc = header.get("enc")
    safe_alg = sanitize_display_text(str(raw_alg), max_length=48) if raw_alg is not None else ""
    safe_enc = sanitize_display_text(str(raw_enc), max_length=48) if raw_enc is not None else ""
    alg_display = safe_alg or "UNKNOWN"
    enc_display = safe_enc or "UNKNOWN"
    alg_upper = alg_display.upper()
    enc_upper = enc_display.upper()

    header_keys = [
        sanitize_display_text(str(k), max_length=32) for k in itertools.islice(header, 20)
    ]
    header_loc = Location(target=masked, component="JWE Header")

    _inspect_jose_header_parameters(header, masked=masked, component="JWE Header", report=report)

    if alg_upper in _SYMMETRIC_JWE_ALGS:
        pass
    elif alg_upper in _ASYMMETRIC_JWE_ALGS:
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_QUANTUM_VULNERABLE,
                language="tok",
                location=header_loc,
                algorithm=alg_display,
                context={"pqc_alternative": "NIST ML-KEM (FIPS 203)"},
            )
        )
    else:
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_WEAK_ALG,
                language="tok",
                location=header_loc,
                algorithm=alg_display,
            )
        )

    if enc_upper in _SAFE_JWE_ENC_ALGS:
        report.assets.append(
            CryptoAsset(
                algorithm=f"JWE ({enc_display})",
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
                algorithm=enc_display,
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
        jwt_algorithm=f"{alg_display}/{enc_display}",
        jwt_header_keys=header_keys,
    )


def _audit_jwt(
    header: dict[str, Any],
    payload: dict[str, Any] | None,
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

    header_keys = [
        sanitize_display_text(str(k), max_length=32) for k in itertools.islice(header, 20)
    ]
    claim_keys = (
        [sanitize_display_text(str(k), max_length=32) for k in itertools.islice(payload, 30)]
        if payload is not None
        else []
    )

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

    if payload is None:
        report.errors.append(
            "JWS payload is not a valid UTF-8 JSON object; audited header only and skipped "
            "payload claim checks."
        )
        return TokenMetadata(
            masked_token=masked,
            token_type="JWS",
            length=metrics.length,
            shannon_bits_per_char=metrics.shannon_bits_per_char,
            total_shannon_bits=metrics.total_shannon_bits,
            alphabet_name=metrics.alphabet_name,
            effective_entropy_bits=metrics.effective_entropy_bits,
            jwt_algorithm=alg_str or "none",
            jwt_header_keys=header_keys,
        )

    # 3. Expiration (`exp`) and lifetime (`exp - iat`) checks
    exp_raw = payload.get("exp")
    iat_raw = payload.get("iat")
    expires_at_iso: str | None = None
    now_ts = now.timestamp()

    exp_is_valid_num = (
        isinstance(exp_raw, (int, float))
        and not isinstance(exp_raw, bool)
        and math.isfinite(exp_raw)
    )
    if not exp_is_valid_num:
        report.findings.append(
            build_finding(
                RuleKey.TOK_JWT_MISSING_EXP,
                language="tok",
                location=payload_loc,
                algorithm=alg_str or "JWT",
            )
        )
    else:
        assert isinstance(exp_raw, (int, float))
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
        iat_is_valid_num = (
            isinstance(iat_raw, (int, float))
            and not isinstance(iat_raw, bool)
            and math.isfinite(iat_raw)
        )
        if iat_is_valid_num:
            assert isinstance(iat_raw, (int, float))
            lifetime_seconds = float(exp_raw) - float(iat_raw)
        elif exp_raw > now_ts:
            lifetime_seconds = float(exp_raw) - now_ts

        if (
            lifetime_seconds is not None
            and math.isfinite(lifetime_seconds)
            and lifetime_seconds > MAX_JWT_LIFETIME_SECONDS
        ):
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

    # 0. Reject internal whitespace (prose, pasted multi-line input, or malformed token)
    if any(ch.isspace() for ch in token):
        report.errors.append(
            "Token contains internal whitespace; ensure you did not paste prose or multiple values."
        )
        report.findings.append(
            build_finding(
                RuleKey.TOK_PREDICTABLE_PATTERN,
                language="tok",
                location=loc,
                algorithm="Whitespace Token",
                severity=Severity.HIGH,
                context={
                    "pattern_detail": (
                        "internal whitespace indicates formatted text or non-uniform token "
                        "encoding rather than a CSPRNG secret"
                    )
                },
            )
        )
        return _build_opaque_metadata(masked, "Malformed / Whitespace", metrics)

    # 1. Canonical hyphenated UUID detection (handles all RFC 4122 / RFC 9562 versions explicitly)
    uuid_match = _UUID_RE.match(token)
    if uuid_match is not None:
        lowered_uuid = token.lower()
        uuid_metrics = EntropyMetrics(
            length=metrics.length,
            shannon_bits_per_char=metrics.shannon_bits_per_char,
            total_shannon_bits=metrics.total_shannon_bits,
            alphabet_name="uuid",
            alphabet_size=16,
            effective_entropy_bits=0.0,
        )
        if lowered_uuid == _NIL_UUID:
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
            return _build_opaque_metadata(masked, "UUID (Nil)", uuid_metrics)

        if lowered_uuid == _MAX_UUID:
            report.findings.append(
                build_finding(
                    RuleKey.TOK_PREDICTABLE_PATTERN,
                    language="tok",
                    location=loc,
                    algorithm="Max UUID",
                    severity=Severity.CRITICAL,
                    context={"pattern_detail": "all-ones max UUID has 0 bits of entropy"},
                )
            )
            return _build_opaque_metadata(masked, "UUID (Max)", uuid_metrics)

        version_nibble = uuid_match.group(1).lower()
        variant_nibble = uuid_match.group(2).lower()
        if version_nibble == "1":
            report.findings.append(
                build_finding(
                    RuleKey.TOK_UUIDV1,
                    language="tok",
                    location=loc,
                    algorithm="UUIDv1",
                )
            )
            return _build_opaque_metadata(masked, "UUIDv1", uuid_metrics)

        if version_nibble in {"2", "6"}:
            ver_label = f"UUIDv{version_nibble}"
            detail = (
                "time-based UUIDv6 reorders UUIDv1 timestamp and node fields, remaining "
                "predictable and leaking creation time"
                if version_nibble == "6"
                else "DCE Security UUIDv2 embeds creation timestamp and local POSIX UID/GID"
            )
            report.findings.append(
                build_finding(
                    RuleKey.TOK_PREDICTABLE_PATTERN,
                    language="tok",
                    location=loc,
                    algorithm=ver_label,
                    severity=Severity.HIGH,
                    context={"pattern_detail": detail},
                )
            )
            return _build_opaque_metadata(masked, ver_label, uuid_metrics)

        if version_nibble in {"3", "5"}:
            ver_label = f"UUIDv{version_nibble}"
            hash_name = "MD5" if version_nibble == "3" else "SHA-1"
            report.findings.append(
                build_finding(
                    RuleKey.TOK_PREDICTABLE_PATTERN,
                    language="tok",
                    location=loc,
                    algorithm=f"{ver_label} ({hash_name})",
                    severity=Severity.HIGH,
                    context={
                        "pattern_detail": (
                            f"deterministic {hash_name} name-based {ver_label} is reproducible "
                            "from namespace and input name rather than CSPRNG randomness"
                        )
                    },
                )
            )
            return _build_opaque_metadata(masked, ver_label, uuid_metrics)

        if version_nibble == "7":
            v7_metrics = EntropyMetrics(
                length=metrics.length,
                shannon_bits_per_char=metrics.shannon_bits_per_char,
                total_shannon_bits=metrics.total_shannon_bits,
                alphabet_name="uuid",
                alphabet_size=16,
                effective_entropy_bits=74.0,
            )
            report.findings.append(
                build_finding(
                    RuleKey.TOK_PREDICTABLE_PATTERN,
                    language="tok",
                    location=loc,
                    algorithm="UUIDv7",
                    severity=Severity.HIGH,
                    context={
                        "pattern_detail": (
                            "UUIDv7 embeds a 48-bit Unix millisecond timestamp and provides only "
                            "74 bits of randomness (below the 128-bit security token baseline)"
                        )
                    },
                )
            )
            return _build_opaque_metadata(masked, "UUIDv7", v7_metrics)

        if version_nibble == "4" and variant_nibble in {"8", "9", "a", "b"}:
            v4_metrics = EntropyMetrics(
                length=metrics.length,
                shannon_bits_per_char=metrics.shannon_bits_per_char,
                total_shannon_bits=metrics.total_shannon_bits,
                alphabet_name="uuid",
                alphabet_size=16,
                effective_entropy_bits=122.0,
            )
            report.assets.append(
                CryptoAsset(
                    algorithm="UUIDv4 (122-bit CSPRNG)",
                    category=CryptoCategory.TOKEN,
                    pqc_status=PQCStatus.SAFE,
                    location=loc,
                    primitive="csprng-token",
                )
            )
            return _build_opaque_metadata(masked, "UUIDv4", v4_metrics)

        # Custom UUIDv8 or non-standard variant: never inflate hyphens to 64-char base64url
        hex_only = lowered_uuid.replace("-", "")
        hex_metrics = calculate_entropy(hex_only)
        capped_bits = min(hex_metrics.effective_entropy_bits, 122.0)
        custom_metrics = EntropyMetrics(
            length=metrics.length,
            shannon_bits_per_char=hex_metrics.shannon_bits_per_char,
            total_shannon_bits=hex_metrics.total_shannon_bits,
            alphabet_name="uuid",
            alphabet_size=16,
            effective_entropy_bits=round(capped_bits, 2),
        )
        report.findings.append(
            build_finding(
                RuleKey.TOK_LOW_ENTROPY,
                language="tok",
                location=loc,
                algorithm=f"UUID (v{version_nibble})",
                severity=Severity.MEDIUM if capped_bits >= 96.0 else Severity.HIGH,
                context={
                    "effective_bits": f"{capped_bits:.1f}",
                    "shannon_total": f"{hex_metrics.total_shannon_bits:.1f}",
                    "length": str(metrics.length),
                    "alphabet": "uuid",
                },
            )
        )
        return _build_opaque_metadata(masked, f"UUIDv{version_nibble}", custom_metrics)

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
    if len(raw_token) > MAX_TOKEN_LENGTH:
        report = ScanReport(target="<redacted>", scan_type="token")
        report.errors.append(
            f"Token input exceeds maximum supported length ({MAX_TOKEN_LENGTH} characters)."
        )
        return report

    token = _strip_bearer_prefix(raw_token)
    masked = mask_token(token)
    report = ScanReport(target=masked, scan_type="token")

    if not token:
        report.errors.append("Empty token input provided.")
        return report

    if now is None:
        current_time = datetime.now(UTC)
    elif now.tzinfo is None:
        current_time = now.replace(tzinfo=UTC)
    else:
        current_time = now.astimezone(UTC)

    metrics = calculate_entropy(token)
    parts = token.split(".")

    # 1. Detect 5-part JWE compact serialization (allowing optional '=' padding)
    if len(parts) == 5 and all(_BASE64URL_JOSE_PART_RE.match(part) for part in parts):
        jwe_header = _b64url_decode_json_dict(parts[0])
        if jwe_header is not None and ("enc" in jwe_header or "alg" in jwe_header):
            report.token_metadata = _audit_jwe(
                jwe_header,
                masked=masked,
                metrics=metrics,
                report=report,
            )
            return report

    # 2. Detect 3-part JWS or 2-part unsecured JWT (audit header even if payload is non-JSON)
    if len(parts) in (2, 3):
        jwt_header = _b64url_decode_json_dict(parts[0])
        is_jose_header = jwt_header is not None and bool(
            set(jwt_header.keys()) & {"alg", "typ", "kid", "jku", "x5u", "jwk"}
        )
        sig_valid_b64 = len(parts) == 2 or bool(_BASE64URL_JOSE_PART_RE.match(parts[2]))
        if is_jose_header and jwt_header is not None and sig_valid_b64:
            jwt_payload = _b64url_decode_json_dict(parts[1])
            signature_present = len(parts) == 3 and len(parts[2].rstrip("=")) > 0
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
