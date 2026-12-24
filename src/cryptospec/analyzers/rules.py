"""Centralized rule registry and prompt-safe finding builder for CryptoSpec."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Literal

from cryptospec.models import (
    Confidence,
    CryptoCategory,
    CryptoFinding,
    Location,
    PQCStatus,
    Severity,
)

RuleDomain = Literal["py", "js", "tls", "tok"]
LanguageCode = RuleDomain

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_UNICODE_INVISIBLE_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]+")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_SAFE_PROMPT_TOKEN_RE = re.compile(r"^[A-Za-z0-9._\-+]{1,48}$")
_SAFE_PROMPT_TARGET_RE = re.compile(r"^[A-Za-z0-9._:/\-\[\]]{1,120}$")
_SAFE_PROMPT_PATH_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff`]+"
)


def _normalize_utf8_text(value: str) -> str:
    """Replace any lone Unicode surrogates so downstream UTF-8 encoding never fails."""
    return value.encode("utf-8", errors="replace").decode("utf-8")


def sanitize_display_text(value: str, max_length: int = 64) -> str:
    """Strip ANSI escapes, bidi/zero-width, and control characters and truncate text."""
    cleaned = _normalize_utf8_text(value)
    cleaned = _ANSI_ESCAPE_RE.sub("", cleaned)
    cleaned = _UNICODE_INVISIBLE_RE.sub("", cleaned)
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_length:
        if max_length <= 3:
            return cleaned[:max_length]
        return f"{cleaned[: max_length - 3]}..."
    return cleaned


def sanitize_prompt_path(file_path: str | None) -> str:
    """Return a prompt-safe file path representation without control/bidi chars or backticks."""
    if not file_path:
        return "<unknown>"
    cleaned = _normalize_utf8_text(file_path)
    cleaned = _ANSI_ESCAPE_RE.sub("", cleaned)
    cleaned = _SAFE_PROMPT_PATH_RE.sub("", cleaned).strip()
    if len(cleaned) > 160:
        return f"...{cleaned[-157:]}"
    return cleaned or "<unknown>"


def safe_prompt_label(value: str, fallback: str = "the configured primitive") -> str:
    """Validate a label before interpolating into an AI fix prompt to avoid prompt injection."""
    sanitized = sanitize_display_text(value, max_length=48)
    if _SAFE_PROMPT_TOKEN_RE.match(sanitized):
        return sanitized
    return fallback


def safe_prompt_target(value: str | None, fallback: str = "the target endpoint") -> str:
    """Validate a network endpoint or masked token target for safe prompt interpolation."""
    if not value:
        return fallback
    sanitized = sanitize_display_text(value, max_length=120)
    if _SAFE_PROMPT_TARGET_RE.match(sanitized):
        return sanitized
    return fallback


class RuleKey(StrEnum):
    """Canonical rule keys shared across static code, web TLS, and token analyzers."""

    # Phase 1: Static code rules (Python & JS/TS)
    WEAK_HASH = "WEAK_HASH"
    PASSWORD_FAST_HASH = "PASSWORD_FAST_HASH"
    WEAK_PBKDF2 = "WEAK_PBKDF2"
    LEGACY_CIPHER = "LEGACY_CIPHER"
    DEPRECATED_CREATE_CIPHER = "DEPRECATED_CREATE_CIPHER"
    ECB_MODE = "ECB_MODE"
    STATIC_IV_NONCE = "STATIC_IV_NONCE"
    INSECURE_PRNG = "INSECURE_PRNG"
    JWT_ALG_NONE = "JWT_ALG_NONE"
    JWT_UNVERIFIED = "JWT_UNVERIFIED"
    JWT_MISSING_ALGORITHMS = "JWT_MISSING_ALGORITHMS"
    JWT_HARDCODED_SECRET = "JWT_HARDCODED_SECRET"
    TIMING_COMPARISON = "TIMING_COMPARISON"
    WEAK_RSA_KEY = "WEAK_RSA_KEY"
    DEPRECATED_DSA = "DEPRECATED_DSA"
    WEAK_ECC_CURVE = "WEAK_ECC_CURVE"
    QUANTUM_VULNERABLE_ASYMMETRIC = "QUANTUM_VULNERABLE_ASYMMETRIC"

    # Phase 2: Passive Web TLS & HTTP security rules
    TLS_PLAINTEXT_HTTP = "TLS_PLAINTEXT_HTTP"
    TLS_DEPRECATED_PROTOCOL = "TLS_DEPRECATED_PROTOCOL"
    TLS_WEAK_CIPHER = "TLS_WEAK_CIPHER"
    TLS_NO_PFS = "TLS_NO_PFS"
    TLS_CERT_VERIFICATION_FAILED = "TLS_CERT_VERIFICATION_FAILED"
    TLS_CERT_EXPIRED = "TLS_CERT_EXPIRED"
    TLS_CERT_EXPIRING_SOON = "TLS_CERT_EXPIRING_SOON"
    TLS_CERT_WEAK_SIGNATURE = "TLS_CERT_WEAK_SIGNATURE"
    TLS_CERT_WEAK_KEY = "TLS_CERT_WEAK_KEY"
    TLS_CERT_QUANTUM_VULNERABLE = "TLS_CERT_QUANTUM_VULNERABLE"
    TLS_MISSING_HSTS = "TLS_MISSING_HSTS"
    TLS_WEAK_HSTS = "TLS_WEAK_HSTS"
    TLS_INSECURE_COOKIE = "TLS_INSECURE_COOKIE"

    # Phase 2: JWT & Opaque Token entropy rules
    TOK_JWT_ALG_NONE = "TOK_JWT_ALG_NONE"
    TOK_JWT_DANGEROUS_HEADER = "TOK_JWT_DANGEROUS_HEADER"
    TOK_JWT_WEAK_ALG = "TOK_JWT_WEAK_ALG"
    TOK_JWT_QUANTUM_VULNERABLE = "TOK_JWT_QUANTUM_VULNERABLE"
    TOK_JWT_MISSING_EXP = "TOK_JWT_MISSING_EXP"
    TOK_JWT_EXPIRED = "TOK_JWT_EXPIRED"
    TOK_JWT_LONG_LIVED = "TOK_JWT_LONG_LIVED"
    TOK_JWT_SENSITIVE_CLAIM = "TOK_JWT_SENSITIVE_CLAIM"
    TOK_UUIDV1 = "TOK_UUIDV1"
    TOK_TIMESTAMP = "TOK_TIMESTAMP"
    TOK_PREDICTABLE_PATTERN = "TOK_PREDICTABLE_PATTERN"
    TOK_LOW_ENTROPY = "TOK_LOW_ENTROPY"


@dataclass(frozen=True)
class RuleSpec:
    """Shared rule definition and domain-specific remediation metadata."""

    key: RuleKey
    category: CryptoCategory
    default_severity: Severity
    pqc_status: PQCStatus
    cwe_id: str | None
    title_template: str
    why_weak_template: str
    py_rule_id: str | None = None
    js_rule_id: str | None = None
    tls_rule_id: str | None = None
    tok_rule_id: str | None = None
    remediation_py: str | None = None
    remediation_js: str | None = None
    remediation_tls: str | None = None
    remediation_tok: str | None = None
    ai_fix_prompt_py: str | None = None
    ai_fix_prompt_js: str | None = None
    ai_fix_prompt_tls: str | None = None
    ai_fix_prompt_tok: str | None = None

    def rule_id_for(self, domain: RuleDomain) -> str:
        """Return the canonical rule ID for the given analyzer domain."""
        mapping: dict[RuleDomain, str | None] = {
            "py": self.py_rule_id,
            "js": self.js_rule_id,
            "tls": self.tls_rule_id,
            "tok": self.tok_rule_id,
        }
        rule_id = mapping[domain]
        if rule_id is None:
            raise ValueError(f"Rule {self.key} does not define a rule_id for domain '{domain}'")
        return rule_id

    def remediation_for(self, domain: RuleDomain) -> str:
        """Return the remediation template for the given analyzer domain."""
        mapping: dict[RuleDomain, str | None] = {
            "py": self.remediation_py,
            "js": self.remediation_js,
            "tls": self.remediation_tls,
            "tok": self.remediation_tok,
        }
        remediation = mapping[domain]
        if remediation is None:
            raise ValueError(f"Rule {self.key} does not define remediation for domain '{domain}'")
        return remediation

    def ai_fix_prompt_for(self, domain: RuleDomain) -> str:
        """Return the AI fix prompt template for the given analyzer domain."""
        mapping: dict[RuleDomain, str | None] = {
            "py": self.ai_fix_prompt_py,
            "js": self.ai_fix_prompt_js,
            "tls": self.ai_fix_prompt_tls,
            "tok": self.ai_fix_prompt_tok,
        }
        prompt = mapping[domain]
        if prompt is None:
            raise ValueError(
                f"Rule {self.key} does not define ai_fix_prompt for domain '{domain}'"
            )
        return prompt


RULE_REGISTRY: dict[RuleKey, RuleSpec] = {
    RuleKey.WEAK_HASH: RuleSpec(
        key=RuleKey.WEAK_HASH,
        py_rule_id="CS-PY-001",
        js_rule_id="CS-JS-001",
        category=CryptoCategory.HASH,
        default_severity=Severity.MEDIUM,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-328",
        title_template="Weak Cryptographic Hash ({algorithm})",
        why_weak_template=(
            "{algorithm} is cryptographically broken and vulnerable to practical collision "
            "attacks. Avoid it for security digests, signatures, and password hashing."
        ),
        remediation_py=(
            "Use SHA-256 or BLAKE2b for integrity digests, HMAC-SHA256 for message "
            "authentication, and Argon2id (or scrypt with N>=2^17) for password hashing."
        ),
        remediation_js=(
            "Use SHA-256 (`crypto.createHash('sha256')`) for integrity digests, "
            "HMAC-SHA256 for message authentication, and Argon2id or `crypto.scrypt` "
            "(N>=2^17) for password hashing."
        ),
        ai_fix_prompt_py=(
            "Replace the weak hash primitive in {file_path} (line {line}) with "
            "`hashlib.sha256` / `hashlib.blake2b` for data integrity, or Argon2id "
            "(`argon2-cffi`) / `hashlib.scrypt` if hashing passwords."
        ),
        ai_fix_prompt_js=(
            "Replace the weak hash primitive in {file_path} (line {line}) with "
            "`crypto.createHash('sha256')` for checksums or Argon2id / `crypto.scrypt` "
            "with a random salt for passwords."
        ),
    ),
    RuleKey.PASSWORD_FAST_HASH: RuleSpec(
        key=RuleKey.PASSWORD_FAST_HASH,
        py_rule_id="CS-PY-002",
        js_rule_id="CS-JS-002",
        category=CryptoCategory.KDF,
        default_severity=Severity.CRITICAL,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-916",
        title_template="Fast Hash ({algorithm}) Used for Password Storage",
        why_weak_template=(
            "Fast general-purpose hashes like {algorithm} can be brute-forced at billions of "
            "guesses per second on GPUs and lack memory-hard work factors for password storage."
        ),
        remediation_py=(
            "Use Argon2id (e.g. `argon2-cffi`'s `PasswordHasher`) or `hashlib.scrypt` "
            "(N>=2^17, r=8, p=1) with a unique 16-byte `os.urandom(16)` salt per password."
        ),
        remediation_js=(
            "Use Argon2id (e.g. `argon2` package) or Node's `crypto.scrypt` "
            "(N>=2^17, r=8, p=1) with a unique 16-byte `crypto.randomBytes(16)` salt."
        ),
        ai_fix_prompt_py=(
            "Replace the fast password hash in {file_path} (line {line}) with Argon2id "
            "(`argon2.PasswordHasher`) or `hashlib.scrypt` (N>=2^17, r=8, p=1) using a "
            "unique random salt from `os.urandom(16)`."
        ),
        ai_fix_prompt_js=(
            "Replace the fast password hash in {file_path} (line {line}) with Argon2id "
            "or `crypto.scrypt` (N>=2^17, r=8, p=1) using a unique random salt from "
            "`crypto.randomBytes(16)`."
        ),
    ),
    RuleKey.WEAK_PBKDF2: RuleSpec(
        key=RuleKey.WEAK_PBKDF2,
        py_rule_id="CS-PY-003",
        js_rule_id="CS-JS-003",
        category=CryptoCategory.KDF,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-916",
        title_template="Weak PBKDF2 Iteration Count",
        why_weak_template=(
            "{algorithm} is configured with {iterations} iterations, below the OWASP "
            "recommended minimum of {required}, weakening offline brute-force resistance."
        ),
        remediation_py=(
            "Increase PBKDF2 iterations to at least {required} (or migrate to Argon2id "
            "or scrypt with N>=2^17 for memory-hard password hashing)."
        ),
        remediation_js=(
            "Increase PBKDF2 iterations to at least {required}, or migrate to Argon2id "
            "or `crypto.scrypt` (N>=2^17) for memory-hard password hashing."
        ),
        ai_fix_prompt_py=(
            "Update PBKDF2 in {file_path} (line {line}) to migrate to Argon2id or "
            "increase iterations from {iterations_raw} to at least {required_raw}."
        ),
        ai_fix_prompt_js=(
            "Update PBKDF2 in {file_path} (line {line}) to migrate to Argon2id / "
            "`crypto.scrypt` or increase iterations from {iterations_raw} to at least "
            "{required_raw}."
        ),
    ),
    RuleKey.LEGACY_CIPHER: RuleSpec(
        key=RuleKey.LEGACY_CIPHER,
        py_rule_id="CS-PY-004",
        js_rule_id="CS-JS-004",
        category=CryptoCategory.CIPHER,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-327",
        title_template="Broken Legacy Symmetric Cipher ({algorithm})",
        why_weak_template=(
            "{algorithm} is an obsolete symmetric cipher with small key or 64-bit block "
            "sizes (or statistical keystream biases in RC4), making it vulnerable to "
            "practical attacks."
        ),
        remediation_py=(
            "Replace with authenticated encryption using AES-256-GCM or ChaCha20-Poly1305."
        ),
        remediation_js=(
            "Use authenticated encryption with `aes-256-gcm` or `chacha20-poly1305` and "
            "a fresh 12-byte nonce from `crypto.randomBytes(12)`."
        ),
        ai_fix_prompt_py=(
            "Replace the legacy symmetric cipher in {file_path} (line {line}) with "
            "`cryptography.hazmat.primitives.ciphers.aead.AESGCM` (256-bit key) or "
            "`ChaCha20Poly1305` using a fresh 12-byte `os.urandom(12)` nonce."
        ),
        ai_fix_prompt_js=(
            "Replace the legacy symmetric cipher in {file_path} (line {line}) with "
            "`crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12))` and "
            "store the nonce and auth tag alongside the ciphertext."
        ),
    ),
    RuleKey.DEPRECATED_CREATE_CIPHER: RuleSpec(
        key=RuleKey.DEPRECATED_CREATE_CIPHER,
        py_rule_id="CS-PY-004",
        js_rule_id="CS-JS-004",
        category=CryptoCategory.CIPHER,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-327",
        title_template="Deprecated `crypto.createCipher` Without Explicit IV ({algorithm})",
        why_weak_template=(
            "Node's deprecated `crypto.createCipher()` derives keys and IVs via unsalted "
            "MD5 (`EVP_BytesToKey`) with no explicit random IV, causing deterministic "
            "ciphertext reuse and weak key derivation."
        ),
        remediation_py=(
            "Use authenticated encryption (`AESGCM` or `ChaCha20Poly1305`) with a strong key "
            "and a fresh random nonce."
        ),
        remediation_js=(
            "Replace `crypto.createCipher()` with `crypto.createCipheriv('aes-256-gcm', "
            "key, crypto.randomBytes(12))` using a key derived via `crypto.scrypt` or a "
            "256-bit secret key."
        ),
        ai_fix_prompt_py=(
            "Replace legacy key-derived encryption in {file_path} (line {line}) with "
            "`AESGCM` using a strong 256-bit key and fresh `os.urandom(12)` nonce."
        ),
        ai_fix_prompt_js=(
            "Replace deprecated `crypto.createCipher` in {file_path} (line {line}) with "
            "`crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12))` and "
            "derive keys from passwords using `crypto.scrypt` with a random salt."
        ),
    ),
    RuleKey.ECB_MODE: RuleSpec(
        key=RuleKey.ECB_MODE,
        py_rule_id="CS-PY-005",
        js_rule_id="CS-JS-005",
        category=CryptoCategory.CIPHER,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-327",
        title_template="Insecure Symmetric Cipher Mode (AES-ECB)",
        why_weak_template=(
            "ECB mode encrypts identical plaintext blocks into identical ciphertext blocks, "
            "leaking data structure and providing no integrity protection."
        ),
        remediation_py=(
            "Use an authenticated encryption mode such as AES-256-GCM (`AESGCM`) or "
            "ChaCha20-Poly1305 with a unique random nonce per message."
        ),
        remediation_js=(
            "Replace ECB mode with authenticated encryption (`aes-256-gcm` or "
            "`chacha20-poly1305`) using a fresh 12-byte `crypto.randomBytes(12)` nonce."
        ),
        ai_fix_prompt_py=(
            "Replace ECB mode in {file_path} (line {line}) with "
            "`AESGCM(key).encrypt(os.urandom(12), plaintext, aad)` and prepend the "
            "12-byte nonce to the ciphertext."
        ),
        ai_fix_prompt_js=(
            "Replace ECB mode in {file_path} (line {line}) with `aes-256-gcm` using a "
            "fresh 12-byte `crypto.randomBytes(12)` nonce and verify the authentication "
            "tag on decryption."
        ),
    ),
    RuleKey.STATIC_IV_NONCE: RuleSpec(
        key=RuleKey.STATIC_IV_NONCE,
        py_rule_id="CS-PY-006",
        js_rule_id="CS-JS-006",
        category=CryptoCategory.CIPHER,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-329",
        title_template="Hardcoded Static {kind} in {algorithm}",
        why_weak_template=(
            "Reusing a hardcoded static {kind_lower} breaks semantic security{detail}"
        ),
        remediation_py=(
            "Generate a fresh random nonce with `os.urandom(12)` (for "
            "AES-GCM/ChaCha20-Poly1305) for every encryption operation and store/transmit "
            "it alongside the ciphertext."
        ),
        remediation_js=(
            "Generate a fresh random nonce/IV with `crypto.randomBytes(12)` (for "
            "`aes-256-gcm` / `chacha20-poly1305`) on every encryption operation."
        ),
        ai_fix_prompt_py=(
            "Remove the hardcoded {kind_lower} in {file_path} (line {line}) and generate "
            "a unique random nonce per encryption with `os.urandom(12)` using `AESGCM` "
            "or `ChaCha20Poly1305`."
        ),
        ai_fix_prompt_js=(
            "Remove the hardcoded {kind_lower} in {file_path} (line {line}) and generate "
            "a unique random nonce per encryption via `crypto.randomBytes(12)` with "
            "`aes-256-gcm`."
        ),
    ),
    RuleKey.INSECURE_PRNG: RuleSpec(
        key=RuleKey.INSECURE_PRNG,
        py_rule_id="CS-PY-007",
        js_rule_id="CS-JS-007",
        category=CryptoCategory.PRNG,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-338",
        title_template="Insecure PRNG ({algorithm}) Used in Security Context",
        why_weak_template="{prng_reason}",
        remediation_py=(
            "Use Python's `secrets` module (`secrets.token_urlsafe`, `secrets.token_hex`, "
            "`secrets.choice`), `os.urandom`, or `random.SystemRandom`."
        ),
        remediation_js=(
            "Use `crypto.randomBytes(32)`, `crypto.randomUUID()`, `crypto.randomInt()`, "
            "or Web Crypto `globalThis.crypto.getRandomValues()`."
        ),
        ai_fix_prompt_py=(
            "Replace the non-cryptographic PRNG call in {file_path} (line {line}) with "
            "a secure alternative from Python's `secrets` module (e.g., "
            "`secrets.token_urlsafe(32)`, `secrets.choice`, or `secrets.randbelow`)."
        ),
        ai_fix_prompt_js=(
            "Replace `Math.random()` in {file_path} (line {line}) with "
            "`crypto.randomBytes(32).toString('base64url')`, `crypto.randomInt(...)`, "
            "or `crypto.randomUUID()`."
        ),
    ),
    RuleKey.JWT_ALG_NONE: RuleSpec(
        key=RuleKey.JWT_ALG_NONE,
        py_rule_id="CS-PY-008",
        js_rule_id="CS-JS-008",
        category=CryptoCategory.JWT,
        default_severity=Severity.CRITICAL,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-347",
        title_template="Unsigned JWT (`alg: none`)",
        why_weak_template=(
            "Using `alg: none` or `UnsecuredJWT` produces or accepts unsigned JWTs that "
            "attackers can freely modify to forge identities and escalate privileges."
        ),
        remediation_py=(
            "Sign and verify JWTs with a strong cryptographic algorithm such as `HS256` "
            "(with a >= 256-bit secret) or `EdDSA`/`RS256` with an explicit allowlist."
        ),
        remediation_js=(
            "Sign and verify JWTs using a strong algorithm such as `HS256` (with a >= 256-bit "
            "secret from environment/secrets manager) or asymmetric `RS256`/`EdDSA`."
        ),
        ai_fix_prompt_py=(
            "Replace `algorithm='none'` in {file_path} (line {line}) with a signed "
            "algorithm (e.g., `HS256` with a strong secret loaded from an environment "
            "variable, or asymmetric `RS256`/`EdDSA`)."
        ),
        ai_fix_prompt_js=(
            "Replace unsigned JWT handling in {file_path} (line {line}) with signed JWTs "
            "using `HS256` (with a strong key from `process.env`) or `RS256`/`EdDSA`."
        ),
    ),
    RuleKey.JWT_UNVERIFIED: RuleSpec(
        key=RuleKey.JWT_UNVERIFIED,
        py_rule_id="CS-PY-009",
        js_rule_id="CS-JS-009",
        category=CryptoCategory.JWT,
        default_severity=Severity.CRITICAL,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-347",
        title_template="{unverified_title}",
        why_weak_template="{unverified_why_weak}",
        remediation_py=(
            "Enable signature verification (`verify_signature: True`, the default) and "
            "pass an explicit `algorithms=[...]` allowlist to `jwt.decode`."
        ),
        remediation_js=(
            "Ensure `jwt.verify(token, key, {{ algorithms: ['HS256'] }})` (or your expected "
            "asymmetric algorithm) gates authentication/authorization before trusting "
            "decoded claims."
        ),
        ai_fix_prompt_py=(
            "Fix `jwt.decode` in {file_path} (line {line}) by removing "
            "`verify_signature: False`, supplying the trusted verification key, and "
            "specifying an explicit `algorithms` allowlist such as `algorithms=['HS256']`."
        ),
        ai_fix_prompt_js=(
            "Verify that `jwt.decode` in {file_path} (line {line}) is not used for "
            "trust decisions; replace with `jwt.verify(token, signingKey, "
            "{{ algorithms: ['HS256'] }})` (or `RS256`) before authorizing requests."
        ),
    ),
    RuleKey.JWT_MISSING_ALGORITHMS: RuleSpec(
        key=RuleKey.JWT_MISSING_ALGORITHMS,
        py_rule_id="CS-PY-010",
        js_rule_id="CS-JS-010",
        category=CryptoCategory.JWT,
        default_severity=Severity.MEDIUM,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-347",
        title_template="JWT Verification Missing Explicit Algorithms Allowlist",
        why_weak_template=(
            "Omitting an explicit `algorithms` allowlist weakens defense-in-depth against "
            "algorithm confusion attacks across JWT library versions and key types."
        ),
        remediation_py=(
            "Always pass an explicit `algorithms=[...]` allowlist matching the expected "
            "signing algorithm (e.g., `algorithms=['HS256']` or `algorithms=['RS256']`)."
        ),
        remediation_js=(
            "Pass an explicit `{{ algorithms: ['HS256'] }}` (or `['RS256']` / `['EdDSA']`) "
            "option object to `jwt.verify()` / `jwtVerify()`."
        ),
        ai_fix_prompt_py=(
            "Add an explicit `algorithms` allowlist to `jwt.decode` in {file_path} "
            "(line {line}), e.g. `algorithms=['RS256']`."
        ),
        ai_fix_prompt_js=(
            "Add an explicit `algorithms` allowlist option to JWT verification in "
            "{file_path} (line {line}), e.g. `{{ algorithms: ['RS256'] }}`."
        ),
    ),
    RuleKey.JWT_HARDCODED_SECRET: RuleSpec(
        key=RuleKey.JWT_HARDCODED_SECRET,
        py_rule_id="CS-PY-011",
        js_rule_id="CS-JS-011",
        category=CryptoCategory.JWT,
        default_severity=Severity.CRITICAL,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-321",
        title_template="{secret_title}",
        why_weak_template="{secret_why_weak}",
        remediation_py=(
            "Load a high-entropy signing key (>= 256 bits) from a secrets manager or "
            "required environment variable (e.g., `os.environ['JWT_SIGNING_KEY']`) with no "
            "hardcoded fallback."
        ),
        remediation_js=(
            "Load a high-entropy signing key (>= 256 bits) from `process.env` or a secrets "
            "manager with no hardcoded fallback, and fail fast if unset."
        ),
        ai_fix_prompt_py=(
            "Remove the hardcoded JWT secret or fallback in {file_path} (line {line}) and "
            "load a required high-entropy key from `os.environ` or your secrets manager."
        ),
        ai_fix_prompt_js=(
            "Remove the hardcoded JWT secret or fallback in {file_path} (line {line}) and "
            "load a required high-entropy key from `process.env.JWT_SIGNING_KEY` or a "
            "secrets manager."
        ),
    ),
    RuleKey.TIMING_COMPARISON: RuleSpec(
        key=RuleKey.TIMING_COMPARISON,
        py_rule_id="CS-PY-012",
        js_rule_id="CS-JS-012",
        category=CryptoCategory.COMPARISON,
        default_severity=Severity.MEDIUM,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-208",
        title_template="Non-Constant-Time Secret Comparison (Timing Attack)",
        why_weak_template=(
            "Standard equality comparisons short-circuit on the first mismatching byte, "
            "leaking timing differences that attackers can exploit to recover HMACs, "
            "signatures, API keys, or tokens."
        ),
        remediation_py=(
            "Use constant-time comparison with `hmac.compare_digest(a, b)` or "
            "`secrets.compare_digest(a, b)`."
        ),
        remediation_js=(
            "Convert both values to equal-length `Buffer` instances and compare them with "
            "`crypto.timingSafeEqual(bufA, bufB)`."
        ),
        ai_fix_prompt_py=(
            "Replace the direct equality check in {file_path} (line {line}) with "
            "`hmac.compare_digest(...)` (or `secrets.compare_digest(...)`) to prevent "
            "timing side-channel attacks."
        ),
        ai_fix_prompt_js=(
            "Replace the direct equality comparison in {file_path} (line {line}) with a "
            "length check followed by "
            "`crypto.timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'))`."
        ),
    ),
    RuleKey.WEAK_RSA_KEY: RuleSpec(
        key=RuleKey.WEAK_RSA_KEY,
        py_rule_id="CS-PY-013",
        js_rule_id="CS-JS-013",
        category=CryptoCategory.ASYMMETRIC,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-326",
        title_template="Weak Asymmetric Key Size ({algorithm})",
        why_weak_template=(
            "RSA keys smaller than 2048 bits (found {key_size}-bit) are insecure against "
            "modern factorization attacks and fail NIST SP 800-57 baselines."
        ),
        remediation_py=(
            "Use at least RSA-2048 (prefer RSA-3072+ or Ed25519/ECDSA P-256) today, "
            "and plan migration to NIST PQC standards (ML-KEM / ML-DSA) per NIST IR 8547."
        ),
        remediation_js=(
            "Use at least `modulusLength: 2048` (prefer 3072+ or Ed25519/ECDSA P-256) "
            "today, and plan migration to NIST PQC standards (ML-KEM / ML-DSA) per NIST IR 8547."
        ),
        ai_fix_prompt_py=(
            "Increase the RSA `key_size` in {file_path} (line {line}) to at least 2048 "
            "(prefer 3072), or migrate to modern elliptic-curve or NIST PQC "
            "(ML-DSA / ML-KEM) algorithms."
        ),
        ai_fix_prompt_js=(
            "Increase `modulusLength` in {file_path} (line {line}) to at least 2048 "
            "(prefer 3072), or migrate to Ed25519 / NIST PQC (ML-DSA / ML-KEM) standards."
        ),
    ),
    RuleKey.DEPRECATED_DSA: RuleSpec(
        key=RuleKey.DEPRECATED_DSA,
        py_rule_id="CS-PY-013",
        js_rule_id="CS-JS-013",
        category=CryptoCategory.ASYMMETRIC,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-327",
        title_template="Deprecated Asymmetric Algorithm (DSA)",
        why_weak_template=(
            "DSA is deprecated by NIST FIPS 186-5 and suffers from catastrophic private "
            "key leakage if per-signature nonces have any bias or reuse."
        ),
        remediation_py=(
            "Replace DSA with Ed25519 or ECDSA (P-256/P-384) for classical compatibility, "
            "and plan migration to NIST ML-DSA (FIPS 204)."
        ),
        remediation_js=(
            "Replace DSA with Ed25519 or ECDSA (`prime256v1`/`secp384r1`) classically, "
            "and plan migration to NIST ML-DSA (FIPS 204)."
        ),
        ai_fix_prompt_py=(
            "Replace DSA key generation in {file_path} (line {line}) with Ed25519 or "
            "ECDSA P-256, noting future migration to NIST ML-DSA."
        ),
        ai_fix_prompt_js=(
            "Replace DSA key generation in {file_path} (line {line}) with `ed25519` or "
            "ECDSA (`prime256v1`), noting future migration to NIST ML-DSA."
        ),
    ),
    RuleKey.WEAK_ECC_CURVE: RuleSpec(
        key=RuleKey.WEAK_ECC_CURVE,
        py_rule_id="CS-PY-013",
        js_rule_id="CS-JS-013",
        category=CryptoCategory.ASYMMETRIC,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-326",
        title_template="Weak Elliptic Curve ({algorithm})",
        why_weak_template=(
            "{algorithm} provides less than 112 bits of classical security and is disallowed "
            "under NIST SP 800-57 / SP 800-186 baselines."
        ),
        remediation_py=(
            "Use at least P-256 (`SECP256R1`), P-384 (`SECP384R1`), or Ed25519/X25519 "
            "classically, and plan migration to NIST ML-DSA / ML-KEM per NIST IR 8547."
        ),
        remediation_js=(
            "Use at least `prime256v1` (P-256), `secp384r1` (P-384), or `ed25519`/`x25519` "
            "classically, and plan migration to NIST ML-DSA / ML-KEM per NIST IR 8547."
        ),
        ai_fix_prompt_py=(
            "Replace the weak elliptic curve in {file_path} (line {line}) with "
            "`ec.SECP256R1()` / `ec.SECP384R1()` or Ed25519/X25519."
        ),
        ai_fix_prompt_js=(
            "Replace the weak elliptic curve in {file_path} (line {line}) with "
            "`prime256v1` (P-256), `secp384r1` (P-384), or `ed25519`/`x25519`."
        ),
    ),
    RuleKey.QUANTUM_VULNERABLE_ASYMMETRIC: RuleSpec(
        key=RuleKey.QUANTUM_VULNERABLE_ASYMMETRIC,
        py_rule_id="CS-PY-014",
        js_rule_id="CS-JS-014",
        category=CryptoCategory.ASYMMETRIC,
        default_severity=Severity.INFO,
        pqc_status=PQCStatus.QUANTUM_VULNERABLE,
        cwe_id=None,
        title_template="Quantum-Vulnerable Asymmetric Cryptography ({algorithm})",
        why_weak_template=(
            "{algorithm} is classically secure today, but public-key algorithms based on "
            "integer factorization or discrete logarithms are vulnerable to Shor's algorithm "
            "on future cryptographically relevant quantum computers (harvest-now, "
            "decrypt-later). Under NIST IR 8547, classical RSA-2048 and ECC are targeted "
            "for deprecation in 2030 and disallowance in 2035."
        ),
        remediation_py=(
            "Track this asset in your CBOM and plan crypto-agile migration toward "
            "{pqc_alternative} (NIST IR 8547: deprecated 2030, disallowed 2035)."
        ),
        remediation_js=(
            "Track this asset in your CBOM and plan crypto-agile migration toward "
            "{pqc_alternative} (NIST IR 8547: deprecated 2030, disallowed 2035)."
        ),
        ai_fix_prompt_py=(
            "Document the quantum-vulnerable asymmetric primitive in {file_path} "
            "(line {line}) for PQC migration planning (NIST IR 8547: deprecated 2030, "
            "disallowed 2035) and design a crypto-agile abstraction to adopt "
            "{pqc_alternative}."
        ),
        ai_fix_prompt_js=(
            "Document the quantum-vulnerable asymmetric primitive in {file_path} "
            "(line {line}) for PQC migration planning (NIST IR 8547: deprecated 2030, "
            "disallowed 2035) and design a crypto-agile abstraction to adopt "
            "{pqc_alternative}."
        ),
    ),
    # ------------------------------------------------------------------
    # Phase 2: Passive Web TLS & HTTP Security Rules (CS-TLS-001..013)
    # ------------------------------------------------------------------
    RuleKey.TLS_PLAINTEXT_HTTP: RuleSpec(
        key=RuleKey.TLS_PLAINTEXT_HTTP,
        tls_rule_id="CS-TLS-001",
        category=CryptoCategory.PROTOCOL,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-319",
        title_template="Unencrypted Plaintext HTTP Transport",
        why_weak_template=(
            "The endpoint uses plaintext HTTP without TLS encryption, exposing traffic, "
            "credentials, cookies, and API tokens to passive eavesdropping and active "
            "on-path tampering."
        ),
        remediation_tls=(
            "Serve this endpoint exclusively over HTTPS (TLS 1.3 or hardened TLS 1.2), "
            "redirect HTTP traffic to HTTPS with a 301/308 redirect, and enable HSTS."
        ),
        ai_fix_prompt_tls=(
            "Configure HTTPS with TLS 1.3 (or TLS 1.2+ with AEAD ciphers) for {target}, "
            "enforce permanent HTTP-to-HTTPS redirection, and set a Strict-Transport-Security "
            "header with max-age>=31536000."
        ),
    ),
    RuleKey.TLS_DEPRECATED_PROTOCOL: RuleSpec(
        key=RuleKey.TLS_DEPRECATED_PROTOCOL,
        tls_rule_id="CS-TLS-002",
        category=CryptoCategory.PROTOCOL,
        default_severity=Severity.CRITICAL,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-327",
        title_template="Deprecated TLS/SSL Protocol Version ({algorithm})",
        why_weak_template=(
            "{algorithm} is formally deprecated by RFC 8996 and NIST SP 800-52 Rev. 2 "
            "and is vulnerable to downgrade, padding oracle, and cipher weaknesses."
        ),
        remediation_tls=(
            "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1 on the server/load balancer. "
            "Enforce TLS 1.3 (preferred) with TLS 1.2 AEAD suites as minimum fallback."
        ),
        ai_fix_prompt_tls=(
            "Update the TLS configuration for {target} to disable legacy protocols below "
            "TLS 1.2 and prefer TLS 1.3 with modern AEAD cipher suites (AES-256-GCM or "
            "ChaCha20-Poly1305)."
        ),
    ),
    RuleKey.TLS_WEAK_CIPHER: RuleSpec(
        key=RuleKey.TLS_WEAK_CIPHER,
        tls_rule_id="CS-TLS-003",
        category=CryptoCategory.CIPHER,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-327",
        title_template="Weak TLS Cipher Suite ({algorithm})",
        why_weak_template=(
            "The negotiated cipher suite {algorithm} relies on broken or deprecated "
            "primitives ({reason}), failing NIST SP 800-52 and OWASP TLS guidelines."
        ),
        remediation_tls=(
            "Remove weak ciphers (RC4, 3DES, DES, NULL, EXPORT, anon, CBC+SHA-1/MD5) "
            "and configure TLS 1.3 suites or TLS 1.2 ECDHE AEAD suites (AES-GCM, "
            "ChaCha20-Poly1305)."
        ),
        ai_fix_prompt_tls=(
            "Harden the TLS cipher suite configuration for {target} by removing weak "
            "ciphers and allowing only TLS 1.3 suites and TLS 1.2 ECDHE-based AES-GCM "
            "or ChaCha20-Poly1305 suites."
        ),
    ),
    RuleKey.TLS_NO_PFS: RuleSpec(
        key=RuleKey.TLS_NO_PFS,
        tls_rule_id="CS-TLS-004",
        category=CryptoCategory.PROTOCOL,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-327",
        title_template="TLS Cipher Suite Lacks Perfect Forward Secrecy ({algorithm})",
        why_weak_template=(
            "The negotiated cipher suite {algorithm} does not use ephemeral key exchange "
            "(ECDHE/DHE). If the server's private key is ever compromised, previously "
            "recorded TLS sessions can be decrypted retroactively."
        ),
        remediation_tls=(
            "Enable TLS 1.3 or restrict TLS 1.2 cipher suites to ephemeral key exchange "
            "(ECDHE or DHE with >= 2048-bit parameters) and disable static RSA key exchange."
        ),
        ai_fix_prompt_tls=(
            "Disable static RSA key exchange for {target} and enforce TLS 1.3 or TLS 1.2 "
            "ECDHE cipher suites to guarantee Perfect Forward Secrecy."
        ),
    ),
    RuleKey.TLS_CERT_VERIFICATION_FAILED: RuleSpec(
        key=RuleKey.TLS_CERT_VERIFICATION_FAILED,
        tls_rule_id="CS-TLS-005",
        category=CryptoCategory.CERTIFICATE,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-295",
        title_template="TLS Certificate Trust or Hostname Verification Failed",
        why_weak_template=(
            "Standard TLS certificate validation failed ({reason}). Clients cannot verify "
            "server authenticity, exposing connections to man-in-the-middle impersonation."
        ),
        remediation_tls=(
            "Deploy a valid X.509 certificate issued by a trusted Certificate Authority "
            "matching the endpoint's Subject Alternative Name (SAN) and serve the complete "
            "intermediate certificate chain."
        ),
        ai_fix_prompt_tls=(
            "Fix the TLS certificate chain and hostname configuration for {target} so it "
            "presents a valid CA-signed certificate matching the host SAN with all "
            "required intermediate certificates."
        ),
    ),
    RuleKey.TLS_CERT_EXPIRED: RuleSpec(
        key=RuleKey.TLS_CERT_EXPIRED,
        tls_rule_id="CS-TLS-006",
        category=CryptoCategory.CERTIFICATE,
        default_severity=Severity.CRITICAL,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-298",
        title_template="TLS Certificate Validity Error ({validity_state})",
        why_weak_template=(
            "The server's X.509 certificate is {validity_detail}, causing clients to "
            "reject connections or users to bypass certificate warnings."
        ),
        remediation_tls=(
            "Renew and deploy a valid TLS certificate immediately and automate certificate "
            "renewal (e.g., via ACME / Let's Encrypt or managed PKI)."
        ),
        ai_fix_prompt_tls=(
            "Renew the expired or invalid X.509 certificate on {target} and configure "
            "automated ACME/PKI renewal before expiration."
        ),
    ),
    RuleKey.TLS_CERT_EXPIRING_SOON: RuleSpec(
        key=RuleKey.TLS_CERT_EXPIRING_SOON,
        tls_rule_id="CS-TLS-007",
        category=CryptoCategory.CERTIFICATE,
        default_severity=Severity.MEDIUM,
        pqc_status=PQCStatus.SAFE,
        cwe_id="CWE-298",
        title_template="TLS Certificate Expiring Within 30 Days",
        why_weak_template=(
            "The server's X.509 certificate expires in {days_remaining} day(s) "
            "(notAfter: {not_after}), risking imminent TLS outages if not renewed."
        ),
        remediation_tls=(
            "Renew the certificate proactively and enable automated renewal with "
            "expiration alerting at least 30 days prior to expiry."
        ),
        ai_fix_prompt_tls=(
            "Renew the soon-to-expire TLS certificate on {target} and verify automated "
            "certificate rotation is functioning."
        ),
    ),
    RuleKey.TLS_CERT_WEAK_SIGNATURE: RuleSpec(
        key=RuleKey.TLS_CERT_WEAK_SIGNATURE,
        tls_rule_id="CS-TLS-008",
        category=CryptoCategory.SIGNATURE,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-328",
        title_template="Weak TLS Certificate Signature Algorithm ({algorithm})",
        why_weak_template=(
            "The certificate is signed using {algorithm}, which relies on a collision-prone "
            "legacy hash function (MD5/SHA-1) disallowed by modern browsers and NIST."
        ),
        remediation_tls=(
            "Reissue the certificate with a SHA-256 or SHA-384 signature algorithm "
            "(e.g., sha256WithRSAEncryption, ecdsa-with-SHA256, or Ed25519)."
        ),
        ai_fix_prompt_tls=(
            "Reissue the X.509 certificate on {target} using a SHA-256/SHA-384 or Ed25519 "
            "signature algorithm instead of a deprecated MD5/SHA-1 signature."
        ),
    ),
    RuleKey.TLS_CERT_WEAK_KEY: RuleSpec(
        key=RuleKey.TLS_CERT_WEAK_KEY,
        tls_rule_id="CS-TLS-009",
        category=CryptoCategory.ASYMMETRIC,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-326",
        title_template="Weak TLS Certificate Public Key ({algorithm})",
        why_weak_template=(
            "The server certificate uses a weak public key ({algorithm}), providing "
            "insufficient classical security margin under NIST SP 800-57 baselines."
        ),
        remediation_tls=(
            "Reissue the certificate with an ECDSA P-256/P-384, Ed25519, or RSA-2048+ "
            "(prefer RSA-3072) key pair, and plan PQC migration per NIST IR 8547."
        ),
        ai_fix_prompt_tls=(
            "Generate a new ECDSA P-256 (or RSA-2048+/3072) key pair and reissue the TLS "
            "certificate for {target}."
        ),
    ),
    RuleKey.TLS_CERT_QUANTUM_VULNERABLE: RuleSpec(
        key=RuleKey.TLS_CERT_QUANTUM_VULNERABLE,
        tls_rule_id="CS-TLS-010",
        category=CryptoCategory.ASYMMETRIC,
        default_severity=Severity.INFO,
        pqc_status=PQCStatus.QUANTUM_VULNERABLE,
        cwe_id=None,
        title_template="Quantum-Vulnerable TLS Certificate Public Key ({algorithm})",
        why_weak_template=(
            "The certificate public key ({algorithm}) is classically strong today, but "
            "classical RSA/ECC/EdDSA public keys are vulnerable to Shor's algorithm on "
            "future cryptographically relevant quantum computers. Under NIST IR 8547, "
            "classical RSA-2048 and ECC are targeted for deprecation in 2030 and "
            "disallowance in 2035."
        ),
        remediation_tls=(
            "Inventory this TLS certificate in your CBOM, enable hybrid post-quantum TLS "
            "key exchange (X25519MLKEM768) where supported, and plan certificate migration "
            "toward {pqc_alternative} per NIST IR 8547."
        ),
        ai_fix_prompt_tls=(
            "Record the classical {algorithm} certificate on {target} in your PQC roadmap "
            "(NIST IR 8547: deprecated 2030, disallowed 2035), enable hybrid ML-KEM key "
            "exchange on TLS terminators, and prepare crypto-agile migration to "
            "{pqc_alternative}."
        ),
    ),
    RuleKey.TLS_MISSING_HSTS: RuleSpec(
        key=RuleKey.TLS_MISSING_HSTS,
        tls_rule_id="CS-TLS-011",
        category=CryptoCategory.PROTOCOL,
        default_severity=Severity.MEDIUM,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-319",
        title_template="Missing Strict-Transport-Security (HSTS) Header",
        why_weak_template=(
            "The HTTPS response omits the Strict-Transport-Security header, leaving "
            "browsers vulnerable to SSL-stripping and protocol downgrade attacks on "
            "initial or non-HTTPS requests."
        ),
        remediation_tls=(
            "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` "
            "(1 year minimum per OWASP) to all HTTPS responses."
        ),
        ai_fix_prompt_tls=(
            "Configure the web server or reverse proxy for {target} to send "
            "`Strict-Transport-Security: max-age=31536000; includeSubDomains` on all "
            "HTTPS responses."
        ),
    ),
    RuleKey.TLS_WEAK_HSTS: RuleSpec(
        key=RuleKey.TLS_WEAK_HSTS,
        tls_rule_id="CS-TLS-012",
        category=CryptoCategory.PROTOCOL,
        default_severity=Severity.LOW,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-319",
        title_template="Weak Strict-Transport-Security (HSTS) max-age",
        why_weak_template=(
            "The Strict-Transport-Security header specifies {hsts_detail}, below the "
            "OWASP recommended minimum `max-age=31536000` (1 year)."
        ),
        remediation_tls=(
            "Increase HSTS `max-age` to at least `31536000` (1 year), and consider "
            "adding `includeSubDomains` once all subdomains support HTTPS."
        ),
        ai_fix_prompt_tls=(
            "Update the `Strict-Transport-Security` header on {target} to set "
            "`max-age=31536000` (at least 1 year) with `includeSubDomains` where safe."
        ),
    ),
    RuleKey.TLS_INSECURE_COOKIE: RuleSpec(
        key=RuleKey.TLS_INSECURE_COOKIE,
        tls_rule_id="CS-TLS-013",
        category=CryptoCategory.PROTOCOL,
        default_severity=Severity.MEDIUM,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-614",
        title_template="Insecure Cookie Security Attributes ({cookie_label})",
        why_weak_template=(
            "The Set-Cookie header for `{cookie_label}` has insecure attributes: "
            "{cookie_issues}. {auth_note}"
        ),
        remediation_tls=(
            "Set `Secure`, `HttpOnly`, and `SameSite=Lax` (or `Strict`) on session and "
            "authentication cookies; never use `SameSite=None` without `Secure`."
        ),
        ai_fix_prompt_tls=(
            "Harden the Set-Cookie attributes on {target} by adding `Secure`, `HttpOnly`, "
            "and `SameSite=Lax` (or `Strict`), ensuring `SameSite=None` is never used "
            "without `Secure`."
        ),
    ),
    # ------------------------------------------------------------------
    # Phase 2: JWT & Opaque Token Entropy Rules (CS-TOK-001..012)
    # ------------------------------------------------------------------
    RuleKey.TOK_JWT_ALG_NONE: RuleSpec(
        key=RuleKey.TOK_JWT_ALG_NONE,
        tok_rule_id="CS-TOK-001",
        category=CryptoCategory.JWT,
        default_severity=Severity.CRITICAL,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-347",
        title_template="Unsigned JWT (`alg: none` or Empty Signature)",
        why_weak_template=(
            "The JWT specifies `{algorithm}` or omits a cryptographic signature, allowing "
            "any attacker to tamper with claims and forge arbitrary identities."
        ),
        remediation_tok=(
            "Sign JWTs with a strong cryptographic algorithm (`EdDSA`, `ES256`, `RS256`, "
            "or `HS256` with a >= 256-bit secret) and reject `alg: none` in verifiers."
        ),
        ai_fix_prompt_tok=(
            "Replace unsigned JWT generation with a cryptographically signed algorithm "
            "(`EdDSA`, `ES256`, or `HS256` with a >= 256-bit secret) and enforce an "
            "explicit non-`none` algorithm allowlist during verification."
        ),
    ),
    RuleKey.TOK_JWT_DANGEROUS_HEADER: RuleSpec(
        key=RuleKey.TOK_JWT_DANGEROUS_HEADER,
        tok_rule_id="CS-TOK-002",
        category=CryptoCategory.JWT,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-347",
        title_template="Dangerous JWT Header Parameter ({algorithm})",
        why_weak_template=(
            "The token header contains dangerous key-resolution parameters ({detail}) "
            "that are commonly abused for SSRF, embedded attacker key injection, or "
            "path-traversal key confusion attacks."
        ),
        remediation_tok=(
            "Disallow `jku`, `x5u`, and inline `jwk` headers in JWT verification, and "
            "resolve `kid` values strictly against a pinned server-side allowlist without "
            "filesystem paths or untrusted URLs."
        ),
        ai_fix_prompt_tok=(
            "Reject JWTs containing `jku`, `x5u`, or embedded `jwk` headers and validate "
            "`kid` against a static server-side key allowlist rather than dynamic URLs or "
            "file paths."
        ),
    ),
    RuleKey.TOK_JWT_WEAK_ALG: RuleSpec(
        key=RuleKey.TOK_JWT_WEAK_ALG,
        tok_rule_id="CS-TOK-003",
        category=CryptoCategory.JWT,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-327",
        title_template="Weak or Non-Standard JWT Algorithm ({algorithm})",
        why_weak_template=(
            "The JWT header uses `{algorithm}`, which is a legacy, broken, or "
            "non-standard JWA algorithm lacking modern security guarantees."
        ),
        remediation_tok=(
            "Use standard RFC 7518 / RFC 8037 algorithms such as `EdDSA`, `ES256`, "
            "`PS256`, `RS256`, or `HS256`/`HS384`/`HS512` (with >= 256-bit keys)."
        ),
        ai_fix_prompt_tok=(
            "Migrate JWT signing and verification away from legacy/non-standard "
            "algorithms to a standard RFC 7518/8037 algorithm such as `EdDSA`, `ES256`, "
            "or `HS256` with a >= 256-bit key."
        ),
    ),
    RuleKey.TOK_JWT_QUANTUM_VULNERABLE: RuleSpec(
        key=RuleKey.TOK_JWT_QUANTUM_VULNERABLE,
        tok_rule_id="CS-TOK-004",
        category=CryptoCategory.JWT,
        default_severity=Severity.INFO,
        pqc_status=PQCStatus.QUANTUM_VULNERABLE,
        cwe_id=None,
        title_template="Quantum-Vulnerable Asymmetric JWT Algorithm ({algorithm})",
        why_weak_template=(
            "{algorithm} is classically secure today, but relies on classical asymmetric "
            "cryptography vulnerable to Shor's algorithm on future quantum computers. "
            "Under NIST IR 8547, classical RSA-2048 and ECC are targeted for deprecation "
            "in 2030 and disallowance in 2035."
        ),
        remediation_tok=(
            "Track this JWT signing/encryption algorithm in your CBOM and plan "
            "crypto-agile migration toward {pqc_alternative} as JOSE PQC standards "
            "mature (NIST IR 8547)."
        ),
        ai_fix_prompt_tok=(
            "Inventory the asymmetric JWT algorithm {algorithm} for PQC migration "
            "(NIST IR 8547: deprecated 2030, disallowed 2035) and maintain crypto-agile "
            "key rotation to adopt {pqc_alternative}."
        ),
    ),
    RuleKey.TOK_JWT_MISSING_EXP: RuleSpec(
        key=RuleKey.TOK_JWT_MISSING_EXP,
        tok_rule_id="CS-TOK-005",
        category=CryptoCategory.JWT,
        default_severity=Severity.MEDIUM,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-613",
        title_template="JWT Missing Expiration (`exp`) Claim",
        why_weak_template=(
            "The JWT payload has no numeric `exp` claim. Without an expiration time, "
            "a leaked token remains valid indefinitely until keys are rotated."
        ),
        remediation_tok=(
            "Always set a short-lived `exp` claim (e.g., 15 minutes to 1 hour for "
            "access tokens) and enforce `exp` validation in the JWT verifier."
        ),
        ai_fix_prompt_tok=(
            "Add a short-lived `exp` claim when minting JWTs (e.g., 15-60 minutes for "
            "access tokens) and require `exp` during JWT verification."
        ),
    ),
    RuleKey.TOK_JWT_EXPIRED: RuleSpec(
        key=RuleKey.TOK_JWT_EXPIRED,
        tok_rule_id="CS-TOK-006",
        category=CryptoCategory.JWT,
        default_severity=Severity.LOW,
        pqc_status=PQCStatus.SAFE,
        cwe_id="CWE-613",
        title_template="JWT Token Is Expired",
        why_weak_template=(
            "The JWT's `exp` timestamp ({expires_at}) is in the past. Verify that "
            "verifiers reject expired tokens and do not disable `verify_exp`."
        ),
        remediation_tok=(
            "Ensure token verifiers enforce `exp` checking with minimal clock skew "
            "(<= 60 seconds) and issue a fresh token via the authentication flow."
        ),
        ai_fix_prompt_tok=(
            "Confirm JWT verification enforces `exp` validation with minimal clock skew "
            "and rejects expired tokens."
        ),
    ),
    RuleKey.TOK_JWT_LONG_LIVED: RuleSpec(
        key=RuleKey.TOK_JWT_LONG_LIVED,
        tok_rule_id="CS-TOK-007",
        category=CryptoCategory.JWT,
        default_severity=Severity.MEDIUM,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-613",
        title_template="Overly Long-Lived JWT Lifetime",
        why_weak_template=(
            "The JWT has a validity window of ~{lifetime_days} days (exceeding the "
            "30-day threshold), widening the impact window if the token is stolen."
        ),
        remediation_tok=(
            "Shorten access token lifetimes (typically 15 minutes to 1 hour, and well "
            "under 30 days) and use revocable refresh tokens for long-lived sessions."
        ),
        ai_fix_prompt_tok=(
            "Reduce the JWT `exp` lifetime to a short duration (e.g., 15-60 minutes for "
            "access tokens) and pair with revocable server-side refresh tokens."
        ),
    ),
    RuleKey.TOK_JWT_SENSITIVE_CLAIM: RuleSpec(
        key=RuleKey.TOK_JWT_SENSITIVE_CLAIM,
        tok_rule_id="CS-TOK-008",
        category=CryptoCategory.JWT,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-312",
        title_template="Sensitive Plaintext Field in JWT Payload",
        why_weak_template=(
            "The JWT payload contains sensitive claim key(s) ({claim_keys}). Standard "
            "signed JWTs (JWS) are only base64url-encoded, NOT encrypted, so anyone "
            "who obtains the token can read these values in plaintext."
        ),
        remediation_tok=(
            "Remove secrets, passwords, and sensitive PII from JWT payloads (store them "
            "server-side and reference via an opaque subject ID), or encrypt payloads "
            "using JWE (RFC 7516) with AES-256-GCM."
        ),
        ai_fix_prompt_tok=(
            "Remove sensitive plaintext claims from the JWT payload and keep only minimal "
            "authorization identifiers (e.g., `sub`, `scope`, `exp`), or encrypt the "
            "token with JWE (A256GCM) if confidentiality is strictly required."
        ),
    ),
    RuleKey.TOK_UUIDV1: RuleSpec(
        key=RuleKey.TOK_UUIDV1,
        tok_rule_id="CS-TOK-009",
        category=CryptoCategory.TOKEN,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-330",
        title_template="Predictable Time-Based UUIDv1 Token",
        why_weak_template=(
            "UUIDv1 embeds the exact 60-bit creation timestamp and a 48-bit node/MAC "
            "identifier, making generated tokens predictable and leaking timing/host "
            "metadata. It is unsuitable for security tokens or session identifiers."
        ),
        remediation_tok=(
            "Generate security tokens with a CSPRNG producing at least 128 bits of "
            "entropy (e.g., `secrets.token_urlsafe(32)` in Python or "
            "`crypto.randomBytes(32).toString('base64url')` in Node.js), or use UUIDv4 "
            "only for non-secret opaque identifiers."
        ),
        ai_fix_prompt_tok=(
            "Replace UUIDv1 token generation with a CSPRNG producing >= 128-256 bits of "
            "entropy such as Python `secrets.token_urlsafe(32)` or Node.js "
            "`crypto.randomBytes(32).toString('base64url')`."
        ),
    ),
    RuleKey.TOK_TIMESTAMP: RuleSpec(
        key=RuleKey.TOK_TIMESTAMP,
        tok_rule_id="CS-TOK-010",
        category=CryptoCategory.TOKEN,
        default_severity=Severity.CRITICAL,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-330",
        title_template="Predictable Raw Unix Timestamp Token",
        why_weak_template=(
            "The token appears to be a raw Unix {precision} timestamp, which has near-zero "
            "unpredictability and can be trivially guessed or enumerated by attackers."
        ),
        remediation_tok=(
            "Replace timestamp-derived tokens with >= 128-256 bits of cryptographic "
            "randomness from a CSPRNG (`secrets.token_urlsafe(32)` / "
            "`crypto.randomBytes(32)`)."
        ),
        ai_fix_prompt_tok=(
            "Replace raw timestamp token generation with a CSPRNG producing at least "
            "128-256 bits of entropy (`secrets.token_urlsafe(32)` in Python or "
            "`crypto.randomBytes(32).toString('base64url')` in Node.js)."
        ),
    ),
    RuleKey.TOK_PREDICTABLE_PATTERN: RuleSpec(
        key=RuleKey.TOK_PREDICTABLE_PATTERN,
        tok_rule_id="CS-TOK-011",
        category=CryptoCategory.TOKEN,
        default_severity=Severity.CRITICAL,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-330",
        title_template="Predictable Token Structure ({algorithm})",
        why_weak_template=(
            "The token exhibits a predictable pattern ({pattern_detail}), allowing "
            "attackers to enumerate or guess valid tokens."
        ),
        remediation_tok=(
            "Generate tokens from a CSPRNG with at least 128 bits (prefer 256 bits) of "
            "uniform randomness using `secrets.token_urlsafe(32)` or "
            "`crypto.randomBytes(32).toString('base64url')`."
        ),
        ai_fix_prompt_tok=(
            "Replace predictable sequential, numeric, or repeating token generation with "
            "a CSPRNG producing at least 128-256 bits of randomness "
            "(`secrets.token_urlsafe(32)` / `crypto.randomBytes(32)`)."
        ),
    ),
    RuleKey.TOK_LOW_ENTROPY: RuleSpec(
        key=RuleKey.TOK_LOW_ENTROPY,
        tok_rule_id="CS-TOK-012",
        category=CryptoCategory.TOKEN,
        default_severity=Severity.HIGH,
        pqc_status=PQCStatus.BROKEN,
        cwe_id="CWE-331",
        title_template="Insufficient Token Entropy (~{effective_bits} bits)",
        why_weak_template=(
            "The token has an estimated effective entropy of ~{effective_bits} bits "
            "(Shannon: {shannon_total} bits across {length} chars, {alphabet} alphabet), "
            "below the OWASP/NIST 128-bit minimum for cryptographic session or API tokens."
        ),
        remediation_tok=(
            "Generate security tokens with at least 128 bits (256 bits recommended for "
            "API keys) of entropy using a CSPRNG such as `secrets.token_urlsafe(32)` or "
            "`crypto.randomBytes(32).toString('base64url')`."
        ),
        ai_fix_prompt_tok=(
            "Increase token entropy to at least 128 bits (prefer 256 bits) by generating "
            "tokens with a CSPRNG (`secrets.token_urlsafe(32)` in Python or "
            "`crypto.randomBytes(32).toString('base64url')` in Node.js)."
        ),
    ),
}


class _UnsetCwe:
    pass


_UNSET_CWE = _UnsetCwe()

_TRUSTED_PROMPT_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "pqc_alternative",
        "iterations_raw",
        "required_raw",
        "kind_lower",
    }
)


def build_finding(
    rule_key: RuleKey,
    *,
    language: RuleDomain,
    location: Location,
    algorithm: str,
    severity: Severity | None = None,
    cwe_id: str | None | _UnsetCwe = _UNSET_CWE,
    confidence: Confidence = Confidence.HIGH,
    context: dict[str, str] | None = None,
) -> CryptoFinding:
    """Build a sanitized, prompt-safe CryptoFinding from the centralized rule registry."""
    spec = RULE_REGISTRY[rule_key]
    safe_algorithm = sanitize_display_text(algorithm, max_length=64) or "UNKNOWN"
    safe_path = sanitize_prompt_path(location.file_path)
    default_target_fallback = "the target endpoint" if language == "tls" else "the inspected token"
    safe_target_display = sanitize_display_text(
        location.target or default_target_fallback,
        max_length=160,
    )
    safe_target_prompt = safe_prompt_target(location.target, fallback=default_target_fallback)
    line_str = str(location.start_line) if location.start_line is not None else "?"

    display_vars: dict[str, str] = {
        "algorithm": safe_algorithm,
        "file_path": safe_path,
        "line": line_str,
        "target": safe_target_display,
    }
    if context:
        for k, v in context.items():
            display_vars[k] = sanitize_display_text(v, max_length=320)

    prompt_vars: dict[str, str] = {
        "algorithm": safe_prompt_label(safe_algorithm),
        "file_path": f"`{safe_path}`",
        "line": line_str,
        "target": safe_target_prompt,
    }
    if context:
        for k, v in context.items():
            if language in ("tls", "tok") and k not in _TRUSTED_PROMPT_CONTEXT_KEYS:
                prompt_vars[k] = safe_prompt_label(v, fallback="<redacted>")
            else:
                prompt_vars[k] = display_vars[k]

    rule_id = spec.rule_id_for(language)
    remediation_tpl = spec.remediation_for(language)
    prompt_tpl = spec.ai_fix_prompt_for(language)

    resolved_cwe: str | None = spec.cwe_id if isinstance(cwe_id, _UnsetCwe) else cwe_id

    return CryptoFinding(
        rule_id=rule_id,
        title=sanitize_display_text(spec.title_template.format(**display_vars), max_length=120),
        severity=severity if severity is not None else spec.default_severity,
        pqc_status=spec.pqc_status,
        category=spec.category,
        confidence=confidence,
        cwe_id=resolved_cwe,
        algorithm=safe_algorithm,
        location=location,
        why_weak=spec.why_weak_template.format(**display_vars),
        remediation=remediation_tpl.format(**display_vars),
        ai_fix_prompt=prompt_tpl.format(**prompt_vars),
    )
