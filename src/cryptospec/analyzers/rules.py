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

LanguageCode = Literal["py", "js"]

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_SAFE_PROMPT_TOKEN_RE = re.compile(r"^[A-Za-z0-9._/\-:+() ]{1,48}$")
_SAFE_PROMPT_PATH_RE = re.compile(r"[\x00-\x1f\x7f-\x9f`]+")


def sanitize_display_text(value: str, max_length: int = 64) -> str:
    """Strip ANSI escapes and control characters and truncate source-derived text."""
    cleaned = _ANSI_ESCAPE_RE.sub("", value)
    cleaned = _CONTROL_CHARS_RE.sub(" ", cleaned)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_length:
        if max_length <= 3:
            return cleaned[:max_length]
        return f"{cleaned[: max_length - 3]}..."
    return cleaned


def sanitize_prompt_path(file_path: str | None) -> str:
    """Return a prompt-safe file path representation without control chars or backticks."""
    if not file_path:
        return "<unknown>"
    cleaned = _ANSI_ESCAPE_RE.sub("", file_path)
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


class RuleKey(StrEnum):
    """Canonical rule keys shared across Python and JS/TS static analyzers."""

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


@dataclass(frozen=True)
class RuleSpec:
    """Shared rule definition and language-specific remediation metadata."""

    key: RuleKey
    py_rule_id: str
    js_rule_id: str
    category: CryptoCategory
    default_severity: Severity
    pqc_status: PQCStatus
    cwe_id: str | None
    title_template: str
    why_weak_template: str
    remediation_py: str
    remediation_js: str
    ai_fix_prompt_py: str
    ai_fix_prompt_js: str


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
}


class _UnsetCwe:
    pass


_UNSET_CWE = _UnsetCwe()


def build_finding(
    rule_key: RuleKey,
    *,
    language: LanguageCode,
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
    line_str = str(location.start_line) if location.start_line is not None else "?"

    display_vars: dict[str, str] = {
        "algorithm": safe_algorithm,
        "file_path": safe_path,
        "line": line_str,
    }
    if context:
        for k, v in context.items():
            display_vars[k] = sanitize_display_text(v, max_length=320)

    prompt_vars: dict[str, str] = {
        **display_vars,
        "algorithm": safe_prompt_label(safe_algorithm),
    }

    rule_id = spec.py_rule_id if language == "py" else spec.js_rule_id
    remediation_tpl = spec.remediation_py if language == "py" else spec.remediation_js
    prompt_tpl = spec.ai_fix_prompt_py if language == "py" else spec.ai_fix_prompt_js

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
