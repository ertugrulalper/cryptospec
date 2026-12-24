"""Shared analyzer interfaces, file discovery, and security-context helpers."""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Protocol

from cryptospec.models import CryptoFinding, FileAnalysisResult, ScanReport

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "vendor",
        "bower_components",
        "site-packages",
        ".yarn",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        ".next",
        ".nuxt",
        "coverage",
        ".tox",
        ".eggs",
    }
)

DEFAULT_IGNORED_FILE_SUFFIXES: tuple[str, ...] = (".min.js", ".min.mjs")
DEFAULT_MAX_FILE_BYTES: int = 2 * 1024 * 1024  # 2 MB
OWASP_MIN_SCRYPT_N: int = 2**17  # 131,072 (OWASP minimum with r=8, p=1)

PASSWORD_CONTEXT_KEYWORDS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "userpass",
        "user_pass",
        "pass_word",
    }
)

PASSWORD_EXCLUSION_TOKENS: frozenset[str] = frozenset(
    {
        "token",
        "reset",
        "hint",
        "policy",
        "strength",
        "expiry",
        "expires",
        "length",
        "regex",
        "error",
        "msg",
        "message",
        "label",
        "field",
        "url",
        "link",
        "email",
    }
)

SECURITY_HASH_KEYWORDS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "secret",
        "token",
        "signature",
        "sig",
        "hmac",
        "auth",
        "verify",
        "cert",
        "certificate",
        "credential",
        "session",
        "csrf",
        "jwt",
        "api_key",
        "apikey",
    }
)

SECURITY_RANDOM_KEYWORDS: frozenset[str] = frozenset(
    {
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "otp",
        "totp",
        "nonce",
        "iv",
        "salt",
        "csrf",
        "xsrf",
        "credential",
        "bearer",
        "apikey",
        "passcode",
        "recovery",
        "api_key",
        "secret_key",
        "signing_key",
        "private_key",
        "encryption_key",
        "session_key",
        "master_key",
        "access_key",
        "auth_key",
        "session_id",
        "session_token",
        "reset_id",
        "reset_token",
        "reset_code",
        "password_reset",
        "otp_code",
        "auth_code",
        "verify_code",
        "verification_code",
        "pin_code",
        "security_code",
        "activation_code",
        "invite_code",
        "confirmation_code",
        "cookie_id",
    }
)

GENERIC_RANDOM_ACCUMULATORS: frozenset[str] = frozenset(
    {
        "key",
        "code",
        "id",
        "val",
        "value",
        "result",
        "res",
        "out",
        "output",
        "buf",
        "chars",
        "digits",
    }
)

TIMING_SENSITIVE_KEYWORDS: frozenset[str] = frozenset(
    {
        "hmac",
        "signature",
        "sig",
        "digest",
        "apikey",
        "api_key",
        "token",
        "secret",
        "mac",
        "auth_header",
        "authorization",
    }
)

TIMING_EXCLUSION_TOKENS: frozenset[str] = frozenset(
    {
        "type",
        "alg",
        "algorithm",
        "kind",
        "name",
        "address",
        "addr",
        "version",
        "ver",
        "format",
        "scheme",
        "length",
        "len",
        "size",
        "count",
        "status",
        "state",
        "mode",
    }
)

LEXER_CONTEXT_TOKENS: frozenset[str] = frozenset(
    {
        "parse",
        "parser",
        "lex",
        "lexer",
        "tokenize",
        "tokenizer",
        "scanner",
        "ast",
        "grammar",
        "syntax",
    }
)

HEADER_SECRET_KEYWORDS: frozenset[str] = frozenset(
    {
        "signature",
        "sig",
        "hmac",
        "authorization",
        "api_key",
        "apikey",
        "token",
        "secret",
        "digest",
    }
)

PBKDF2_MIN_ITERATIONS: dict[str, int] = {
    "sha1": 1_300_000,
    "sha-1": 1_300_000,
    "sha256": 600_000,
    "sha-256": 600_000,
    "sha512": 210_000,
    "sha-512": 210_000,
}

DEFAULT_PBKDF2_MIN_ITERATIONS = 600_000

WEAK_ECC_CURVES: frozenset[str] = frozenset(
    {
        "p-192",
        "p192",
        "secp192r1",
        "secp192k1",
        "prime192v1",
        "prime192v2",
        "prime192v3",
        "secp160r1",
        "secp160r2",
        "secp160k1",
        "sect163k1",
        "sect163r1",
        "sect163r2",
        "sect193r1",
        "sect193r2",
        "secp128r1",
        "secp128r2",
        "secp112r1",
        "secp112r2",
        "sect113r1",
        "sect113r2",
        "sect131r1",
        "sect131r2",
        "c2pnb163v1",
        "c2tnb191v1",
    }
)

_WEAK_ECC_PREFIXES: tuple[str, ...] = (
    "secp160",
    "sect163",
    "secp192",
    "prime192",
    "secp112",
    "secp128",
    "sect113",
    "sect131",
)

# Split snake_case, kebab-case, camelCase, and acronyms (e.g. HMACDigest -> HMAC, Digest)
_TOKEN_SPLIT_RE = re.compile(r"[_\-\s]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_ENUM_ALL_CAPS_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,}$")


class CodeAnalyzer(Protocol):
    """Protocol implemented by static source-code cryptography analyzers."""

    supported_extensions: frozenset[str]

    def analyze_source(self, source: str, file_path: str) -> list[CryptoFinding]:
        """Analyze source code text and return normalized cryptographic findings."""
        ...

    def analyze_file(self, path: Path) -> list[CryptoFinding]:
        """Read and analyze a source file from disk."""
        ...

    def analyze_source_detailed(self, source: str, file_path: str) -> FileAnalysisResult:
        """Analyze source code text and return findings, safe assets, and parse errors."""
        ...

    def analyze_file_detailed(self, path: Path) -> FileAnalysisResult:
        """Read and analyze a source file from disk with full diagnostics."""
        ...


def read_source_file(path: Path) -> str:
    """Read a source file as UTF-8, transparently stripping any UTF-8 BOM."""
    return path.read_text(encoding="utf-8-sig")


def tokenize_identifier(name: str) -> list[str]:
    """Split a snake_case, camelCase, or acronym identifier into lowercase word tokens."""
    if not name:
        return []
    return [part.lower() for part in _TOKEN_SPLIT_RE.split(name) if part]


def _has_contiguous_subsequence(tokens: Sequence[str], target: Sequence[str]) -> bool:
    tlen = len(target)
    if tlen == 0 or tlen > len(tokens):
        return False
    return any(tokens[i : i + tlen] == list(target) for i in range(len(tokens) - tlen + 1))


def has_keyword_match(name: str | None, keywords: frozenset[str]) -> bool:
    """Return True if an identifier matches any keyword on exact token boundaries."""
    if not name:
        return False
    lowered = name.lower()
    if lowered in keywords:
        return True
    tokens = tokenize_identifier(name)
    if not tokens:
        return False
    for token in tokens:
        if token in keywords:
            return True
    for keyword in keywords:
        if "_" in keyword:
            parts = keyword.split("_")
            if _has_contiguous_subsequence(tokens, parts):
                return True
    return False


def is_password_identifier(name: str | None) -> bool:
    """Return True if a single identifier refers to a password (not a reset token/hint)."""
    if not name:
        return False
    tokens = tokenize_identifier(name)
    if any(tok in PASSWORD_EXCLUSION_TOKENS for tok in tokens):
        return False
    return has_keyword_match(name, PASSWORD_CONTEXT_KEYWORDS)


def is_password_context(names: Sequence[str | None]) -> bool:
    """Return True if any data-argument identifier indicates raw password material."""
    return any(is_password_identifier(name) for name in names)


def is_security_hash_context(names: Sequence[str | None]) -> bool:
    """Return True if any identifier indicates a security-relevant hashing context."""
    return any(has_keyword_match(name, SECURITY_HASH_KEYWORDS) for name in names)


def is_security_random_context(names: Sequence[str | None]) -> bool:
    """Return True if any identifier indicates security-sensitive randomness."""
    return any(has_keyword_match(name, SECURITY_RANDOM_KEYWORDS) for name in names)


def is_generic_random_target(name: str | None) -> bool:
    """Return True if an assignment target is a generic name like `key` or `code`."""
    if not name:
        return False
    return name.lower() in GENERIC_RANDOM_ACCUMULATORS


def is_enum_constant_name(name: str | None) -> bool:
    """Return True if an attribute name looks like an ALL_CAPS enum constant (e.g. SIGTERM)."""
    if not name:
        return False
    return bool(_ENUM_ALL_CAPS_RE.match(name))


def is_timing_sensitive_identifier(
    name: str | None,
    enclosing_func: str | None = None,
) -> bool:
    """Return True if an identifier represents a secret, MAC, signature, or auth token."""
    if not name:
        return False
    tokens = tokenize_identifier(name)
    if not tokens:
        return False
    if any(tok in TIMING_EXCLUSION_TOKENS for tok in tokens):
        return False
    # Suppress lexer/parser token comparisons (e.g. def parse(current_token, expected_token))
    if "token" in tokens and enclosing_func:
        func_tokens = tokenize_identifier(enclosing_func)
        if any(tok in LEXER_CONTEXT_TOKENS for tok in func_tokens):
            return False
    if "current" in tokens and "token" in tokens:
        return False
    return has_keyword_match(name, TIMING_SENSITIVE_KEYWORDS)


def is_secret_header_name(header_name: str | None) -> bool:
    """Return True if an HTTP header name carries a signature, HMAC, API key, or auth token."""
    if not header_name:
        return False
    return has_keyword_match(header_name, HEADER_SECRET_KEYWORDS)


def is_weak_ecc_curve(curve_name: str | None) -> bool:
    """Return True if an elliptic curve provides fewer than 224 bits (e.g. P-192, secp160)."""
    if not curve_name:
        return False
    normalized = curve_name.strip().lower().replace("_", "")
    if normalized in WEAK_ECC_CURVES:
        return True
    return normalized.startswith(_WEAK_ECC_PREFIXES)


def min_pbkdf2_iterations(digest_name: str | None) -> int:
    """Return OWASP minimum PBKDF2 iterations for the given hash algorithm."""
    if not digest_name:
        return DEFAULT_PBKDF2_MIN_ITERATIONS
    normalized = digest_name.strip().lower().replace("_", "")
    return PBKDF2_MIN_ITERATIONS.get(normalized, DEFAULT_PBKDF2_MIN_ITERATIONS)


def is_pem_public_key(value: str) -> bool:
    """Return True if a string literal looks like an embedded PEM public key or certificate."""
    upper = value.upper()
    return (
        "BEGIN PUBLIC KEY" in upper
        or "BEGIN RSA PUBLIC KEY" in upper
        or "BEGIN EC PUBLIC KEY" in upper
        or "BEGIN CERTIFICATE" in upper
    )


def extract_snippet(
    lines: Sequence[str],
    start_line: int,
    end_line: int | None = None,
    max_lines: int = 3,
) -> str:
    """Extract a clean source snippet for 1-indexed line bounds."""
    if not lines or start_line < 1:
        return ""
    effective_end = end_line if end_line is not None and end_line >= start_line else start_line
    effective_end = min(effective_end, start_line + max_lines - 1, len(lines))
    chunk = lines[start_line - 1 : effective_end]
    return "\n".join(line.rstrip() for line in chunk).strip()


def _is_ignored_filename(filename: str) -> bool:
    lowered = filename.lower()
    return lowered.endswith(DEFAULT_IGNORED_FILE_SUFFIXES)


def _is_symlink_outside_root(candidate: Path, root_resolved: Path) -> bool:
    if not candidate.is_symlink():
        return False
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return True
    return not resolved.is_relative_to(root_resolved)


def _discover_files_internal(
    target: Path,
    extensions: frozenset[str],
    ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS,
    max_files: int | None = None,
) -> tuple[list[Path], list[str]]:
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    normalized_exts = frozenset(ext.lower() for ext in extensions)
    warnings: list[str] = []

    if target.is_file():
        if _is_ignored_filename(target.name):
            return [], warnings
        if target.suffix.lower() in normalized_exts:
            if max_files is not None and max_files < 1:
                warnings.append(
                    f"Scan file limit reached ({max_files} files); remaining files were skipped."
                )
                return [], warnings
            return [target], warnings
        return [], warnings

    root_resolved = target.resolve()
    discovered: list[Path] = []

    for root, dirnames, filenames in os.walk(target, followlinks=False):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in ignored_dirs
            and not d.endswith(".egg-info")
            and not (Path(root) / d).is_symlink()
        )
        root_path = Path(root)
        for filename in sorted(filenames):
            if _is_ignored_filename(filename):
                continue
            candidate = root_path / filename
            if candidate.suffix.lower() not in normalized_exts:
                continue
            if _is_symlink_outside_root(candidate, root_resolved):
                warnings.append(
                    f"Skipped {candidate}: symlink resolves outside scan root"
                )
                continue
            if candidate.is_file():
                if max_files is not None and len(discovered) >= max_files:
                    warnings.append(
                        f"Scan file limit reached ({max_files} files); remaining files were "
                        "skipped."
                    )
                    return discovered, warnings
                discovered.append(candidate)

    return discovered, warnings


def discover_files(
    target: Path,
    extensions: frozenset[str],
    ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS,
) -> list[Path]:
    """Discover supported source files under target, skipping ignored paths and outside symlinks."""
    discovered, _ = _discover_files_internal(
        target,
        extensions=extensions,
        ignored_dirs=ignored_dirs,
    )
    return discovered


def scan_code_path(
    target: Path,
    analyzers: Sequence[CodeAnalyzer],
    ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int | None = None,
) -> ScanReport:
    """Scan a file or directory using the provided static analyzers."""
    report = ScanReport(target=str(target), scan_type="code")

    ext_to_analyzer: dict[str, CodeAnalyzer] = {}
    for analyzer in analyzers:
        for ext in analyzer.supported_extensions:
            ext_to_analyzer[ext.lower()] = analyzer

    if not target.exists():
        report.errors.append(f"Target path does not exist: {target}")
        return report

    files, discovery_warnings = _discover_files_internal(
        target,
        extensions=frozenset(ext_to_analyzer.keys()),
        ignored_dirs=ignored_dirs,
        max_files=max_files,
    )
    report.errors.extend(discovery_warnings)

    for file_path in files:
        matched_analyzer = ext_to_analyzer.get(file_path.suffix.lower())
        if matched_analyzer is None:
            continue
        try:
            file_size = file_path.stat().st_size
            if file_size > max_file_bytes:
                report.errors.append(
                    f"Skipped {file_path}: file size ({file_size:,} bytes) exceeds "
                    f"limit ({max_file_bytes:,} bytes)"
                )
                continue
            result = matched_analyzer.analyze_file_detailed(file_path)
            if result.parsed:
                report.files_scanned += 1
            report.findings.extend(result.findings)
            report.assets.extend(result.assets)
            report.errors.extend(result.errors)
        except (OSError, UnicodeDecodeError) as exc:
            report.errors.append(f"Failed to read {file_path}: {exc}")
        except Exception as exc:
            report.errors.append(f"Failed to analyze {file_path}: {exc}")

    return report
