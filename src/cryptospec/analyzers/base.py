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

SECURITY_RANDOM_KEYWORDS: frozenset[str] = frozenset(
    {
        "token",
        "secret",
        "key",
        "password",
        "passwd",
        "pwd",
        "passphrase",
        "otp",
        "nonce",
        "iv",
        "salt",
        "csrf",
        "session",
        "auth",
        "reset",
        "apikey",
        "api_key",
        "pin",
        "code",
        "bearer",
        "cookie",
        "credential",
        "private",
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

PBKDF2_MIN_ITERATIONS: dict[str, int] = {
    "sha1": 1_300_000,
    "sha-1": 1_300_000,
    "sha256": 600_000,
    "sha-256": 600_000,
    "sha512": 210_000,
    "sha-512": 210_000,
}

DEFAULT_PBKDF2_MIN_ITERATIONS = 600_000

_TOKEN_SPLIT_RE = re.compile(r"[_\-\s]+|(?<=[a-z0-9])(?=[A-Z])")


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
    """Split a snake_case or camelCase identifier into lowercase word tokens."""
    if not name:
        return []
    return [part.lower() for part in _TOKEN_SPLIT_RE.split(name) if part]


def has_keyword_match(name: str | None, keywords: frozenset[str]) -> bool:
    """Return True if an identifier contains any keyword token or exact compound match."""
    if not name:
        return False
    lowered = name.lower()
    if lowered in keywords:
        return True
    tokens = tokenize_identifier(name)
    for token in tokens:
        if token in keywords:
            return True
    # Also support compound keywords like api_key when tokenized as ["api", "key"]
    joined = "_".join(tokens)
    return any("_" in keyword and keyword in joined for keyword in keywords)


def is_password_context(names: Sequence[str | None]) -> bool:
    """Return True if any identifier in context indicates password handling."""
    return any(has_keyword_match(name, PASSWORD_CONTEXT_KEYWORDS) for name in names)


def is_security_random_context(names: Sequence[str | None]) -> bool:
    """Return True if any identifier in context indicates security-sensitive randomness."""
    return any(has_keyword_match(name, SECURITY_RANDOM_KEYWORDS) for name in names)


def is_timing_sensitive_identifier(name: str | None) -> bool:
    """Return True if an identifier represents a secret, MAC, signature, or token."""
    return has_keyword_match(name, TIMING_SENSITIVE_KEYWORDS)


def min_pbkdf2_iterations(digest_name: str | None) -> int:
    """Return OWASP minimum PBKDF2 iterations for the given hash algorithm."""
    if not digest_name:
        return DEFAULT_PBKDF2_MIN_ITERATIONS
    normalized = digest_name.strip().lower().replace("_", "")
    return PBKDF2_MIN_ITERATIONS.get(normalized, DEFAULT_PBKDF2_MIN_ITERATIONS)


def is_pem_public_key(value: str) -> bool:
    """Return True if a string literal looks like an embedded PEM public key/certificate."""
    upper = value.upper()
    return "BEGIN PUBLIC KEY" in upper or "BEGIN CERTIFICATE" in upper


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
) -> tuple[list[Path], list[str]]:
    if not target.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    normalized_exts = frozenset(ext.lower() for ext in extensions)
    warnings: list[str] = []

    if target.is_file():
        if _is_ignored_filename(target.name):
            return [], warnings
        if target.suffix.lower() in normalized_exts:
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
