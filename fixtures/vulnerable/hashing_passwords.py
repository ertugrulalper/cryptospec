"""Vulnerable Python hashing and password storage fixtures (Phase 1 tests)."""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def hash_legacy_md5(data: bytes) -> str:
    """Broken: MD5 digest."""
    return hashlib.md5(data).hexdigest()


def hash_legacy_sha1(data: bytes) -> str:
    """Broken: SHA-1 digest."""
    return hashlib.sha1(data).hexdigest()


def hash_dynamic_weak_algo(data: bytes) -> str:
    """Broken: hashlib.new with MD5."""
    return hashlib.new("md5", data).hexdigest()


def hash_user_password_unsalted(password: str) -> str:
    """Broken: Unsalted fast SHA-256 used for password hashing."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def derive_password_low_iterations(password: str, salt: bytes) -> bytes:
    """Broken: PBKDF2-HMAC-SHA256 with far fewer than 600,000 iterations."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 10_000)


def derive_password_cryptography_low_iterations(password: str, salt: bytes) -> bytes:
    """Broken: cryptography PBKDF2HMAC with insufficient iteration count."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    return kdf.derive(password.encode("utf-8"))
