"""Compliant Python hashing and password storage fixtures (zero-FP tests)."""

from __future__ import annotations

import hashlib
import os


def compute_file_checksum(file_bytes: bytes) -> str:
    """Safe: SHA-256 used for file integrity checksum (non-password context)."""
    return hashlib.sha256(file_bytes).hexdigest()


def compute_content_digest(payload: bytes) -> str:
    """Safe: BLAKE2b used for content-addressable storage digest."""
    return hashlib.blake2b(payload, digest_size=32).hexdigest()


def hash_user_password_scrypt(password: str) -> tuple[bytes, bytes]:
    """Safe: Memory-hard scrypt with random 16-byte salt."""
    salt = os.urandom(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return salt, derived


def hash_user_password_pbkdf2(password: str) -> tuple[bytes, bytes]:
    """Safe: PBKDF2-HMAC-SHA256 meeting OWASP >= 600,000 iterations with random salt."""
    salt = os.urandom(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)
    return salt, derived
