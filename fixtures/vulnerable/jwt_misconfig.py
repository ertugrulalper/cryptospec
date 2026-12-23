"""Vulnerable Python JWT configuration fixtures (Phase 1 tests)."""

from __future__ import annotations

from typing import Any

import jwt

HARDCODED_JWT_SECRET = "example-weak-secret-for-testing"


def issue_unsigned_jwt(payload: dict[str, Any]) -> str:
    """Broken: JWT signed with algorithm='none'."""
    return jwt.encode(payload, "", algorithm="none")


def decode_jwt_unverified(token: str) -> dict[str, Any]:
    """Broken: Signature verification explicitly disabled."""
    result: dict[str, Any] = jwt.decode(
        token,
        options={"verify_signature": False},
    )
    return result


def decode_jwt_missing_algorithms(token: str, public_key: str) -> dict[str, Any]:
    """Broken: jwt.decode called without an explicit algorithms allowlist."""
    result: dict[str, Any] = jwt.decode(token, public_key)
    return result


def issue_jwt_weak_hardcoded_secret(payload: dict[str, Any]) -> str:
    """Broken: Hardcoded weak signing secret literal."""
    return jwt.encode(payload, "example-weak-secret-for-testing", algorithm="HS256")


def verify_jwt_with_constant_secret(token: str) -> dict[str, Any]:
    """Broken: Hardcoded module-level weak secret passed to jwt.decode."""
    result: dict[str, Any] = jwt.decode(token, HARDCODED_JWT_SECRET, algorithms=["HS256"])
    return result
