"""Compliant Python JWT authentication fixtures (zero-FP tests)."""

from __future__ import annotations

import os
from typing import Any

import jwt


def issue_access_token(payload: dict[str, Any]) -> str:
    """Safe: Signing key loaded from environment and explicit HS256 algorithm."""
    signing_key = os.environ["JWT_SIGNING_KEY"]
    return jwt.encode(payload, signing_key, algorithm="HS256")


def verify_access_token(token: str) -> dict[str, Any]:
    """Safe: Signature verified with explicit algorithms allowlist and env secret."""
    signing_key = os.environ["JWT_SIGNING_KEY"]
    decoded: dict[str, Any] = jwt.decode(
        token,
        signing_key,
        algorithms=["HS256"],
    )
    return decoded
