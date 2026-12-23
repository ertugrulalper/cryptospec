"""Vulnerable Python timing-attack comparison fixtures (Phase 1 tests)."""

from __future__ import annotations

import hashlib
import hmac


def verify_webhook_signature(secret: bytes, payload: bytes, received_signature: str) -> bool:
    """Vulnerable: Direct == comparison on HMAC signature."""
    expected_signature = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return expected_signature == received_signature


def verify_api_key(provided_api_key: str, stored_api_key: str) -> None:
    """Vulnerable: Direct != comparison on API keys."""
    if provided_api_key != stored_api_key:
        raise PermissionError("Invalid API key")


def verify_csrf_token(request_token: str, expected_token: str) -> bool:
    """Vulnerable: Direct == comparison on CSRF tokens."""
    return request_token == expected_token


def verify_hmac_digest(computed_hmac: bytes, provided_hmac: bytes) -> bool:
    """Vulnerable: Direct == comparison on raw HMAC bytes."""
    return computed_hmac == provided_hmac
