"""Compliant Python constant-time comparison fixtures (zero-FP tests)."""

from __future__ import annotations

import hashlib
import hmac
import secrets


def verify_webhook_signature(secret: bytes, payload: bytes, received_signature: str) -> bool:
    """Safe: Constant-time comparison with hmac.compare_digest."""
    expected_signature = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_signature, received_signature)


def verify_api_key(provided_api_key: str, stored_api_key: str) -> bool:
    """Safe: Constant-time comparison with secrets.compare_digest."""
    return secrets.compare_digest(provided_api_key, stored_api_key)


def is_admin_account(user_role: str, account_status: str) -> bool:
    """Safe: Non-secret equality comparisons."""
    return user_role == "admin" and account_status != "suspended"
