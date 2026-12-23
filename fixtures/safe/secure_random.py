"""Compliant Python randomness fixtures (zero-FP tests)."""

from __future__ import annotations

import os
import random
import secrets
import string


def generate_session_token() -> str:
    """Safe: CSPRNG session token via secrets.token_urlsafe."""
    return secrets.token_urlsafe(32)


def generate_api_key() -> str:
    """Safe: CSPRNG API key via secrets.token_hex."""
    return secrets.token_hex(32)


def generate_otp_code() -> str:
    """Safe: CSPRNG OTP via secrets.choice."""
    digits = string.digits
    return "".join(secrets.choice(digits) for _ in range(6))


def generate_symmetric_key() -> bytes:
    """Safe: CSPRNG key bytes via os.urandom."""
    return os.urandom(32)


def generate_system_random_code() -> int:
    """Safe: OS-backed random.SystemRandom."""
    rng = random.SystemRandom()
    return rng.randint(100000, 999999)


def pick_avatar_banner_color() -> str:
    """Safe: Non-security UI selection using standard random.choice."""
    palette = ["indigo", "emerald", "amber", "rose"]
    return random.choice(palette)
