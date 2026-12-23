"""Vulnerable Python insecure PRNG fixtures (Phase 1 tests)."""

from __future__ import annotations

import random
import string


def generate_session_token(length: int = 32) -> str:
    """Broken: Non-cryptographic random.choice used for session token."""
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))


def generate_otp_code() -> str:
    """Broken: Predictable random.randint used for one-time password."""
    return str(random.randint(100000, 999999))


def generate_api_key_bits() -> str:
    """Broken: Predictable random.getrandbits used for API key."""
    return f"{random.getrandbits(128):032x}"


def generate_csrf_secret() -> bytes:
    """Broken: Predictable random.randbytes used for CSRF secret."""
    return random.randbytes(32)
