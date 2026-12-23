"""Compliant Python symmetric encryption fixtures (zero-FP tests)."""

from __future__ import annotations

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305


def encrypt_aes_256_gcm(key: bytes, plaintext: bytes, aad: bytes | None = None) -> bytes:
    """Safe: AES-256-GCM with fresh 96-bit CSPRNG nonce."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce + ciphertext


def encrypt_chacha20_poly1305(key: bytes, plaintext: bytes, aad: bytes | None = None) -> bytes:
    """Safe: ChaCha20-Poly1305 with fresh 96-bit CSPRNG nonce."""
    nonce = os.urandom(12)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    return nonce + ciphertext
