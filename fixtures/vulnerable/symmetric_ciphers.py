"""Vulnerable Python symmetric cipher and mode fixtures (Phase 1 tests)."""

from __future__ import annotations

from Crypto.Cipher import DES
from cryptography.hazmat.decrepit.ciphers import algorithms as decrepit_algorithms
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

STATIC_IV = b"0123456789abcdef"
STATIC_NONCE = b"fixednonce12"


def encrypt_des(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Broken: Legacy single DES cipher (56-bit key)."""
    cipher = DES.new(key, DES.MODE_CBC, iv=iv)
    return bytes(cipher.encrypt(plaintext))


def encrypt_aes_ecb(key: bytes, plaintext: bytes) -> bytes:
    """Broken: AES in ECB mode leaks plaintext block patterns."""
    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def encrypt_triple_des(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Broken: Legacy 3DES cipher (64-bit block size, Sweet32)."""
    cipher = Cipher(decrepit_algorithms.TripleDES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def encrypt_rc4(key: bytes, plaintext: bytes) -> bytes:
    """Broken: Legacy RC4 stream cipher."""
    cipher = Cipher(decrepit_algorithms.ARC4(key), mode=None)
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def encrypt_blowfish(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Broken: Legacy Blowfish cipher (64-bit block size)."""
    cipher = Cipher(decrepit_algorithms.Blowfish(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def encrypt_aes_cbc_static_iv(key: bytes, plaintext: bytes) -> bytes:
    """Broken: Hardcoded static IV in CBC mode."""
    cipher = Cipher(algorithms.AES(key), modes.CBC(STATIC_IV))
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def encrypt_aes_cbc_inline_static_iv(key: bytes, plaintext: bytes) -> bytes:
    """Broken: Inline literal static IV in CBC mode."""
    cipher = Cipher(algorithms.AES(key), modes.CBC(b"fixed-iv-16bytes"))
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def encrypt_aes_gcm_static_nonce(key: bytes, plaintext: bytes) -> bytes:
    """Broken: Hardcoded static nonce reused with AES-GCM."""
    aesgcm = AESGCM(key)
    return aesgcm.encrypt(STATIC_NONCE, plaintext, None)
