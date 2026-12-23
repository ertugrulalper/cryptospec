"""Python asymmetric cryptography and PQC tracking fixtures (Phase 1 tests).

Contains both BROKEN legacy asymmetric primitives (RSA < 2048, DSA) and
QUANTUM_VULNERABLE classical primitives (RSA-2048/4096, ECDSA, ECDH) for CBOM tracking.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric import dsa, ec, rsa


def generate_weak_rsa_key() -> rsa.RSAPrivateKey:
    """Broken: RSA key size below 2048 bits."""
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def generate_legacy_dsa_key() -> dsa.DSAPrivateKey:
    """Broken: Deprecated DSA algorithm."""
    return dsa.generate_private_key(key_size=2048)


def generate_classical_rsa_key() -> rsa.RSAPrivateKey:
    """Quantum-vulnerable (CBOM tracking): Standard RSA-2048 key."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def generate_classical_ecdsa_key() -> ec.EllipticCurvePrivateKey:
    """Quantum-vulnerable (CBOM tracking): Classical ECDSA P-256 key."""
    return ec.generate_private_key(ec.SECP256R1())


def perform_classical_ecdh(
    private_key: ec.EllipticCurvePrivateKey,
    peer_public_key: ec.EllipticCurvePublicKey,
) -> bytes:
    """Quantum-vulnerable (CBOM tracking): Classical ECDH key exchange."""
    return private_key.exchange(ec.ECDH(), peer_public_key)
