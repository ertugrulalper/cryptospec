// TypeScript asymmetric cryptography and PQC tracking fixtures (Phase 1 tests).
// Contains both BROKEN legacy asymmetric primitives (RSA < 2048, DSA) and
// QUANTUM_VULNERABLE classical primitives (RSA-2048, ECDSA, ECDH) for CBOM tracking.

import crypto from "node:crypto";

export function generateWeakRsaKeyPair(): crypto.KeyPairSyncResult<string, string> {
  // Broken: RSA modulusLength below 2048 bits.
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 1024,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

export function generateLegacyDsaKeyPair(): crypto.KeyPairSyncResult<string, string> {
  // Broken: Deprecated DSA algorithm.
  return crypto.generateKeyPairSync("dsa", {
    modulusLength: 2048,
    divisorLength: 256,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

export function generateClassicalRsaKeyPair(): crypto.KeyPairSyncResult<string, string> {
  // Quantum-vulnerable (CBOM tracking): Standard RSA-2048 key pair.
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

export function generateClassicalEcdsaKeyPair(): crypto.KeyPairSyncResult<string, string> {
  // Quantum-vulnerable (CBOM tracking): Classical ECDSA P-256 key pair.
  return crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

export function deriveClassicalEcdhSecret(peerPublicKey: Buffer): Buffer {
  // Quantum-vulnerable (CBOM tracking): Classical ECDH key exchange.
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  return ecdh.computeSecret(peerPublicKey);
}
