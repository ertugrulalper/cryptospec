// Compliant JavaScript symmetric encryption fixtures (zero-FP tests).

import crypto from "node:crypto";

export function encryptAes256Gcm(key, plaintext) {
  // Safe: AES-256-GCM with fresh 96-bit CSPRNG nonce.
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([nonce, authTag, ciphertext]);
}

export function encryptChaCha20Poly1305(key, plaintext) {
  // Safe: ChaCha20-Poly1305 with fresh 96-bit CSPRNG nonce.
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("chacha20-poly1305", key, nonce, {
    authTagLength: 16,
  });
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([nonce, authTag, ciphertext]);
}
