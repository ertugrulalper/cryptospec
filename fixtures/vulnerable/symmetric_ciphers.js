// Vulnerable JavaScript symmetric cipher and mode fixtures (Phase 1 tests).

import crypto from "node:crypto";

const STATIC_IV = Buffer.from("0123456789abcdef", "utf8");
const STATIC_NONCE = Buffer.from("fixednonce12", "utf8");

export function encryptAesEcb(key, plaintext) {
  // Broken: AES in ECB mode leaks plaintext block patterns.
  const cipher = crypto.createCipheriv("aes-256-ecb", key, null);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function encryptDes(key, iv, plaintext) {
  // Broken: Legacy DES cipher (56-bit key).
  const cipher = crypto.createCipheriv("des-cbc", key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function encryptTripleDes(key, iv, plaintext) {
  // Broken: Legacy 3DES cipher (64-bit block size).
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function encryptRc4(key, plaintext) {
  // Broken: Legacy RC4 stream cipher.
  const cipher = crypto.createCipheriv("rc4", key, null);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function encryptBlowfish(key, iv, plaintext) {
  // Broken: Legacy Blowfish cipher.
  const cipher = crypto.createCipheriv("bf-cbc", key, iv);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function encryptAesCbcStaticIv(key, plaintext) {
  // Broken: Hardcoded static IV in CBC mode.
  const cipher = crypto.createCipheriv("aes-256-cbc", key, STATIC_IV);
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function encryptAesCbcZeroIv(key, plaintext) {
  // Broken: All-zero static IV via Buffer.alloc.
  const cipher = crypto.createCipheriv("aes-256-cbc", key, Buffer.alloc(16, 0));
  return Buffer.concat([cipher.update(plaintext), cipher.final()]);
}

export function encryptAesGcmStaticNonce(key, plaintext) {
  // Broken: Hardcoded static nonce reused with AES-GCM.
  const cipher = crypto.createCipheriv("aes-256-gcm", key, STATIC_NONCE);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return Buffer.concat([encrypted, cipher.getAuthTag()]);
}
