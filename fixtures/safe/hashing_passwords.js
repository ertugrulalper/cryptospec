// Compliant JavaScript hashing and password storage fixtures (zero-FP tests).

import crypto from "node:crypto";

export function computeFileChecksum(fileBuffer) {
  // Safe: SHA-256 used for file integrity checksum (non-password context).
  return crypto.createHash("sha256").update(fileBuffer).digest("hex");
}

export function hashUserPasswordScrypt(password) {
  // Safe: Memory-hard scrypt with random 16-byte salt.
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64);
  return { salt: salt.toString("hex"), hash: derived.toString("hex") };
}

export function hashUserPasswordPbkdf2(password) {
  // Safe: PBKDF2-SHA256 meeting OWASP >= 600,000 iterations with random salt.
  const salt = crypto.randomBytes(16);
  const derived = crypto.pbkdf2Sync(password, salt, 600_000, 32, "sha256");
  return { salt: salt.toString("hex"), hash: derived.toString("hex") };
}
