// Compliant JavaScript hashing and password storage fixtures (zero-FP tests).

import crypto from "node:crypto";

export function computeFileChecksum(fileBuffer) {
  // Safe: SHA-256 used for file integrity checksum (non-password context).
  return crypto.createHash("sha256").update(fileBuffer).digest("hex");
}

export function hashUserPasswordScrypt(password) {
  // Safe: Memory-hard scrypt meeting OWASP minimum (N=2**17, r=8, p=1) with random salt.
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(password, salt, 64, {
    N: 131_072,
    r: 8,
    p: 1,
    maxmem: 200 * 1024 * 1024,
  });
  return { salt: salt.toString("hex"), hash: derived.toString("hex") };
}

export function hashUserPasswordPbkdf2(password) {
  // Safe: PBKDF2-SHA256 meeting OWASP >= 600,000 iterations with random salt.
  const salt = crypto.randomBytes(16);
  const derived = crypto.pbkdf2Sync(password, salt, 600_000, 32, "sha256");
  return { salt: salt.toString("hex"), hash: derived.toString("hex") };
}
