// Vulnerable JavaScript hashing and password storage fixtures (Phase 1 tests).

import crypto from "node:crypto";

export function hashLegacyMd5(data) {
  // Broken: MD5 digest.
  return crypto.createHash("md5").update(data).digest("hex");
}

export function hashLegacySha1(data) {
  // Broken: SHA-1 digest.
  return crypto.createHash("sha1").update(data).digest("hex");
}

export function hashUserPasswordUnsalted(password) {
  // Broken: Unsalted fast SHA-256 used for password hashing.
  return crypto.createHash("sha256").update(password).digest("hex");
}

export function derivePasswordLowIterations(password, salt) {
  // Broken: PBKDF2-SHA256 with fewer than 600,000 iterations.
  return crypto.pbkdf2Sync(password, salt, 10000, 32, "sha256").toString("hex");
}
