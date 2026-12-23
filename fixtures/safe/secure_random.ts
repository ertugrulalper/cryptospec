// Compliant TypeScript randomness fixtures (zero-FP tests).

import crypto from "node:crypto";

export function generateSessionToken(): string {
  // Safe: CSPRNG session token via crypto.randomBytes.
  return crypto.randomBytes(32).toString("base64url");
}

export function generateRequestCorrelationId(): string {
  // Safe: Cryptographic UUIDv4 via crypto.randomUUID.
  return crypto.randomUUID();
}

export function generateOtpCode(): string {
  // Safe: CSPRNG integer via crypto.randomInt.
  return String(crypto.randomInt(100000, 1000000));
}

export function generateBrowserRandomBytes(): Uint8Array {
  // Safe: Web Crypto CSPRNG via getRandomValues.
  const buf = new Uint8Array(32);
  return globalThis.crypto.getRandomValues(buf);
}

export function computeRetryJitterMs(baseDelayMs: number): number {
  // Safe: Non-security jitter calculation using Math.random().
  return Math.floor(baseDelayMs + Math.random() * 250);
}
