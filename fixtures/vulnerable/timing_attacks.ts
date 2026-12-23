// Vulnerable TypeScript timing-attack comparison fixtures (Phase 1 tests).

import crypto from "node:crypto";

export function verifyWebhookSignature(
  secret: string,
  payload: string,
  receivedSignature: string,
): boolean {
  // Vulnerable: Direct === comparison on HMAC signature.
  const expectedSignature = crypto
    .createHmac("sha256", secret)
    .update(payload)
    .digest("hex");
  return expectedSignature === receivedSignature;
}

export function verifyApiKey(providedApiKey: string, storedApiKey: string): boolean {
  // Vulnerable: Direct !== comparison on API keys.
  if (providedApiKey !== storedApiKey) {
    return false;
  }
  return true;
}

export function verifyCsrfToken(requestToken: string, expectedToken: string): boolean {
  // Vulnerable: Direct === comparison on CSRF tokens.
  return requestToken === expectedToken;
}

export function verifyHmacLooseEquality(computedHmac: string, providedHmac: string): boolean {
  // Vulnerable: Direct == comparison on HMAC values.
  return computedHmac == providedHmac;
}
