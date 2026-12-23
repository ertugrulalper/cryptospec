// Compliant TypeScript constant-time comparison fixtures (zero-FP tests).

import crypto from "node:crypto";

export function verifyWebhookSignature(
  secret: string,
  payload: string,
  receivedSignature: string,
): boolean {
  // Safe: Constant-time comparison with crypto.timingSafeEqual.
  const expected = Buffer.from(
    crypto.createHmac("sha256", secret).update(payload).digest("hex"),
    "utf8",
  );
  const received = Buffer.from(receivedSignature, "utf8");
  if (expected.length !== received.length) {
    return false;
  }
  return crypto.timingSafeEqual(expected, received);
}

export function isAdminAccount(userRole: string, status: string): boolean {
  // Safe: Non-secret equality comparisons.
  return userRole === "admin" && status !== "suspended";
}
