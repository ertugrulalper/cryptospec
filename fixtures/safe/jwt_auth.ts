// Compliant TypeScript JWT authentication fixtures (zero-FP tests).

import jwt from "jsonwebtoken";

export function issueAccessToken(payload: Record<string, unknown>): string {
  // Safe: Signing secret loaded from environment with explicit HS256 algorithm.
  const signingKey = process.env.JWT_SIGNING_KEY;
  if (!signingKey) {
    throw new Error("JWT_SIGNING_KEY is required");
  }
  return jwt.sign(payload, signingKey, { algorithm: "HS256", expiresIn: "15m" });
}

export function verifyAccessToken(token: string): string | jwt.JwtPayload {
  // Safe: Signature verified with explicit algorithms allowlist and env secret.
  const signingKey = process.env.JWT_SIGNING_KEY;
  if (!signingKey) {
    throw new Error("JWT_SIGNING_KEY is required");
  }
  return jwt.verify(token, signingKey, { algorithms: ["HS256"] });
}
