// Vulnerable TypeScript JWT configuration fixtures (Phase 1 tests).

import jwt from "jsonwebtoken";

const HARDCODED_JWT_SECRET = "example-weak-secret-for-testing";

export function issueUnsignedJwt(payload: Record<string, unknown>): string {
  // Broken: JWT signed with algorithm "none".
  return jwt.sign(payload, "", { algorithm: "none" });
}

export function parseAuthTokenUnverified(token: string): unknown {
  // Broken: jwt.decode does not verify the token signature.
  return jwt.decode(token);
}

export function verifyJwtMissingAlgorithms(token: string, publicKey: string): unknown {
  // Broken: jwt.verify called without an explicit algorithms allowlist.
  return jwt.verify(token, publicKey);
}

export function issueJwtHardcodedSecret(payload: Record<string, unknown>): string {
  // Broken: Hardcoded weak signing secret literal.
  return jwt.sign(payload, "example-weak-secret-for-testing", { algorithm: "HS256" });
}

export function verifyJwtWithConstantSecret(token: string): unknown {
  // Broken: Hardcoded module-level weak secret passed to jwt.verify.
  return jwt.verify(token, HARDCODED_JWT_SECRET, { algorithms: ["HS256"] });
}
