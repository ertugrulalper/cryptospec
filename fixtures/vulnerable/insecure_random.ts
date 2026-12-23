// Vulnerable TypeScript insecure PRNG fixtures (Phase 1 tests).

export function generateSessionToken(): string {
  // Broken: Predictable Math.random() used for session token.
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}

export function generateOtpCode(): string {
  // Broken: Predictable Math.random() used for one-time password.
  const code = Math.floor(100000 + Math.random() * 900000);
  return String(code);
}

export function generateApiKey(length = 32): string {
  // Broken: Predictable Math.random() used to build an API key.
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  let key = "";
  for (let i = 0; i < length; i++) {
    key += chars.charAt(Math.floor(Math.random() * chars.length));
  }
  return key;
}

export function createPasswordResetId(): string {
  // Broken: Predictable Math.random() used for password reset identifier.
  return `reset_${Math.random().toString(16).slice(2)}`;
}
