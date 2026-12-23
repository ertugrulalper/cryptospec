# AGENTS.md — CryptoSpec Engineering & Security Rules

You are working on **CryptoSpec**, an AI-native cryptography auditing CLI, CycloneDX CBOM generator, and MCP server. Always read `PRD.md` before starting any new phase or major feature.

## 1. Core Workflow & Execution Rules
- **Package Management:** Always use `uv` (`uv add`, `uv run pytest`, `uv run ruff check`). Never use raw `pip` or system Python directly.
- **Phased Execution:** Implement strictly one phase from `PRD.md` at a time. After completing a phase, summarize changes, test results, and stop for user review before starting the next phase.
- **Verification Before Completion:** Never declare a task complete until both `uv run ruff check .` and `uv run pytest` pass with zero errors.

## 2. Python & Code Quality Standards
- **Python Version:** Target Python 3.11+. Use modern type syntax (`str | None`, `list[str]`, `dict[str, Any]`).
- **Strict Typing:** All public functions, methods, and Pydantic models must have complete type annotations.
- **Data Validation:** Use Pydantic v2 (`BaseModel`) for all findings, reports, and CBOM schemas.
- **Modularity:** Keep analyzers decoupled from CLI and reporters. An analyzer must never print directly to stdout; it must return structured model instances.
- **Error Handling:** Handle unreadable files, syntax errors in scanned target repos, or unreachable URLs gracefully without crashing the entire scan.

## 3. Cryptography & Security Accuracy Rules
- **AST-First Analysis:** Do not use naive regex matching for source code vulnerability detection when AST (`ast` for Python, `tree-sitter` for JS/TS) can accurately inspect function calls, arguments, and imports.
- **Zero False-Positive Discipline:** Do not flag safe usages (e.g., `hashlib.sha256()` used for file checksums or content hashing should not be blindly flagged as broken password hashing unless password/auth context or weak primitive like MD5/SHA-1 is involved; differentiate `BROKEN` vs `INFO`/`SAFE` carefully).
- **Strictly Passive Network Behavior:** `scan-web` must remain 100% passive (standard TLS handshake + standard GET/HEAD request). Never send fuzzing payloads, exploit attempts, or brute-force requests.
- **No Secrets in Fixtures or Tests:** Use obviously synthetic dummy values (e.g., `"example-weak-secret-for-testing"`) in `fixtures/vulnerable/`. Never include real keys, tokens, or credentials.
- **Accurate Modern Recommendations:** Always align remediations with current OWASP and NIST guidance (e.g., `Argon2id` for passwords, `AES-256-GCM` or `ChaCha20-Poly1305` for symmetric encryption, `secrets` / `crypto.randomBytes` for CSPRNG, `hmac.compare_digest` / `crypto.timingSafeEqual` for constant-time comparison).

## 4. Testing Mandate
- Every new static detection rule MUST include:
  1. At least one vulnerable case in `fixtures/vulnerable/` proving the rule triggers (True Positive).
  2. At least one compliant case in `fixtures/safe/` proving the rule does NOT trigger (True Negative).
  3. Unit tests in `tests/` asserting `rule_id`, `severity`, `pqc_status`, and line number accuracy.
- Network-dependent tests (`scan-web`) must mock TLS/HTTP responses in unit tests so `pytest` runs deterministically offline.

## 5. MCP Server Design Rules
- Keep MCP tool descriptions concise and clear so they do not bloat the host client's token budget.
- Never write logs or `rich` console output to `stdout` when running in `mcp` stdio mode (use `stderr` for logging if needed) to avoid corrupting JSON-RPC messages.
