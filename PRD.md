# PRD: CryptoSpec

## 1. Overview
**CryptoSpec** is an AI-native cryptography auditing CLI, lightweight **CycloneDX CBOM** (Cryptography Bill of Materials) generator, and **MCP (Model Context Protocol) server** built for web developers and AI-assisted coding workflows.

Modern AI coding tools frequently generate functional code containing silent cryptographic flaws (e.g., `MD5`/`SHA-1` password hashing, `AES-ECB`, static IVs, `Math.random()` tokens, insecure JWT verification, or timing-attack-prone comparisons). CryptoSpec detects these issues statically in source code and passively on live web endpoints, explains *why* they are weak in plain language, provides drop-in modern remediations (including AI fix prompts), and outputs a lightweight CycloneDX CBOM with Post-Quantum Cryptography (PQC) readiness tags.

## 2. Target Audience
- Web developers building applications in Python and JavaScript/TypeScript.
- Developers using AI coding agents (Google Antigravity, Cursor, Claude Code) who want an automated cryptographic guardrail via MCP.
- Security engineers needing a fast, lightweight CBOM & PQC readiness snapshot without heavy enterprise tooling.

## 3. Tech Stack & Architecture
- **Language:** Python 3.11+
- **Package Manager:** `uv` (`pyproject.toml` using `src/` layout)
- **CLI & Output:** `typer`, `rich`
- **Data Modeling:** `pydantic` (v2)
- **Static Analysis:** Python stdlib `ast` (for `.py`) and `tree-sitter` + `tree-sitter-javascript` / `tree-sitter-typescript` (for `.js`, `.jsx`, `.ts`, `.tsx`)
- **Web / TLS / Token Analysis:** Python `ssl`, `cryptography`, `PyJWT`, `httpx`
- **MCP Integration:** Official Python `mcp` SDK (`FastMCP`, stdio transport)
- **Testing & Quality:** `pytest`, `ruff`, `mypy`

### Target Directory Layout

    cryptospec/
    ├── AGENTS.md
    ├── PRD.md
    ├── pyproject.toml
    ├── README.md
    ├── src/
    │   └── cryptospec/
    │       ├── __init__.py
    │       ├── cli.py                 # Typer CLI entrypoints
    │       ├── models.py              # Pydantic models (CryptoFinding, CBOMAsset, ScanReport)
    │       ├── analyzers/
    │       │   ├── __init__.py
    │       │   ├── base.py            # Shared analyzer interfaces & rule registry
    │       │   ├── python_ast.py      # Python AST cryptography rules
    │       │   ├── js_ts_ast.py       # Tree-sitter JS/TS cryptography rules
    │       │   ├── web_tls.py         # Passive TLS/certificate/header analyzer
    │       │   └── token_entropy.py   # JWT & session/API token entropy analyzer
    │       ├── reporters/
    │       │   ├── __init__.py
    │       │   ├── terminal.py        # Rich tables & readable developer reports
    │       │   ├── cbom.py            # Lightweight CycloneDX v1.6 CBOM JSON exporter
    │       │   └── fix_prompt.py      # Structured AI fix prompt generator
    │       └── mcp_server.py          # FastMCP server exposing CryptoSpec tools
    ├── fixtures/
    │   ├── vulnerable/                # Intentional cryptographic flaws (Py & JS/TS)
    │   └── safe/                      # Modern, compliant implementations (zero FP tests)
    └── tests/
        ├── test_python_ast.py
        ├── test_js_ts_ast.py
        ├── test_web_tls.py
        ├── test_token_entropy.py
        ├── test_cbom.py
        └── test_mcp_server.py

## 4. Core Data Model (`CryptoFinding`)
Every analyzer must normalize findings into a unified Pydantic model containing:
- `rule_id`: Unique identifier (e.g., `CS-PY-001`, `CS-JS-002`, `CS-TLS-001`)
- `title`: Short human-readable title
- `severity`: `CRITICAL | HIGH | MEDIUM | LOW | INFO`
- `pqc_status`: `BROKEN | QUANTUM_VULNERABLE | SAFE`
- `cwe_id`: Relevant CWE (e.g., `CWE-327`, `CWE-328`, `CWE-330`, `CWE-347`)
- `algorithm`: Detected primitive/algorithm (e.g., `AES-ECB`, `MD5`, `RSA-2048`, `Math.random`)
- `location`: File path, start/end line, code snippet (or target URL/header for web scans)
- `why_weak`: Concise, developer-friendly explanation of the cryptographic risk
- `remediation`: Concrete modern alternative (e.g., `Argon2id`, `AES-256-GCM`, `crypto.timingSafeEqual`)
- `ai_fix_prompt`: Ready-to-paste prompt instruction for an AI coding assistant to safely patch the issue

## 5. Phased MVP Scope

### Phase 0: Project Scaffolding & Fixtures
- Initialize `uv` project with `src/cryptospec` layout and dependencies.
- Build comprehensive `fixtures/vulnerable/` and `fixtures/safe/` test files for both Python and JS/TS.
- Wire up basic CLI skeleton (`cryptospec --version`) and verify `pytest` + `ruff`.

### Phase 1: Static Code Cryptography Scanner (`cryptospec scan-code <path>`)
Detect cryptographic weaknesses using AST parsing (no naive regex-only scanning):
1. **Weak Hashing & Password Storage:** `MD5`, `SHA-1`, unsalted `SHA-256` used for passwords, low-iteration `PBKDF2` (< 600,000 for SHA-256).
2. **Broken Symmetric Ciphers & Modes:** `DES`, `3DES`, `RC4`, `Blowfish`, `AES` in `ECB` mode, hardcoded/static IVs or nonces.
3. **Insecure Randomness (PRNG):** Python `random.*` and JS/TS `Math.random()` used for tokens, keys, passwords, or IDs.
4. **JWT Misconfigurations:** `alg: none`, `verify_signature=False`, missing explicit `algorithms=[...]` whitelist, weak hardcoded signing secrets.
5. **Timing Attack Vulnerabilities:** Direct `==` / `===` comparisons on HMACs, signatures, API keys, or tokens instead of constant-time comparison (`hmac.compare_digest`, `crypto.timingSafeEqual`).
6. **Asymmetric & PQC Tracking:** Flag weak key sizes (`RSA < 2048`, `DSA`) as `BROKEN`, and catalog standard `RSA-2048+` / `ECDSA` / `ECDH` as `QUANTUM_VULNERABLE` for CBOM visibility (with NIST ML-KEM / ML-DSA migration notes).

### Phase 2: Passive Web TLS & Token Analyzer
- `cryptospec scan-web <url>`:
  - Passively inspect negotiated TLS version (flag TLS 1.0/1.1), cipher suite strength, Perfect Forward Secrecy (PFS), certificate signature algorithm, key size, and expiration.
  - Passively inspect security-relevant HTTP headers (`Strict-Transport-Security`) and `Set-Cookie` flags (`Secure`, `HttpOnly`, `SameSite`).
- `cryptospec scan-token <token>`:
  - Detect and decode JWTs (without bruteforcing) to flag `alg: none`, weak algorithms, missing `exp`, or sensitive payload fields.
  - Calculate Shannon entropy (bits per character & total entropy bits) and detect predictable structures (UUIDv1, raw timestamps, sequential/low-entropy tokens).

### Phase 3: Lightweight CycloneDX CBOM & AI Fix Prompts
- Support `--format terminal | json | cbom | prompt` and `--output <file>`.
- Generate valid lightweight **CycloneDX v1.6 JSON** with cryptographic components (`type: "cryptographic-asset"` and `cryptoProperties`) plus summary counts of `BROKEN`, `QUANTUM_VULNERABLE`, and `SAFE` assets.
- Generate clean Markdown AI fix prompts (`--format prompt`) grouped by file so developers can patch issues immediately.

### Phase 4: MCP Server (`cryptospec mcp`)
- Expose 4 tools over stdio using `FastMCP`:
  - `audit_code_crypto(path: str)`
  - `audit_web_tls(url: str)`
  - `audit_token(token: str)`
  - `generate_cbom(path: str)`
- Return concise, structured JSON suitable for LLM consumption without flooding the context window.

## 6. Explicit Out-of-Scope (for MVP)
- Active exploitation, brute-forcing JWT secrets, or intrusive DAST payloads.
- Languages other than Python and JavaScript/TypeScript.
- Full enterprise SAST/taint-tracking engines across inter-procedural call graphs.
- Heavy web dashboards or database persistence.
