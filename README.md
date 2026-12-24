# CryptoSpec

Cryptography auditing CLI, CycloneDX v1.6 CBOM generator, and MCP server for Python, JavaScript/TypeScript, TLS endpoints, and tokens.

[![CI](https://github.com/ertugrulalper/cryptospec/actions/workflows/ci.yml/badge.svg)](https://github.com/ertugrulalper/cryptospec/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![CycloneDX 1.6 CBOM](https://img.shields.io/badge/CycloneDX-1.6%20CBOM-informational.svg)](https://cyclonedx.org/capabilities/cbom/)

## Why CryptoSpec

Application code and AI-generated patches routinely ship working implementations with cryptographic defects: MD5 or SHA-1 password hashing, AES-ECB, static IVs or nonces, `Math.random()` or `random.*` tokens, unchecked JWT algorithms, and non-constant-time secret comparisons.

CryptoSpec addresses four practical gaps in one local tool:

- **Static source checks:** AST-based detection for Python and JS/TS without regex noise on safe usages (for example, SHA-256 checksums are not flagged as broken password hashes).
- **Passive runtime visibility:** Standard TLS handshake, X.509 certificate, HSTS, cookie, and JWT/opaque token inspection without intrusive active scanning.
- **Post-Quantum Cryptography (PQC) tracking:** Classifies discovered primitives under NIST IR 8547 guidance (`BROKEN`, `QUANTUM_VULNERABLE`, `SAFE`) and exports CycloneDX v1.6 CBOM JSON.
- **AI coding-agent guardrails:** Exposes read-only auditing tools over MCP (`stdio`) so coding agents can check cryptographic code and endpoints before changes are merged.

## Capabilities

### Scan Modes

1. **`scan-code`**: Parses Python via stdlib `ast` and JS/TS/JSX/TSX via `tree-sitter`. Detects weak hashes and password KDFs, legacy ciphers and unsafe modes, hardcoded or static IVs/nonces, non-cryptographic PRNGs in security contexts, JWT misconfigurations, timing-unsafe comparisons, weak asymmetric keys, and inventories modern algorithms for CBOM output.
2. **`scan-web`**: Passively audits an `http://` or `https://` target for TLS protocol version, cipher suite and Perfect Forward Secrecy (PFS), certificate verification, key type/size, signature algorithm, expiration, `Strict-Transport-Security`, and `Set-Cookie` security flags (`Secure`, `HttpOnly`, `SameSite`).
3. **`scan-token`**: Passively inspects JWTs, JWEs, and opaque tokens for `alg: none`, weak algorithms, missing or overly long `exp` claims, sensitive claim names, predictable structures (such as UUIDv1 or timestamps), and Shannon/effective entropy.

### Output Formats

- **`terminal`** (default): Rich-formatted summary tables with severity, PQC status, CWE ID, explanation, and concrete remediation.
- **`cbom`**: CycloneDX v1.6 JSON Cryptography Bill of Materials containing `cryptographic-asset` components, `cryptoProperties`, vulnerabilities, and PQC status counts.
- **`prompt`**: Prioritized Markdown remediation prompt grouped by file or target for pasting into an AI coding assistant.
- **`json`**: Structured `ScanReport` JSON for CI pipelines and downstream tooling.

### MCP Tools

When running `cryptospec mcp`, five read-only tools are exposed over `stdio`:

- `audit_code_snippet(code, language)`: Audit an in-memory Python or JS/TS snippet (up to 256 KiB).
- `audit_path(path, max_findings=100)`: Statically audit a file or directory inside the configured workspace root.
- `audit_web_tls(url, timeout=10.0)`: Passively audit a web endpoint's TLS, certificate, HSTS, and cookies.
- `audit_token(token)`: Passively inspect a JWT, JWE, or opaque token without echoing raw token material.
- `generate_cbom(path)`: Scan a local file or directory and return a CycloneDX v1.6 CBOM JSON string.

## Installation

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/).

### Quickstart with `uv`

Install the `cryptospec` CLI directly from GitHub:

```bash
uv tool install git+https://github.com/ertugrulalper/cryptospec.git
cryptospec --version
```

### Local Editable Development Install

```bash
git clone https://github.com/ertugrulalper/cryptospec.git
cd cryptospec
uv sync
uv run cryptospec --version
```

## CLI Usage

### Static Code Scan

```bash
cryptospec scan-code ./src
```

### Passive Web TLS & Header Audit

```bash
cryptospec scan-web https://example.com
```

### Passive Token Audit (via `stdin` to avoid shell history)

```bash
printf '%s' "$TOKEN" | cryptospec scan-token --stdin
```

### CycloneDX v1.6 CBOM Export

```bash
cryptospec scan-code ./src --format cbom --output cbom.json
```

### AI Fix Prompt Export

```bash
cryptospec scan-code ./src --format prompt --output fix-prompt.md
```

### Structured JSON Output

```bash
cryptospec scan-code ./src --format json --output report.json
```

### CI Exit Codes

- `0`: Scan completed with no actionable findings (`LOW` and `INFO` findings do not fail CI).
- `1`: One or more `CRITICAL`, `HIGH`, or `MEDIUM` findings were detected.
- `2`: Invalid CLI arguments, unreadable input, or unsafe/invalid output file path.

Use `--no-fail` in reporting-only CI jobs to always exit `0` when findings are present:

```bash
cryptospec scan-code ./src --format cbom --output cbom.json --no-fail
```

## MCP Server Integration

Start the stdio MCP server scoped to a repository root:

```bash
cryptospec mcp --root /path/to/repo
```

Example client configuration for Cursor, Claude Desktop, or Antigravity:

```json
{
  "mcpServers": {
    "cryptospec": {
      "command": "cryptospec",
      "args": ["mcp", "--root", "/path/to/repo"]
    }
  }
}
```

If running from a local checkout without installing globally, point `command` to `uv` with `args: ["run", "--directory", "/path/to/cryptospec", "cryptospec", "mcp", "--root", "/path/to/repo"]`.

Safe defaults enforced by the MCP server:

- **Workspace boundary:** `--root` defaults to the current working directory. `audit_path` and `generate_cbom` reject paths or symlinks resolving outside that boundary (pass `--root /` only if full filesystem access is intentionally required).
- **SSRF protection:** `audit_web_tls` blocks loopback, private, link-local, and cloud metadata IP addresses by default. Pass `--allow-private-ips` only when scanning local or internal services intentionally.
- **Clean stdio transport:** No logs or rich output are written to `stdout` in MCP mode.

## Security & Privacy Design

- **Zero code execution:** Static scanning parses source files with Python `ast` and `tree-sitter` only. Target code is never imported, evaluated, or executed.
- **100% passive web probing:** `scan-web` and `audit_web_tls` perform standard TLS handshakes and passive HTTP GET/HEAD requests with no fuzzing, exploit payloads, or brute-forcing.
- **SSRF checks and IP pinning:** When private IPs are blocked, hostnames are resolved and validated against non-global IPv4/IPv6 ranges (including IPv4-mapped, 6to4, and Teredo addresses) across redirects, and connections pin the validated IP while preserving SNI and `Host` headers to mitigate DNS rebinding.
- **Secret and token redaction:** Raw tokens, URL credentials, query strings, and sensitive JWT claim values are masked or stripped across all report formats and MCP responses. Use `--stdin` with `scan-token` to avoid recording tokens in shell history.
- **Indirect prompt-injection sanitization:** Untrusted text from scanned file paths, code snippets, certificate subjects, HTTP headers, and claim names is stripped of control characters, length-bounded, Markdown-escaped where applicable, and accompanied by an untrusted-data notice in `prompt` and MCP outputs.
- **Safe file output:** `--output` refuses to overwrite symlinks or non-regular files and writes new files with mode `0600`.

## Development & Testing

Run linting, strict static type checking, and the test suite with warnings treated as errors:

```bash
uv run ruff check .
uv run mypy src tests
uv run pytest -W error
```

## License

MIT. See [LICENSE](LICENSE).
