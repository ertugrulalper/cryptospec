"""Comprehensive offline unit tests for the CryptoSpec MCP server and security boundaries."""

from __future__ import annotations

import asyncio
import base64
import json
import socket
import ssl
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from mcp.types import CallToolResult

from cryptospec.analyzers.token_entropy import MAX_TOKEN_LENGTH
from cryptospec.mcp_server import (
    MAX_MAX_FINDINGS,
    MAX_SNIPPET_BYTES,
    MAX_WEB_TIMEOUT,
    MIN_MAX_FINDINGS,
    MIN_WEB_TIMEOUT,
    SECURITY_NOTICE,
    CryptoSpecMCPTools,
    create_mcp_server,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXED_NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


def _b64url(data: dict[str, Any]) -> str:
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _generate_ec_cert_der() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "public.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(FIXED_NOW - timedelta(days=30))
        .not_valid_after(FIXED_NOW + timedelta(days=180))
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


class _FakeRawSocket:
    def __enter__(self) -> _FakeRawSocket:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _FakeSSLSocket:
    def __init__(self, cert_der: bytes) -> None:
        self._cert_der = cert_der

    def __enter__(self) -> _FakeSSLSocket:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def version(self) -> str:
        return "TLSv1.3"

    def cipher(self) -> tuple[str, str, int]:
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def getpeercert(self, binary_form: bool = False) -> bytes:
        assert binary_form is True
        return self._cert_der


class _FakeSSLContext:
    def __init__(self, cert_der: bytes) -> None:
        self.check_hostname = True
        self.verify_mode = ssl.CERT_REQUIRED
        self._cert_der = cert_der

    def wrap_socket(self, sock: object, server_hostname: str | None = None) -> _FakeSSLSocket:
        _ = (sock, server_hostname)
        return _FakeSSLSocket(self._cert_der)


class _FakeHTTPXClient:
    def __init__(
        self,
        handler: Callable[[str], httpx.Response],
        captured_urls: list[str],
        captured_headers: list[dict[str, str] | None] | None = None,
        captured_extensions: list[dict[str, Any] | None] | None = None,
    ) -> None:
        self._handler = handler
        self._captured_urls = captured_urls
        self._captured_headers = captured_headers
        self._captured_extensions = captured_extensions

    def __enter__(self) -> _FakeHTTPXClient:
        return self

    def __exit__(self, *args: object) -> None:
        return None

    @contextmanager
    def stream(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        extensions: dict[str, Any] | None = None,
    ) -> Iterator[httpx.Response]:
        assert method == "GET"
        self._captured_urls.append(url)
        if self._captured_headers is not None:
            self._captured_headers.append(headers)
        if self._captured_extensions is not None:
            self._captured_extensions.append(extensions)
        yield self._handler(url)


def _addrinfo_for(ips: list[str], port: int = 443) -> list[tuple[Any, ...]]:
    results: list[tuple[Any, ...]] = []
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sockaddr = (ip, port, 0, 0) if family == socket.AF_INET6 else (ip, port)
        results.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
    return results


# ------------------------------------------------------------------
# MCPServer Registration & Metadata
# ------------------------------------------------------------------
def test_mcp_server_registers_all_five_tools_with_metadata() -> None:
    server = create_mcp_server()
    tools = asyncio.run(server.list_tools())
    by_name = {t.name: t for t in tools}

    expected = {
        "audit_code_snippet",
        "audit_path",
        "audit_web_tls",
        "audit_token",
        "generate_cbom",
    }
    assert set(by_name.keys()) == expected

    for name, tool in by_name.items():
        assert tool.description
        assert len(tool.description) < 400
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False
        if name == "audit_web_tls":
            assert tool.annotations.open_world_hint is True
        else:
            assert tool.annotations.open_world_hint is False

    # Invoke a tool through the MCPServer dispatch pipeline
    sample_py = (
        "import hashlib\n"
        "def h(password):\n"
        "    return hashlib.md5(password).hexdigest()\n"
    )
    call_result = asyncio.run(
        server.call_tool(
            "audit_code_snippet",
            {"code": sample_py, "language": "python"},
        )
    )
    assert isinstance(call_result, CallToolResult)
    assert call_result.is_error is False
    assert call_result.structured_content is not None
    assert call_result.structured_content["status"] == "ok"
    assert call_result.structured_content["total_findings"] >= 1


# ------------------------------------------------------------------
# Tool 1: audit_code_snippet
# ------------------------------------------------------------------
def test_audit_code_snippet_vulnerable_and_safe_python_and_js_ts() -> None:
    tools = CryptoSpecMCPTools()

    py_vuln = tools.audit_code_snippet(
        code=(
            "import hashlib\n"
            "def hash_password(password: bytes) -> str:\n"
            "    return hashlib.md5(password).hexdigest()\n"
        ),
        language="python",
    )
    assert py_vuln["status"] == "ok"
    assert py_vuln["files_scanned"] == 1
    assert py_vuln["has_actionable_findings"] is True
    assert py_vuln["security_notice"] == SECURITY_NOTICE
    assert py_vuln["severity_counts"]["CRITICAL"] >= 1
    assert py_vuln["pqc_counts"]["BROKEN"] >= 1
    md5_finding = next(f for f in py_vuln["findings"] if f["rule_id"] == "CS-PY-001")
    assert md5_finding["severity"] == "CRITICAL"
    assert md5_finding["pqc_status"] == "BROKEN"
    assert md5_finding["location"]["start_line"] == 3

    ts_vuln = tools.audit_code_snippet(
        code=(
            "import crypto from 'crypto';\n"
            "export function enc(key: Buffer, data: string): string {\n"
            "  const c = crypto.createCipheriv('aes-128-ecb', key, null);\n"
            "  return c.update(data, 'utf8', 'hex') + c.final('hex');\n"
            "}\n"
        ),
        language="ts",
    )
    assert ts_vuln["status"] == "ok"
    assert ts_vuln["has_actionable_findings"] is True
    ecb_finding = next(f for f in ts_vuln["findings"] if f["rule_id"] == "CS-JS-005")
    assert ecb_finding["severity"] == "HIGH"
    assert ecb_finding["pqc_status"] == "BROKEN"
    assert ecb_finding["location"]["start_line"] == 3

    py_safe = tools.audit_code_snippet(
        code=(
            "import hashlib, secrets\n"
            "def checksum(data: bytes) -> str:\n"
            "    return hashlib.sha256(data).hexdigest()\n"
            "def make_token() -> str:\n"
            "    return secrets.token_urlsafe(32)\n"
        ),
        language="py",
    )
    assert py_safe["status"] == "ok"
    assert py_safe["total_findings"] == 0
    assert py_safe["has_actionable_findings"] is False
    assert py_safe["total_safe_assets"] >= 1
    assert len(py_safe["safe_assets_summary"]) >= 1

    js_safe = tools.audit_code_snippet(
        code=(
            "const crypto = require('crypto');\n"
            "const token = crypto.randomBytes(32).toString('hex');\n"
        ),
        language="javascript",
    )
    assert js_safe["status"] == "ok"
    assert js_safe["total_findings"] == 0
    assert js_safe["has_actionable_findings"] is False


def test_audit_code_snippet_rejects_unsupported_language_and_oversized_input() -> None:
    tools = CryptoSpecMCPTools()

    bad_lang = tools.audit_code_snippet(code="fn main() {}", language="rust")
    assert bad_lang["status"] == "error"
    assert bad_lang["findings"] == []
    assert any("Unsupported language" in err for err in bad_lang["errors"])
    assert bad_lang["security_notice"] == SECURITY_NOTICE

    oversized = "x = 1\n" * ((MAX_SNIPPET_BYTES // 6) + 10)
    assert len(oversized.encode("utf-8")) > MAX_SNIPPET_BYTES
    too_big = tools.audit_code_snippet(code=oversized, language="python")
    assert too_big["status"] == "error"
    assert too_big["findings"] == []
    assert any("exceeds maximum limit" in err for err in too_big["errors"])


# ------------------------------------------------------------------
# Tools 2 & 5: audit_path & generate_cbom Workspace Boundaries & Caps
# ------------------------------------------------------------------
def test_audit_path_and_cbom_respect_allowed_root_and_block_traversal(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()

    inside_file = workspace / "app.py"
    inside_file.write_text(
        "import hashlib\ndef f(password):\n    return hashlib.md5(password).hexdigest()\n",
        encoding="utf-8",
    )
    outside_file = outside / "secret.py"
    outside_file.write_text(
        "import hashlib\ndef f(password):\n    return hashlib.md5(password).hexdigest()\n",
        encoding="utf-8",
    )

    escape_symlink = workspace / "escape.py"
    escape_symlink.symlink_to(outside_file)
    broken_escape = workspace / "broken_escape.py"
    broken_escape.symlink_to(outside / "nonexistent.py")

    tools = CryptoSpecMCPTools(allowed_root=workspace)

    # Valid relative & absolute paths inside allowed_root succeed
    rel_res = tools.audit_path("app.py")
    assert rel_res["status"] == "ok"
    assert rel_res["total_findings"] >= 1

    abs_res = tools.audit_path(str(inside_file))
    assert abs_res["status"] == "ok"
    assert abs_res["total_findings"] >= 1

    # Valid CBOM inside allowed_root returns CycloneDX v1.6 JSON
    cbom_str = tools.generate_cbom("app.py")
    cbom = json.loads(cbom_str)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) >= 1

    # Path traversal, absolute path outside root, symlinks escaping root, NUL bytes -> blocked
    traversal_inputs = [
        "../outside/secret.py",
        "../../etc/passwd",
        str(outside_file),
        str(escape_symlink),
        "escape.py",
        "broken_escape.py",
        "app.py\x00.txt",
    ]
    for bad_path in traversal_inputs:
        audit_res = tools.audit_path(bad_path)
        assert audit_res["status"] == "error", f"Expected error for {bad_path!r}"
        assert audit_res.get("blocked") is True, f"Expected blocked=True for {bad_path!r}"
        assert audit_res["findings"] == []

        cbom_err = json.loads(tools.generate_cbom(bad_path))
        assert cbom_err["status"] == "error", f"Expected CBOM error for {bad_path!r}"
        assert cbom_err.get("blocked") is True, f"Expected CBOM blocked=True for {bad_path!r}"


def test_audit_path_max_findings_truncation_and_clamping() -> None:
    tools = CryptoSpecMCPTools(allowed_root=REPO_ROOT / "fixtures")
    full_res = tools.audit_path("vulnerable", max_findings=500)
    assert full_res["status"] == "ok"
    assert full_res["total_findings"] > 5
    assert full_res["truncated"] is False
    assert full_res["truncated_count"] == 0

    capped_res = tools.audit_path("vulnerable", max_findings=3)
    assert capped_res["status"] == "ok"
    assert capped_res["total_findings"] == full_res["total_findings"]
    assert capped_res["returned_findings"] == 3
    assert len(capped_res["findings"]) == 3
    assert capped_res["truncated"] is True
    assert capped_res["truncated_count"] == full_res["total_findings"] - 3
    # Highest-severity findings are preserved first
    assert capped_res["findings"][0]["severity"] == "CRITICAL"
    # Severity counts still reflect ALL findings before truncation
    assert sum(capped_res["severity_counts"].values()) == full_res["total_findings"]

    # Out-of-bounds max_findings are safely clamped to 1..500
    low_clamped = tools.audit_path("vulnerable", max_findings=-50)
    assert low_clamped["returned_findings"] == MIN_MAX_FINDINGS

    high_clamped = tools.audit_path("vulnerable", max_findings=999_999)
    assert high_clamped["returned_findings"] <= MAX_MAX_FINDINGS


# ------------------------------------------------------------------
# Tool 3: audit_web_tls SSRF Protection & Timeout Clamping
# ------------------------------------------------------------------
@pytest.mark.parametrize(
    "blocked_url",
    [
        "https://127.0.0.1/",
        "http://127.0.0.1:8080/admin",
        "https://localhost/",
        "https://api.localhost/",
        "http://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/",
        "https://172.16.0.5/",
        "https://192.168.1.1/",
        "https://[::1]/",
        "https://[fe80::1]/",
        "https://[fc00::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:169.254.169.254]/",
        "https://0.0.0.0/",
        "https://224.0.0.1/",
        "https://100.64.0.1/",
    ],
)
def test_audit_web_tls_blocks_ssrf_targets_without_connecting(blocked_url: str) -> None:
    tools = CryptoSpecMCPTools(allow_private_ips=False)

    with (
        patch(
            "cryptospec.analyzers.web_tls.socket.create_connection",
            side_effect=AssertionError("Must never open a socket to blocked SSRF targets"),
        ),
        patch(
            "cryptospec.analyzers.web_tls.httpx.Client",
            side_effect=AssertionError("Must never open an HTTP client to blocked SSRF targets"),
        ),
    ):
        result = tools.audit_web_tls(blocked_url)

    assert result["status"] == "error"
    assert result.get("blocked") is True
    assert result["findings"] == []
    assert any("disallowed when private ips are blocked" in e.lower() for e in result["errors"])


@pytest.mark.parametrize(
    "resolved_ips",
    [
        ["127.0.0.1"],
        ["10.0.0.5"],
        ["169.254.169.254"],
        ["::1"],
        ["93.184.216.34", "192.168.1.10"],  # mixed public + private must still block
    ],
)
def test_audit_web_tls_blocks_dns_resolving_to_private_ips(resolved_ips: list[str]) -> None:
    tools = CryptoSpecMCPTools(allow_private_ips=False)

    with (
        patch(
            "cryptospec.analyzers.web_tls.socket.getaddrinfo",
            return_value=_addrinfo_for(resolved_ips),
        ),
        patch(
            "cryptospec.analyzers.web_tls.socket.create_connection",
            side_effect=AssertionError("Must never connect when DNS resolves to private IP"),
        ),
        patch(
            "cryptospec.analyzers.web_tls.httpx.Client",
            side_effect=AssertionError("Must never connect HTTP when DNS resolves to private IP"),
        ),
    ):
        result = tools.audit_web_tls("https://evil-internal.test/")

    assert result["status"] == "error"
    assert result.get("blocked") is True
    assert result["findings"] == []


def test_audit_web_tls_blocks_redirect_target_resolving_to_private_ip() -> None:
    tools = CryptoSpecMCPTools(allow_private_ips=False)
    cert_der = _generate_ec_cert_der()
    requested_urls: list[str] = []

    def _dns_side_effect(host: str, port: int, **kwargs: Any) -> list[tuple[Any, ...]]:
        _ = kwargs
        if host == "public.test":
            return _addrinfo_for(["93.184.216.34"], port)
        if host == "metadata.internal":
            return _addrinfo_for(["169.254.169.254"], port)
        raise AssertionError(f"Unexpected DNS lookup: {host}")

    def _http_handler(url: str) -> httpx.Response:
        return httpx.Response(
            302,
            headers={
                "Location": "https://metadata.internal/latest/meta-data",
                "Strict-Transport-Security": "max-age=31536000",
            },
            request=httpx.Request("GET", url),
        )

    with (
        patch("cryptospec.analyzers.web_tls.socket.getaddrinfo", side_effect=_dns_side_effect),
        patch(
            "cryptospec.analyzers.web_tls.socket.create_connection",
            return_value=_FakeRawSocket(),
        ),
        patch(
            "cryptospec.analyzers.web_tls._build_verified_ssl_context",
            return_value=_FakeSSLContext(cert_der),
        ),
        patch(
            "cryptospec.analyzers.web_tls.httpx.Client",
            return_value=_FakeHTTPXClient(_http_handler, requested_urls),
        ),
    ):
        result = tools.audit_web_tls("https://public.test/")

    # Only the initial public IP was requested with Host + SNI; redirect target was blocked
    assert requested_urls == ["https://93.184.216.34/"]
    assert result.get("blocked") is True
    assert any("redirect blocked by ssrf policy" in err.lower() for err in result["errors"])
    assert result["tls_metadata"]["redirect_note"] is not None
    assert "private/internal" in result["tls_metadata"]["redirect_note"].lower()


def test_audit_web_tls_blocks_same_host_dns_rebinding_on_redirect() -> None:
    tools = CryptoSpecMCPTools(allow_private_ips=False)
    cert_der = _generate_ec_cert_der()
    requested_urls: list[str] = []
    dns_calls = 0

    def _rebinding_dns(host: str, port: int, **kwargs: Any) -> list[tuple[Any, ...]]:
        nonlocal dns_calls
        _ = (host, kwargs)
        dns_calls += 1
        if dns_calls == 1:
            return _addrinfo_for(["93.184.216.34"], port)
        return _addrinfo_for(["127.0.0.1"], port)

    def _http_handler(url: str) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "/step2"},
            request=httpx.Request("GET", url),
        )

    with (
        patch("cryptospec.analyzers.web_tls.socket.getaddrinfo", side_effect=_rebinding_dns),
        patch(
            "cryptospec.analyzers.web_tls.socket.create_connection",
            return_value=_FakeRawSocket(),
        ),
        patch(
            "cryptospec.analyzers.web_tls._build_verified_ssl_context",
            return_value=_FakeSSLContext(cert_der),
        ),
        patch(
            "cryptospec.analyzers.web_tls.httpx.Client",
            return_value=_FakeHTTPXClient(_http_handler, requested_urls),
        ),
    ):
        result = tools.audit_web_tls("https://rebind.test/")

    assert requested_urls == ["https://93.184.216.34/"]
    assert result.get("blocked") is True
    assert any("redirect blocked by ssrf policy" in err.lower() for err in result["errors"])


def test_audit_web_tls_allows_private_ip_when_opted_in_and_clamps_timeout() -> None:
    tools = CryptoSpecMCPTools(allow_private_ips=True)
    cert_der = _generate_ec_cert_der()
    captured_timeouts: list[float] = []
    requested_urls: list[str] = []

    def _fake_connect(addr: tuple[str, int], timeout: float = 10.0) -> _FakeRawSocket:
        _ = addr
        captured_timeouts.append(timeout)
        return _FakeRawSocket()

    def _http_handler(url: str) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Strict-Transport-Security": "max-age=63072000"},
            request=httpx.Request("GET", url),
        )

    with (
        patch("cryptospec.analyzers.web_tls.socket.create_connection", side_effect=_fake_connect),
        patch(
            "cryptospec.analyzers.web_tls._build_verified_ssl_context",
            return_value=_FakeSSLContext(cert_der),
        ),
        patch(
            "cryptospec.analyzers.web_tls.httpx.Client",
            return_value=_FakeHTTPXClient(_http_handler, requested_urls),
        ),
    ):
        res_low = tools.audit_web_tls("https://127.0.0.1/", timeout=0.01)
        res_high = tools.audit_web_tls("https://127.0.0.1/", timeout=999.0)
        res_nan = tools.audit_web_tls("https://127.0.0.1/", timeout=float("nan"))

    assert res_low["status"] == "ok"
    assert res_low.get("blocked") is None
    assert res_low["tls_metadata"]["protocol_version"] == "TLSv1.3"
    assert captured_timeouts == [MIN_WEB_TIMEOUT, MAX_WEB_TIMEOUT, 10.0]
    assert res_high["status"] == "ok"
    assert res_nan["status"] == "ok"


# ------------------------------------------------------------------
# Tool 4: audit_token Redaction & Size Caps
# ------------------------------------------------------------------
def test_audit_token_redacts_raw_tokens_and_sensitive_claim_values() -> None:
    tools = CryptoSpecMCPTools()

    secret_password_val = "example-synthetic-plaintext-pwd-999"
    secret_ssn_val = "000-11-2222-synthetic"
    jwt_token = (
        f"{_b64url({'alg': 'none', 'typ': 'JWT'})}."
        f"{_b64url({'sub': 'user-42', 'password': secret_password_val, 'ssn': secret_ssn_val})}."
    )

    jwt_res = tools.audit_token(jwt_token)
    serialized_jwt = json.dumps(jwt_res)
    assert jwt_res["status"] == "ok"
    assert jwt_res["has_actionable_findings"] is True
    rule_ids = {f["rule_id"] for f in jwt_res["findings"]}
    assert "CS-TOK-001" in rule_ids
    assert "CS-TOK-005" in rule_ids
    assert "CS-TOK-008" in rule_ids
    assert jwt_token not in serialized_jwt
    assert secret_password_val not in serialized_jwt
    assert secret_ssn_val not in serialized_jwt
    assert "user-42" not in serialized_jwt
    assert jwt_res["security_notice"] == SECURITY_NOTICE

    # Opaque weak token must never echo back
    weak_opaque = "1717243200"
    opaque_res = tools.audit_token(weak_opaque)
    serialized_opaque = json.dumps(opaque_res)
    assert opaque_res["status"] == "ok"
    assert any(f["rule_id"] == "CS-TOK-010" for f in opaque_res["findings"])
    assert weak_opaque not in serialized_opaque
    assert opaque_res["target"] == "<redacted>"

    # High-entropy opaque token must be masked, never echoed in full
    strong_opaque = "9f4a2e8c1b7d0365ae418c2f6d0b5a9e7712b4c8d0e3f6a1"
    strong_res = tools.audit_token(strong_opaque)
    serialized_strong = json.dumps(strong_res)
    assert strong_res["status"] == "ok"
    assert strong_res["total_findings"] == 0
    assert strong_opaque not in serialized_strong
    assert strong_res["target"] == "9f4a...f6a1"

    # Oversized token rejected cleanly without leaking
    oversized = "Z" * (MAX_TOKEN_LENGTH + 100)
    big_res = tools.audit_token(oversized)
    serialized_big = json.dumps(big_res)
    assert big_res["status"] == "error"
    assert big_res["target"] == "<redacted>"
    assert "ZZZZZZZZ" not in serialized_big


# ------------------------------------------------------------------
# Strict stdio Transport Hygiene
# ------------------------------------------------------------------
def test_mcp_tools_emit_zero_stdout_output(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    sample = tmp_path / "sample.py"
    sample.write_text("import hashlib\nhashlib.md5(b'data')\n", encoding="utf-8")

    server = create_mcp_server(allowed_root=tmp_path, allow_private_ips=False)
    tools = CryptoSpecMCPTools(allowed_root=tmp_path, allow_private_ips=False)

    tools.audit_code_snippet("import hashlib\nhashlib.sha1(b'x')\n", "python")
    tools.audit_path("sample.py")
    tools.audit_web_tls("https://127.0.0.1/")
    tools.audit_token("1717243200")
    tools.generate_cbom("sample.py")

    asyncio.run(server.list_tools())
    asyncio.run(
        server.call_tool(
            "audit_path",
            {"path": "sample.py", "max_findings": 10},
        )
    )

    captured = capsys.readouterr()
    assert captured.out == ""


# ------------------------------------------------------------------
# Security Hardening Regressions (Oracle, Budgets, Surrogates, Default Root)
# ------------------------------------------------------------------
def test_mcp_symlink_escape_returns_uniform_error_preventing_existence_oracle(
    tmp_path: Path,
) -> None:
    """Existing vs nonexistent symlink targets outside root return identical boundary errors."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    existing_outside = outside / "exists.py"
    existing_outside.write_text("x = 1\n", encoding="utf-8")

    link_existing = workspace / "link_existing.py"
    link_existing.symlink_to(existing_outside)
    link_missing = workspace / "link_missing.py"
    link_missing.symlink_to(outside / "does_not_exist.py")

    tools = CryptoSpecMCPTools(allowed_root=workspace)
    res_existing = tools.audit_path("link_existing.py")
    res_missing = tools.audit_path("link_missing.py")
    res_traversal = tools.audit_path("../outside/exists.py")

    assert res_existing["blocked"] is True
    assert res_missing["blocked"] is True
    assert res_traversal["blocked"] is True
    assert res_existing["errors"] == res_missing["errors"] == res_traversal["errors"]


def test_mcp_max_files_scan_budget_and_cbom_size_cap(tmp_path: Path) -> None:
    """MCP enforces max_files on directory scans and size caps on generated CBOM output."""
    workspace = tmp_path / "many"
    workspace.mkdir()
    for idx in range(5):
        (workspace / f"mod_{idx}.py").write_text(
            "import hashlib\nhashlib.md5(b'data')\n",
            encoding="utf-8",
        )

    limited_tools = CryptoSpecMCPTools(allowed_root=workspace, max_scan_files=2)
    audit_res = limited_tools.audit_path(".")
    assert audit_res["status"] == "ok"
    assert audit_res["files_scanned"] == 2
    assert any("file limit reached (2 files)" in e.lower() for e in audit_res["errors"])

    # Tight CBOM output cap returns a structured error JSON instead of oversized payload
    tight_cbom_tools = CryptoSpecMCPTools(allowed_root=workspace, max_cbom_bytes=1024)
    cbom_res = json.loads(tight_cbom_tools.generate_cbom("."))
    assert cbom_res["status"] == "error"
    assert "exceeds maximum mcp output limit" in cbom_res["error"].lower()


def test_mcp_rejects_lone_unicode_surrogates_cleanly(tmp_path: Path) -> None:
    """Lone Unicode surrogates produce structured errors instead of UnicodeEncodeError."""
    tools = CryptoSpecMCPTools(allowed_root=tmp_path)

    snip_res = tools.audit_code_snippet("x = '\ud800'", "python")
    assert snip_res["status"] == "error"
    assert any("surrogate" in e.lower() for e in snip_res["errors"])

    path_res = tools.audit_path("bad\ud800.py")
    assert path_res["status"] == "error"
    assert path_res.get("blocked") is True
    assert any("surrogate" in e.lower() for e in path_res["errors"])


def test_run_mcp_server_defaults_allowed_root_to_cwd(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """run_mcp_server defaults allowed_root to Path.cwd() when omitted."""
    from cryptospec.mcp_server import run_mcp_server

    monkeypatch.chdir(tmp_path)
    captured_roots: list[Path | None] = []

    class _DummyServer:
        def run(self, transport: str = "stdio") -> None:
            assert transport == "stdio"

    def _fake_create(
        *,
        allowed_root: Path | None = None,
        allow_private_ips: bool = False,
    ) -> _DummyServer:
        _ = allow_private_ips
        captured_roots.append(allowed_root)
        return _DummyServer()

    with patch("cryptospec.mcp_server.create_mcp_server", side_effect=_fake_create):
        run_mcp_server()

    assert captured_roots == [tmp_path.resolve(strict=True)]
