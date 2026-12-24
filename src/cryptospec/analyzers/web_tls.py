"""Passive Web TLS, X.509 certificate, and HTTP security header/cookie analyzer."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import ssl
import warnings
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from urllib.parse import urljoin, urlparse

import certifi
import httpx
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.utils import CryptographyDeprecationWarning

from cryptospec import __version__
from cryptospec.analyzers.base import is_weak_ecc_curve, tokenize_identifier
from cryptospec.analyzers.rules import (
    RuleKey,
    build_finding,
    safe_prompt_label,
    sanitize_display_text,
)
from cryptospec.models import (
    CryptoAsset,
    CryptoCategory,
    CryptoFinding,
    Location,
    PQCStatus,
    ScanReport,
    Severity,
    TLSMetadata,
)

DEFAULT_WEB_TIMEOUT: float = 10.0
DEFAULT_MAX_REDIRECTS: int = 5
HSTS_MIN_MAX_AGE: int = 31_536_000  # 1 year (OWASP recommendation)
CERT_EXPIRING_SOON_DAYS: int = 30

_DEPRECATED_TLS_VERSIONS: frozenset[str] = frozenset(
    {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}
)

_WEAK_CERT_HASHES: frozenset[str] = frozenset({"md2", "md4", "md5", "sha1", "sha-1"})

_AUTH_COOKIE_KEYWORDS: frozenset[str] = frozenset(
    {
        "session",
        "sess",
        "sid",
        "auth",
        "token",
        "jwt",
        "csrf",
        "xsrf",
        "login",
        "phpsessid",
        "jsessionid",
        "aspsessionid",
        "access",
        "refresh",
    }
)

_HSTS_MAX_AGE_RE = re.compile(r"(?:^|;)\s*max-age\s*=\s*\"?(\d+)\"?", re.IGNORECASE)
_CIPHER_SPLIT_RE = re.compile(r"[-_]+")
_EMBEDDED_URL_RE = re.compile(r"(?i)\bhttps?://[^\s'\"<>]+")
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


@dataclass(frozen=True)
class TLSHandshakeResult:
    """Structured result of a passive TLS handshake."""

    protocol_version: str | None = None
    cipher_name: str | None = None
    cipher_bits: int | None = None
    cert_der: bytes | None = None
    cert_verified: bool = True
    verification_error: str | None = None


@dataclass(frozen=True)
class CipherAssessment:
    """Classification of a negotiated TLS cipher suite."""

    weak_reason: str | None
    weak_severity: Severity | None
    has_pfs: bool
    is_modern_aead: bool


@dataclass(frozen=True)
class ParsedCookie:
    """Passive structural representation of a Set-Cookie header (value never stored)."""

    name: str
    secure: bool
    http_only: bool
    same_site: str | None


def _build_safe_target(scheme: str, host: str, port: int) -> str:
    """Build a credential-free normalized target string for display and reporting."""
    safe_host = sanitize_display_text(host, max_length=120)
    if ":" in safe_host and not safe_host.startswith("["):
        safe_host = f"[{safe_host}]"
    return f"{scheme}://{safe_host}:{port}"


def _redact_url_for_display(raw_url: str) -> str:
    """Strip userinfo credentials, query strings, and fragments from a URL string safely."""
    stripped = raw_url.strip()
    if not stripped:
        return "<empty>"
    # Drop query and fragment first so tokens in query strings never leak
    no_fragment = stripped.split("#", 1)[0]
    no_query = no_fragment.split("?", 1)[0]
    if "://" in no_query:
        scheme_part, rest = no_query.split("://", 1)
        if "/" in rest:
            authority, path_part = rest.split("/", 1)
            path_suffix = f"/{path_part}"
        else:
            authority = rest
            path_suffix = ""
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        redacted = f"{scheme_part}://{authority}{path_suffix}"
    else:
        redacted = no_query
    return sanitize_display_text(redacted, max_length=160) or "<empty>"


def _redact_error_message(message: str) -> str:
    """Redact credentials and query strings from any URLs embedded in exception messages."""
    redacted = _EMBEDDED_URL_RE.sub(lambda m: _redact_url_for_display(m.group(0)), message)
    return sanitize_display_text(redacted, max_length=160)


def _parse_and_validate_url(url: str) -> tuple[str, str, int, str]:
    """Validate an http(s) URL and return (scheme, host, port, safe_request_url)."""
    raw = url.strip()
    if not raw or any(ch.isspace() for ch in raw):
        raise ValueError("URL must be a non-empty http:// or https:// address without whitespace.")

    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError(
            f"Unsupported or missing URL scheme '{sanitize_display_text(scheme or '<none>', 24)}'; "
            "expected 'http://' or 'https://'."
        )

    host = parsed.hostname
    if not host:
        raise ValueError("URL is missing a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL: {exc}") from exc

    resolved_port = port if port is not None else (443 if scheme == "https" else 80)
    if not (1 <= resolved_port <= 65535):
        raise ValueError(f"Port {resolved_port} is out of valid TCP range (1-65535).")

    # Reject malformed DNS labels (overlong/empty) and invalid IDNA hostnames early
    if _parse_ip_literal(host) is None:
        try:
            host.encode("idna")
        except UnicodeError as exc:
            raise ValueError(
                f"Invalid hostname '{sanitize_display_text(host, max_length=120)}': "
                f"{sanitize_display_text(str(exc), max_length=120)}"
            ) from exc

    # Reconstruct request URL without embedded userinfo/credentials
    host_for_url = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    netloc = host_for_url if resolved_port == default_port else f"{host_for_url}:{resolved_port}"
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    safe_request_url = f"{scheme}://{netloc}{path}{query}"
    try:
        httpx.URL(safe_request_url)
    except httpx.InvalidURL as exc:
        raise ValueError(
            f"Invalid target URL: {sanitize_display_text(str(exc), max_length=120)}"
        ) from exc
    return scheme, host, resolved_port, safe_request_url


def _is_cert_verification_error(exc: ssl.SSLError) -> bool:
    """Return True if an ssl.SSLError represents a certificate or hostname verification failure."""
    if isinstance(exc, ssl.SSLCertVerificationError):
        return True
    reason = str(getattr(exc, "reason", "") or "").upper()
    msg = str(exc).upper()
    markers = (
        "CERTIFICATE_VERIFY_FAILED",
        "HOSTNAME_MISMATCH",
        "SELF_SIGNED",
        "CERT_HAS_EXPIRED",
        "UNKNOWN_CA",
        "UNABLE_TO_GET_ISSUER_CERT",
    )
    return any(marker in reason or marker in msg for marker in markers)


def _is_protocol_version_error(exc: ssl.SSLError) -> bool:
    """Return True if an ssl.SSLError indicates a legacy/unsupported TLS protocol version."""
    reason = str(getattr(exc, "reason", "") or "").upper()
    msg = str(exc).upper()
    markers = (
        "UNSUPPORTED_PROTOCOL",
        "VERSION_TOO_LOW",
        "NO_PROTOCOLS_AVAILABLE",
        "TLSV1_ALERT_PROTOCOL_VERSION",
        "INAPPROPRIATE_FALLBACK",
    )
    return any(marker in reason or marker in msg for marker in markers)


class SSRFBlockedError(ValueError):
    """Raised when a target host resolves to a non-public/internal IP address."""


def _classify_ip_address(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> str | None:
    """Return a human-readable reason if an IP is non-public/blocked, or None if public."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            mapped_reason = _classify_ip_address(addr.ipv4_mapped)
            if mapped_reason is not None:
                return f"IPv4-mapped {mapped_reason}"
        if addr.sixtofour is not None:
            stf_reason = _classify_ip_address(addr.sixtofour)
            if stf_reason is not None:
                return f"6to4 {stf_reason}"
        if addr.teredo is not None:
            for teredo_ip in addr.teredo:
                teredo_reason = _classify_ip_address(teredo_ip)
                if teredo_reason is not None:
                    return f"Teredo {teredo_reason}"

    if addr.is_loopback:
        return "loopback address"
    if addr.is_link_local:
        return "link-local / cloud metadata address"
    if addr.is_multicast:
        return "multicast address"
    if addr.is_unspecified:
        return "unspecified address"
    if addr.is_reserved:
        return "reserved address"
    if addr.is_private:
        return "private/internal network address"
    if not addr.is_global:
        return "non-global / shared network address"
    return None


def _parse_ip_literal(raw_host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an IPv4/IPv6 literal (stripping optional IPv6 scope ID), or return None."""
    cleaned = raw_host.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if "%" in cleaned:
        cleaned = cleaned.split("%", 1)[0]
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def validate_public_host(host: str, port: int) -> list[str]:
    """Resolve host and verify every IP address is globally routable (SSRF protection)."""
    safe_host = sanitize_display_text(host, max_length=120) or "<host>"
    normalized = host.strip().rstrip(".").lower()
    if normalized == "localhost" or normalized.endswith(".localhost"):
        raise SSRFBlockedError(
            f"Blocked target host '{safe_host}': loopback hostname is disallowed when "
            "private IPs are blocked."
        )

    literal_ip = _parse_ip_literal(host)
    if literal_ip is not None:
        reason = _classify_ip_address(literal_ip)
        if reason is not None:
            raise SSRFBlockedError(
                f"Blocked target '{safe_host}': {reason} ({literal_ip}) is disallowed "
                "when private IPs are blocked."
            )
        return [str(literal_ip)]

    try:
        addr_infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except UnicodeError as exc:
        raise ValueError(
            f"Invalid target hostname '{safe_host}': "
            f"{sanitize_display_text(str(exc), max_length=120)}"
        ) from exc
    validated_ips: list[str] = []
    seen: set[str] = set()
    for _family, _socktype, _proto, _canonname, sockaddr in addr_infos:
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0])
        parsed_ip = _parse_ip_literal(raw_ip)
        if parsed_ip is None:
            raise SSRFBlockedError(
                f"Blocked target host '{safe_host}': resolved to unparseable address."
            )
        reason = _classify_ip_address(parsed_ip)
        if reason is not None:
            raise SSRFBlockedError(
                f"Blocked target host '{safe_host}': resolves to {reason} ({parsed_ip}), "
                "which is disallowed when private IPs are blocked."
            )
        ip_str = str(parsed_ip)
        if ip_str not in seen:
            seen.add(ip_str)
            validated_ips.append(ip_str)

    if not validated_ips:
        raise socket.gaierror(f"No IP addresses resolved for {safe_host}")
    return validated_ips


def _build_verified_ssl_context() -> ssl.SSLContext:
    """Build a verified TLS client context using certifi unless CA env overrides are set."""
    context = ssl.create_default_context()
    has_custom_ca_env = bool(
        (os.environ.get("SSL_CERT_FILE") or "").strip()
        or (os.environ.get("SSL_CERT_DIR") or "").strip()
    )
    if not has_custom_ca_env and hasattr(context, "load_verify_locations"):
        context.load_verify_locations(cafile=certifi.where())
    return context


def _perform_tls_handshake(
    host: str,
    port: int,
    *,
    timeout: float,
    verify: bool,
    allow_legacy_protocol: bool = False,
    connect_host: str | None = None,
) -> tuple[str | None, str | None, int | None, bytes | None]:
    """Perform a single passive TLS handshake and extract protocol, cipher, and leaf cert DER."""
    if verify:
        context = _build_verified_ssl_context()
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    if allow_legacy_protocol:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED

    dial_host = connect_host or host
    with (
        socket.create_connection((dial_host, port), timeout=timeout) as sock,
        context.wrap_socket(sock, server_hostname=host) as ssock,
    ):
        protocol_version = ssock.version()
        cipher_info = ssock.cipher()
        cipher_name = cipher_info[0] if cipher_info else None
        cipher_bits = cipher_info[2] if cipher_info and len(cipher_info) >= 3 else None
        cert_der = ssock.getpeercert(binary_form=True)
        return protocol_version, cipher_name, cipher_bits, cert_der


def probe_tls_endpoint(
    host: str,
    port: int,
    timeout: float = DEFAULT_WEB_TIMEOUT,
    *,
    connect_host: str | None = None,
) -> TLSHandshakeResult:
    """Passively handshake with a TLS endpoint, falling back only to read metadata passively."""
    try:
        proto, cipher_name, cipher_bits, cert_der = _perform_tls_handshake(
            host,
            port,
            timeout=timeout,
            verify=True,
            connect_host=connect_host,
        )
        return TLSHandshakeResult(
            protocol_version=proto,
            cipher_name=cipher_name,
            cipher_bits=cipher_bits,
            cert_der=cert_der,
            cert_verified=True,
            verification_error=None,
        )
    except ssl.SSLError as exc:
        if _is_cert_verification_error(exc):
            verify_err = sanitize_display_text(
                getattr(exc, "verify_message", None) or str(exc),
                max_length=200,
            )
            # Fallback passive read solely to inspect peer TLS protocol, cipher, and cert metadata
            proto, cipher_name, cipher_bits, cert_der = _perform_tls_handshake(
                host,
                port,
                timeout=timeout,
                verify=False,
                connect_host=connect_host,
            )
            return TLSHandshakeResult(
                protocol_version=proto,
                cipher_name=cipher_name,
                cipher_bits=cipher_bits,
                cert_der=cert_der,
                cert_verified=False,
                verification_error=verify_err or "Certificate verification failed",
            )

        if _is_protocol_version_error(exc):
            # Best-effort passive fallback for legacy TLS 1.0/1.1 servers on environments
            # whose OpenSSL policy permits lowered minimum_version.
            try:
                proto, cipher_name, cipher_bits, cert_der = _perform_tls_handshake(
                    host,
                    port,
                    timeout=timeout,
                    verify=True,
                    allow_legacy_protocol=True,
                    connect_host=connect_host,
                )
                return TLSHandshakeResult(
                    protocol_version=proto,
                    cipher_name=cipher_name,
                    cipher_bits=cipher_bits,
                    cert_der=cert_der,
                    cert_verified=True,
                    verification_error=None,
                )
            except ssl.SSLError as legacy_exc:
                if _is_cert_verification_error(legacy_exc):
                    verify_err = sanitize_display_text(
                        getattr(legacy_exc, "verify_message", None) or str(legacy_exc),
                        max_length=200,
                    )
                    try:
                        proto, cipher_name, cipher_bits, cert_der = _perform_tls_handshake(
                            host,
                            port,
                            timeout=timeout,
                            verify=False,
                            allow_legacy_protocol=True,
                            connect_host=connect_host,
                        )
                        return TLSHandshakeResult(
                            protocol_version=proto,
                            cipher_name=cipher_name,
                            cipher_bits=cipher_bits,
                            cert_der=cert_der,
                            cert_verified=False,
                            verification_error=verify_err or "Certificate verification failed",
                        )
                    except (ssl.SSLError, ValueError, OSError):
                        pass
            except (ValueError, OSError):
                pass
        raise


def classify_cipher_suite(
    cipher_name: str,
    protocol_version: str | None,
) -> CipherAssessment:
    """Classify a TLS cipher suite (OpenSSL or IANA name) for strength, PFS, and AEAD status."""
    upper = cipher_name.upper().strip()
    tokens = [tok for tok in _CIPHER_SPLIT_RE.split(upper) if tok]
    token_set = set(tokens)

    is_aead = bool(token_set & {"GCM", "CCM", "CCM8", "POLY1305", "CHACHA20"})

    weak_reason: str | None = None
    weak_severity: Severity | None = None

    if token_set & {"NULL", "ENULL", "ANULL"}:
        weak_reason = "NULL cipher provides no encryption"
        weak_severity = Severity.CRITICAL
    elif token_set & {"EXPORT", "EXP", "EXP1024", "EXP40", "EXP56"}:
        weak_reason = "EXPORT-grade cipher uses trivially breakable key lengths"
        weak_severity = Severity.CRITICAL
    elif token_set & {"ANON", "ADH", "AECDH"}:
        weak_reason = "anonymous key exchange omits server authentication and enables MitM"
        weak_severity = Severity.CRITICAL
    elif "RC4" in token_set:
        weak_reason = "RC4 stream cipher suffers from practical statistical keystream biases"
        weak_severity = Severity.CRITICAL
    elif token_set & {"3DES", "DES3", "CBC3"} or "3DES_EDE" in upper:
        weak_reason = "3DES has a 64-bit block size vulnerable to Sweet32 birthday attacks"
        weak_severity = Severity.HIGH
    elif "DES" in token_set:
        weak_reason = "DES uses a 56-bit key that is trivially brute-forceable"
        weak_severity = Severity.CRITICAL
    elif token_set & {"RC2", "IDEA", "SEED"}:
        weak_reason = "obsolete legacy symmetric cipher"
        weak_severity = Severity.HIGH
    elif "MD5" in token_set:
        weak_reason = "MD5 MAC is cryptographically broken"
        weak_severity = Severity.HIGH
    elif not is_aead and tokens and tokens[-1] in {"SHA", "SHA1"}:
        weak_reason = "CBC mode with SHA-1 MAC is deprecated and vulnerable to padding/MAC attacks"
        weak_severity = Severity.HIGH

    if protocol_version == "TLSv1.3":
        has_pfs = True
    elif token_set & {"ANON", "ADH", "AECDH"}:
        has_pfs = False
    else:
        has_pfs = bool(token_set & {"ECDHE", "DHE", "EDH"})

    is_ccm8 = "CCM8" in token_set or "CCM_8" in upper or "CCM-8" in upper
    is_modern_aead = (
        weak_reason is None
        and has_pfs
        and bool(token_set & {"GCM", "CCM", "POLY1305", "CHACHA20"})
        and not is_ccm8
    )
    return CipherAssessment(
        weak_reason=weak_reason,
        weak_severity=weak_severity,
        has_pfs=has_pfs,
        is_modern_aead=is_modern_aead,
    )


def _is_auth_cookie_name(cookie_name: str) -> bool:
    """Return True if a cookie name indicates session, auth, token, or CSRF state."""
    lowered = cookie_name.lower().strip()
    if lowered in _AUTH_COOKIE_KEYWORDS:
        return True
    tokens = tokenize_identifier(lowered.replace(".", "_"))
    if any(tok in _AUTH_COOKIE_KEYWORDS for tok in tokens):
        return True
    return any(
        marker in lowered
        for marker in ("session", "sessid", "auth", "token", "jwt", "csrf", "xsrf")
    )


def parse_set_cookie_header(header_value: str) -> ParsedCookie | None:
    """Parse a Set-Cookie header into name and security attributes without retaining its value."""
    parts = [segment.strip() for segment in header_value.split(";") if segment.strip()]
    if not parts:
        return None
    name_value = parts[0]
    if "=" not in name_value:
        return None
    raw_name = name_value.split("=", 1)[0].strip()
    if not raw_name:
        return None

    secure = False
    http_only = False
    same_site: str | None = None
    for attr in parts[1:]:
        if "=" in attr:
            k, v = attr.split("=", 1)
            key = k.strip().lower()
            val = v.strip().lower()
            if key == "samesite":
                same_site = val
        else:
            key = attr.lower()
            if key == "secure":
                secure = True
            elif key == "httponly":
                http_only = True

    return ParsedCookie(
        name=sanitize_display_text(raw_name, max_length=48) or "<cookie>",
        secure=secure,
        http_only=http_only,
        same_site=same_site,
    )


def _inspect_certificate(
    cert_der: bytes,
    *,
    target: str,
    report: ScanReport,
    metadata: TLSMetadata,
    now: datetime,
) -> None:
    """Inspect a DER-encoded X.509 certificate for expiration, signature, and key strength."""
    try:
        cert = x509.load_der_x509_certificate(cert_der)
    except Exception as exc:
        report.errors.append(
            f"Failed to parse X.509 certificate from {target}: "
            f"{sanitize_display_text(str(exc), max_length=160)}"
        )
        return

    cert_location = Location(target=target, component="X.509 Certificate")
    metadata.cert_subject = sanitize_display_text(cert.subject.rfc4514_string(), max_length=120)
    metadata.cert_issuer = sanitize_display_text(cert.issuer.rfc4514_string(), max_length=120)

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    metadata.cert_not_after = not_after.isoformat()
    delta = not_after - now
    metadata.cert_days_remaining = delta.days

    if now > not_after:
        days_ago = max(1, (now - not_after).days)
        report.findings.append(
            build_finding(
                RuleKey.TLS_CERT_EXPIRED,
                language="tls",
                location=cert_location,
                algorithm="X.509",
                context={
                    "validity_state": "Expired",
                    "validity_detail": (
                        f"expired {days_ago} day(s) ago (notAfter: {not_after.date().isoformat()})"
                    ),
                },
            )
        )
    elif now < not_before:
        report.findings.append(
            build_finding(
                RuleKey.TLS_CERT_EXPIRED,
                language="tls",
                location=cert_location,
                algorithm="X.509",
                context={
                    "validity_state": "Not Yet Valid",
                    "validity_detail": f"not valid until {not_before.date().isoformat()}",
                },
            )
        )
    elif delta <= timedelta(days=CERT_EXPIRING_SOON_DAYS):
        report.findings.append(
            build_finding(
                RuleKey.TLS_CERT_EXPIRING_SOON,
                language="tls",
                location=cert_location,
                algorithm="X.509",
                context={
                    "days_remaining": str(max(0, delta.days)),
                    "not_after": not_after.date().isoformat(),
                },
            )
        )

    # Signature algorithm check
    raw_oid_name = (
        getattr(cert.signature_algorithm_oid, "_name", "")
        or cert.signature_algorithm_oid.dotted_string
    )
    sig_oid_name = sanitize_display_text(raw_oid_name, max_length=64)
    try:
        sig_hash = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        sig_hash = None
    sig_hash_name = sig_hash.name.lower() if sig_hash is not None else ""
    metadata.cert_signature_algorithm = sig_oid_name

    oid_lower = sig_oid_name.lower()
    if sig_hash_name in _WEAK_CERT_HASHES or any(
        weak in oid_lower for weak in ("md5", "sha1", "md2", "md4")
    ):
        report.findings.append(
            build_finding(
                RuleKey.TLS_CERT_WEAK_SIGNATURE,
                language="tls",
                location=cert_location,
                algorithm=sig_oid_name,
            )
        )

    # Public key inspection (suppress cryptography deprecation warnings on legacy DSA certs)
    dsa_key_size: int | None = None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            pub_key = cert.public_key()
            if isinstance(pub_key, dsa.DSAPublicKey):
                dsa_key_size = pub_key.key_size
    except (UnsupportedAlgorithm, ValueError) as exc:
        report.errors.append(
            f"Unsupported X.509 public key algorithm on {target}: "
            f"{sanitize_display_text(str(exc), max_length=160)}"
        )
        return

    if isinstance(pub_key, rsa.RSAPublicKey):
        key_size = pub_key.key_size
        alg_label = f"RSA-{key_size}"
        metadata.cert_key_type = "RSA"
        metadata.cert_key_bits = key_size
        if key_size < 2048:
            report.findings.append(
                build_finding(
                    RuleKey.TLS_CERT_WEAK_KEY,
                    language="tls",
                    location=cert_location,
                    algorithm=alg_label,
                    cwe_id="CWE-326",
                )
            )
        else:
            report.findings.append(
                build_finding(
                    RuleKey.TLS_CERT_QUANTUM_VULNERABLE,
                    language="tls",
                    location=cert_location,
                    algorithm=alg_label,
                    context={"pqc_alternative": "NIST ML-DSA (FIPS 204) / ML-KEM (FIPS 203)"},
                )
            )
    elif isinstance(pub_key, ec.EllipticCurvePublicKey):
        curve_name = sanitize_display_text(pub_key.curve.name, max_length=32)
        key_size = pub_key.key_size
        alg_label = f"ECDSA-{curve_name}"
        metadata.cert_key_type = f"ECDSA ({curve_name})"
        metadata.cert_key_bits = key_size
        if is_weak_ecc_curve(curve_name) or key_size < 224:
            report.findings.append(
                build_finding(
                    RuleKey.TLS_CERT_WEAK_KEY,
                    language="tls",
                    location=cert_location,
                    algorithm=alg_label,
                    cwe_id="CWE-326",
                )
            )
        else:
            report.findings.append(
                build_finding(
                    RuleKey.TLS_CERT_QUANTUM_VULNERABLE,
                    language="tls",
                    location=cert_location,
                    algorithm=alg_label,
                    context={"pqc_alternative": "NIST ML-DSA (FIPS 204)"},
                )
            )
    elif isinstance(pub_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        is_25519 = isinstance(pub_key, ed25519.Ed25519PublicKey)
        alg_label = "Ed25519" if is_25519 else "Ed448"
        metadata.cert_key_type = alg_label
        metadata.cert_key_bits = 256 if is_25519 else 448
        report.findings.append(
            build_finding(
                RuleKey.TLS_CERT_QUANTUM_VULNERABLE,
                language="tls",
                location=cert_location,
                algorithm=alg_label,
                context={"pqc_alternative": "NIST ML-DSA (FIPS 204)"},
            )
        )
    elif dsa_key_size is not None:
        alg_label = f"DSA-{dsa_key_size}"
        metadata.cert_key_type = "DSA"
        metadata.cert_key_bits = dsa_key_size
        report.findings.append(
            build_finding(
                RuleKey.TLS_CERT_WEAK_KEY,
                language="tls",
                location=cert_location,
                algorithm=alg_label,
                cwe_id="CWE-327",
            )
        )


def _inspect_hsts_header(
    hsts_raw: str | None,
    *,
    target: str,
    report: ScanReport,
    metadata: TLSMetadata,
) -> None:
    """Passively inspect Strict-Transport-Security on an HTTPS response."""
    hsts_loc = Location(target=target, component="Header: Strict-Transport-Security")
    if not hsts_raw or not hsts_raw.strip():
        report.findings.append(
            build_finding(
                RuleKey.TLS_MISSING_HSTS,
                language="tls",
                location=hsts_loc,
                algorithm="HSTS",
            )
        )
        return

    sanitized_hsts = sanitize_display_text(hsts_raw, max_length=120)
    metadata.hsts_header = sanitized_hsts
    match = _HSTS_MAX_AGE_RE.search(hsts_raw)
    if match is None:
        report.findings.append(
            build_finding(
                RuleKey.TLS_WEAK_HSTS,
                language="tls",
                location=hsts_loc,
                algorithm="HSTS",
                context={"hsts_detail": "no valid `max-age` directive"},
            )
        )
        return

    max_age = int(match.group(1))
    if max_age < HSTS_MIN_MAX_AGE:
        report.findings.append(
            build_finding(
                RuleKey.TLS_WEAK_HSTS,
                language="tls",
                location=hsts_loc,
                algorithm="HSTS",
                context={"hsts_detail": f"`max-age={max_age}` seconds"},
            )
        )


def _inspect_set_cookie_headers(
    raw_cookies: list[str],
    *,
    scheme: str,
    target: str,
    metadata: TLSMetadata,
    findings_by_name: dict[str, CryptoFinding],
) -> None:
    """Inspect Set-Cookie headers for a single HTTP hop without masking later insecure cookies."""
    for raw_cookie in raw_cookies:
        parsed = parse_set_cookie_header(raw_cookie)
        if parsed is None:
            continue
        metadata.cookies_inspected += 1

        is_auth = _is_auth_cookie_name(parsed.name)
        issues: list[str] = []
        missing_secure = False
        missing_httponly = False
        samesite_issue = False

        if scheme == "https" and not parsed.secure:
            issues.append("missing `Secure`")
            missing_secure = True

        if not parsed.http_only:
            issues.append("missing `HttpOnly`")
            missing_httponly = True

        if parsed.same_site is None:
            issues.append("missing `SameSite`")
            samesite_issue = True
        elif parsed.same_site == "none" and not parsed.secure:
            issues.append("`SameSite=None` without `Secure`")
            samesite_issue = True
            missing_secure = True
        elif parsed.same_site not in {"strict", "lax", "none"}:
            issues.append("invalid `SameSite` value")
            samesite_issue = True

        if not issues:
            continue

        samesite_none_insecure = parsed.same_site == "none" and not parsed.secure
        if is_auth and (missing_secure or missing_httponly or samesite_none_insecure):
            severity = Severity.HIGH
        elif missing_secure or samesite_none_insecure or is_auth:
            severity = Severity.MEDIUM
        else:
            severity = Severity.LOW

        if missing_secure:
            cwe_id = "CWE-614"
        elif samesite_issue:
            cwe_id = "CWE-1275"
        else:
            cwe_id = "CWE-1004"

        cookie_label = safe_prompt_label(parsed.name, fallback="cookie")
        auth_note = (
            "The cookie name indicates authentication or session state, raising takeover risk."
            if is_auth
            else "Hardening cookie attributes reduces accidental exposure over networks or XSS."
        )
        finding = build_finding(
            RuleKey.TLS_INSECURE_COOKIE,
            language="tls",
            location=Location(target=target, component=f"Set-Cookie: {parsed.name}"),
            algorithm="Set-Cookie",
            severity=severity,
            cwe_id=cwe_id,
            context={
                "cookie_label": cookie_label,
                "cookie_issues": ", ".join(issues),
                "auth_note": auth_note,
            },
        )
        dedup_key = parsed.name.lower()
        existing = findings_by_name.get(dedup_key)
        if existing is None or _SEVERITY_RANK[finding.severity] < _SEVERITY_RANK[existing.severity]:
            findings_by_name[dedup_key] = finding


def _build_pinned_http_request(
    request_url: str,
    *,
    scheme: str,
    host: str,
    port: int,
    pinned_ip: str | None,
) -> tuple[str, dict[str, str], dict[str, str]]:
    """Build an IP-pinned HTTP(S) request URL, Host header, and TLS SNI extension."""
    if pinned_ip is None:
        return request_url, {}, {}

    parsed = urlparse(request_url)
    ip_for_url = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    default_port = 443 if scheme == "https" else 80
    pinned_netloc = ip_for_url if port == default_port else f"{ip_for_url}:{port}"
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    pinned_url = f"{scheme}://{pinned_netloc}{path}{query}"

    is_ip_literal = _parse_ip_literal(host) is not None
    ascii_host = (
        host.encode("idna").decode("ascii")
        if (not is_ip_literal and not host.isascii())
        else host
    )
    header_host = (
        f"[{ascii_host}]"
        if (":" in ascii_host and not ascii_host.startswith("["))
        else ascii_host
    )
    host_header = header_host if port == default_port else f"{header_host}:{port}"

    req_headers = {"Host": host_header}
    req_extensions: dict[str, str] = {"sni_hostname": ascii_host} if scheme == "https" else {}
    return pinned_url, req_headers, req_extensions


def _fetch_and_inspect_http(
    request_url: str,
    *,
    scheme: str,
    host: str,
    port: int,
    target: str,
    timeout: float,
    max_redirects: int,
    http_verify_tls: bool,
    allow_private_ips: bool,
    report: ScanReport,
    metadata: TLSMetadata,
    pinned_ip: str | None = None,
) -> None:
    """Stream passive HTTP GET headers with manual same-host redirect handling."""
    origin_host = host.lower()
    origin_port = port
    current_url = request_url
    current_scheme = scheme
    current_host = host
    current_port = port
    current_target = target
    current_pinned_ip = pinned_ip
    redirects_followed = 0
    last_https_hsts: tuple[str, str | None] | None = None
    cookie_findings_by_name: dict[str, CryptoFinding] = {}

    with httpx.Client(
        timeout=timeout,
        follow_redirects=False,
        verify=http_verify_tls,
        trust_env=allow_private_ips,
        headers={"User-Agent": f"CryptoSpec/{__version__} (Passive Security Audit)"},
    ) as client:
        while True:
            if current_pinned_ip is not None:
                wire_url, req_headers, req_extensions = _build_pinned_http_request(
                    current_url,
                    scheme=current_scheme,
                    host=current_host,
                    port=current_port,
                    pinned_ip=current_pinned_ip,
                )
                stream_cm = client.stream(
                    "GET",
                    wire_url,
                    headers=req_headers,
                    extensions=req_extensions,
                )
            else:
                stream_cm = client.stream("GET", current_url)

            with stream_cm as response:
                metadata.http_status = response.status_code
                status_code = response.status_code
                hsts_raw = response.headers.get("strict-transport-security")
                raw_cookies = response.headers.get_list("set-cookie")
                location_hdr = response.headers.get("location")

            if current_scheme == "https":
                last_https_hsts = (current_target, hsts_raw)

            _inspect_set_cookie_headers(
                raw_cookies,
                scheme=current_scheme,
                target=current_target,
                metadata=metadata,
                findings_by_name=cookie_findings_by_name,
            )

            if status_code not in _REDIRECT_STATUS_CODES or not location_hdr:
                break

            resolved_next = urljoin(current_url, location_hdr.strip())
            try:
                next_scheme, next_host, next_port, next_request_url = _parse_and_validate_url(
                    resolved_next
                )
            except ValueError:
                metadata.redirect_note = (
                    "Stopped at invalid or non-HTTP redirect target "
                    f"({_redact_url_for_display(resolved_next)})"
                )
                break

            next_target = _build_safe_target(next_scheme, next_host, next_port)
            next_pinned_ip: str | None = None

            if not allow_private_ips:
                try:
                    next_ips = validate_public_host(next_host, next_port)
                    next_pinned_ip = next_ips[0]
                except SSRFBlockedError as exc:
                    msg = f"Redirect blocked by SSRF policy: {exc}"
                    report.errors.append(msg)
                    metadata.redirect_note = f"Blocked redirect to private/internal {next_target}"
                    break
                except (ValueError, UnicodeError) as exc:
                    report.errors.append(
                        f"Invalid redirect target hostname {next_target}: "
                        f"{sanitize_display_text(str(exc), max_length=160)}"
                    )
                    metadata.redirect_note = f"Stopped at invalid redirect target {next_target}"
                    break
                except socket.gaierror as exc:
                    report.errors.append(
                        f"DNS resolution failed for redirect target {next_target}: "
                        f"{sanitize_display_text(str(exc), max_length=160)}"
                    )
                    metadata.redirect_note = f"Stopped at unresolvable redirect to {next_target}"
                    break

            if current_scheme == "https" and next_scheme == "http":
                report.findings.append(
                    build_finding(
                        RuleKey.TLS_PLAINTEXT_HTTP,
                        language="tls",
                        location=Location(
                            target=target,
                            component="HTTP Redirect (HTTPS -> HTTP Downgrade)",
                        ),
                        algorithm="HTTP (Plaintext Downgrade)",
                    )
                )
                metadata.redirect_note = (
                    f"Stopped at HTTPS -> HTTP downgrade redirect to {next_target}"
                )
                break

            if next_host.lower() != origin_host:
                metadata.redirect_note = f"Stopped at cross-host redirect to {next_target}"
                break

            if not http_verify_tls and next_port != origin_port:
                metadata.redirect_note = (
                    f"Stopped at redirect to unverified port ({next_target})"
                )
                break

            if redirects_followed >= max_redirects:
                report.errors.append(
                    f"HTTP request exceeded redirect limit ({max_redirects}) for {target}."
                )
                break

            redirects_followed += 1
            current_url = next_request_url
            current_scheme = next_scheme
            current_host = next_host
            current_port = next_port
            current_target = next_target
            current_pinned_ip = next_pinned_ip

    if last_https_hsts is not None:
        _inspect_hsts_header(
            last_https_hsts[1],
            target=last_https_hsts[0],
            report=report,
            metadata=metadata,
        )
    report.findings.extend(cookie_findings_by_name.values())


def analyze_web_tls(
    url: str,
    *,
    timeout: float = DEFAULT_WEB_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    now: datetime | None = None,
    allow_private_ips: bool = True,
) -> ScanReport:
    """Passively audit a web endpoint's TLS protocol, ciphers, X.509 cert, and HTTP headers."""
    safe_input_label = _redact_url_for_display(url)
    if timeout <= 0:
        report = ScanReport(target=safe_input_label, scan_type="web")
        report.errors.append("Timeout must be greater than 0 seconds.")
        return report

    try:
        scheme, host, port, request_url = _parse_and_validate_url(url)
    except ValueError as exc:
        report = ScanReport(target=safe_input_label, scan_type="web")
        report.errors.append(f"Invalid target URL: {exc}")
        return report

    target = _build_safe_target(scheme, host, port)
    metadata = TLSMetadata(url=target, scheme=scheme, host=host, port=port)
    report = ScanReport(target=target, scan_type="web", tls_metadata=metadata)
    if now is None:
        current_time = datetime.now(UTC)
    elif now.tzinfo is None:
        current_time = now.replace(tzinfo=UTC)
    else:
        current_time = now.astimezone(UTC)

    validated_connect_host: str | None = None
    if not allow_private_ips:
        try:
            validated_ips = validate_public_host(host, port)
            validated_connect_host = validated_ips[0]
        except SSRFBlockedError as exc:
            report.errors.append(str(exc))
            return report
        except (ValueError, UnicodeError) as exc:
            report.errors.append(
                f"Invalid target hostname for {target}: "
                f"{sanitize_display_text(str(exc), max_length=160)}"
            )
            return report
        except socket.gaierror as exc:
            report.errors.append(
                f"DNS resolution failed for {target}: "
                f"{sanitize_display_text(str(exc), max_length=160)}"
            )
            return report

    http_verify_tls = True
    tls_reachable = True

    if scheme == "http":
        report.findings.append(
            build_finding(
                RuleKey.TLS_PLAINTEXT_HTTP,
                language="tls",
                location=Location(target=target, component="Transport"),
                algorithm="HTTP (Plaintext)",
            )
        )
    else:
        try:
            tls_result = probe_tls_endpoint(
                host,
                port,
                timeout=timeout,
                connect_host=validated_connect_host,
            )
        except socket.gaierror as exc:
            tls_reachable = False
            report.errors.append(
                f"DNS resolution failed for {target}: "
                f"{sanitize_display_text(str(exc), max_length=160)}"
            )
        except TimeoutError:
            tls_reachable = False
            report.errors.append(f"TLS connection timed out after {timeout:.1f}s for {target}.")
        except ConnectionRefusedError:
            tls_reachable = False
            report.errors.append(f"Connection refused by {target}.")
        except (ssl.SSLError, OSError, UnicodeError) as exc:
            tls_reachable = False
            report.errors.append(
                f"TLS handshake failed for {target}: "
                f"{sanitize_display_text(str(exc), max_length=160)}"
            )
        else:
            metadata.protocol_version = (
                sanitize_display_text(tls_result.protocol_version, max_length=32)
                if tls_result.protocol_version
                else None
            )
            metadata.cipher_suite = (
                sanitize_display_text(tls_result.cipher_name, max_length=80)
                if tls_result.cipher_name
                else None
            )
            metadata.cipher_bits = tls_result.cipher_bits
            metadata.cert_verified = tls_result.cert_verified
            http_verify_tls = tls_result.cert_verified

            tls_loc = Location(target=target, component="TLS Handshake")

            if not tls_result.cert_verified:
                report.findings.append(
                    build_finding(
                        RuleKey.TLS_CERT_VERIFICATION_FAILED,
                        language="tls",
                        location=Location(target=target, component="X.509 Certificate"),
                        algorithm="X.509",
                        context={
                            "reason": tls_result.verification_error
                            or "Certificate trust or hostname verification failed",
                        },
                    )
                )

            if metadata.protocol_version in _DEPRECATED_TLS_VERSIONS:
                report.findings.append(
                    build_finding(
                        RuleKey.TLS_DEPRECATED_PROTOCOL,
                        language="tls",
                        location=tls_loc,
                        algorithm=metadata.protocol_version or "TLS",
                    )
                )
            elif metadata.protocol_version in {"TLSv1.2", "TLSv1.3"}:
                proto_label = (
                    "TLS 1.3" if metadata.protocol_version == "TLSv1.3" else "TLS 1.2"
                )
                report.assets.append(
                    CryptoAsset(
                        algorithm=proto_label,
                        category=CryptoCategory.PROTOCOL,
                        pqc_status=PQCStatus.QUANTUM_VULNERABLE,
                        location=tls_loc,
                        primitive="transport-protocol",
                    )
                )

            if metadata.cipher_suite:
                assessment = classify_cipher_suite(
                    metadata.cipher_suite,
                    metadata.protocol_version,
                )
                metadata.has_pfs = assessment.has_pfs

                if assessment.weak_reason is not None:
                    report.findings.append(
                        build_finding(
                            RuleKey.TLS_WEAK_CIPHER,
                            language="tls",
                            location=tls_loc,
                            algorithm=metadata.cipher_suite,
                            severity=assessment.weak_severity,
                            context={"reason": assessment.weak_reason},
                        )
                    )
                if not assessment.has_pfs:
                    report.findings.append(
                        build_finding(
                            RuleKey.TLS_NO_PFS,
                            language="tls",
                            location=tls_loc,
                            algorithm=metadata.cipher_suite,
                        )
                    )
                if assessment.is_modern_aead:
                    report.assets.append(
                        CryptoAsset(
                            algorithm=metadata.cipher_suite,
                            category=CryptoCategory.CIPHER,
                            pqc_status=PQCStatus.SAFE,
                            location=tls_loc,
                            primitive="aead-cipher",
                        )
                    )

            if tls_result.cert_der:
                _inspect_certificate(
                    tls_result.cert_der,
                    target=target,
                    report=report,
                    metadata=metadata,
                    now=current_time,
                )

    # Stream passive HTTP GET headers with bounded, same-host manual redirect handling
    if tls_reachable:
        try:
            _fetch_and_inspect_http(
                request_url,
                scheme=scheme,
                host=host,
                port=port,
                target=target,
                timeout=timeout,
                max_redirects=max_redirects,
                http_verify_tls=http_verify_tls,
                allow_private_ips=allow_private_ips,
                report=report,
                metadata=metadata,
                pinned_ip=validated_connect_host,
            )
        except httpx.TimeoutException:
            report.errors.append(f"HTTP request timed out after {timeout:.1f}s for {target}.")
        except httpx.TooManyRedirects:
            report.errors.append(
                f"HTTP request exceeded redirect limit ({max_redirects}) for {target}."
            )
        except (httpx.RequestError, httpx.InvalidURL, UnicodeError) as exc:
            report.errors.append(
                f"HTTP request failed for {target}: {_redact_error_message(str(exc))}"
            )

    return report
