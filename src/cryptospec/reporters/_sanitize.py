"""Shared defensive sanitization helpers for CryptoSpec reporters."""

from __future__ import annotations

import re

from cryptospec.analyzers.rules import sanitize_display_text, sanitize_prompt_path
from cryptospec.analyzers.token_entropy import mask_token
from cryptospec.models import Location, ScanReport

_EMBEDDED_URL_RE = re.compile(r"(?i)\bhttps?://[^\s'\"<>]+")
_MASKED_TOKEN_RE = re.compile(r"^(?:<redacted>|[^\s]{4}\.\.\.[^\s]{4})$")
_BACKTICK_RUN_RE = re.compile(r"`+")
_INLINE_CODE_SPAN_RE = re.compile(r"(`[^`]+`)")
_MD_SPECIAL_RE = re.compile(r"([<>\[\]])")


def _escape_md_specials(text: str) -> str:
    """Escape raw HTML/Markdown angle and square brackets outside code spans."""
    return _MD_SPECIAL_RE.sub(r"\\\1", text)


def redact_url(raw_url: str, *, max_length: int = 160) -> str:
    """Strip credentials, query strings, and fragments from an HTTP(S) URL."""
    stripped = raw_url.strip()
    if not stripped:
        return "<empty>"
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
    return sanitize_display_text(redacted, max_length=max_length) or "<empty>"


def redact_embedded_urls(text: str, *, max_length: int = 512) -> str:
    """Sanitize display text while redacting credentials/queries in any embedded URLs."""
    redacted = _EMBEDDED_URL_RE.sub(lambda m: redact_url(m.group(0)), text)
    return sanitize_display_text(redacted, max_length=max_length)


def sanitize_token_display(value: str | None) -> str:
    """Ensure a token display label is safely redacted/masked and free of control chars."""
    if not value:
        return "<redacted>"
    cleaned = sanitize_display_text(value, max_length=120)
    if not cleaned:
        return "<redacted>"
    if _MASKED_TOKEN_RE.match(cleaned):
        return cleaned
    return mask_token(cleaned)


def sanitize_report_target(report: ScanReport) -> str:
    """Return a sanitized, credential-free target string appropriate for the scan type."""
    if report.scan_type == "token":
        if report.token_metadata is not None:
            return sanitize_token_display(report.token_metadata.masked_token)
        return sanitize_token_display(report.target)
    if report.scan_type == "web":
        if report.tls_metadata is not None and report.tls_metadata.url:
            return redact_url(report.tls_metadata.url)
        return redact_url(report.target)
    if "://" in report.target:
        return redact_url(report.target)
    return sanitize_prompt_path(report.target)


def sanitize_location_target(location: Location, scan_type: str) -> str:
    """Return a sanitized location target string without credentials, tokens, or control chars."""
    if location.file_path:
        return sanitize_prompt_path(location.file_path)
    if location.target:
        if scan_type == "token":
            return sanitize_token_display(location.target)
        if scan_type == "web" or "://" in location.target:
            return redact_url(location.target)
        return sanitize_display_text(location.target, max_length=160) or "<unknown>"
    if location.component:
        return sanitize_display_text(location.component, max_length=120) or "<unknown>"
    return "<unknown>"


def sanitize_markdown_inline(
    value: str,
    *,
    max_length: int = 400,
    preserve_code_spans: bool = True,
) -> str:
    """Sanitize untrusted text for single-line Markdown without control chars or injections."""
    cleaned = redact_embedded_urls(value, max_length=max_length)
    if not preserve_code_spans:
        cleaned = cleaned.replace("`", "'")
        return _escape_md_specials(cleaned)
    # Neutralize triple+ backticks so untrusted text cannot open or close fenced code blocks
    cleaned = _BACKTICK_RUN_RE.sub(lambda m: "'" if len(m.group(0)) >= 3 else m.group(0), cleaned)
    parts = _INLINE_CODE_SPAN_RE.split(cleaned)
    escaped_parts = [
        part if (idx % 2 == 1) else _escape_md_specials(part)
        for idx, part in enumerate(parts)
    ]
    return "".join(escaped_parts)


def sanitize_markdown_code(value: str, *, max_length: int = 160) -> str:
    """Sanitize untrusted text destined for an inline Markdown backtick code span."""
    cleaned = redact_embedded_urls(value, max_length=max_length)
    cleaned = cleaned.replace("`", "'")
    return cleaned or "<unknown>"
