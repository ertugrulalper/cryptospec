"""Structured JSON reporter emitting indented ScanReport JSON for CI and scripting."""

from __future__ import annotations

from cryptospec.models import ScanReport


def render_json_report(report: ScanReport) -> str:
    """Serialize a ScanReport to cleanly indented UTF-8 JSON."""
    return report.model_dump_json(indent=2)
