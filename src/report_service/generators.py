from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from .context import current_settings

#: Generators receive (report_key, pinned_settings) and return at least a summary.
ReportGenerator = Callable[[str, dict[str, Any]], dict[str, Any]]


def stable_generator(report_key: str, settings: dict[str, Any]) -> dict[str, Any]:
    """
    The rollback-safe version.

    It renders its summary purely from the settings snapshot pinned to the job, so two
    jobs on the same key never silently diverge just because shared settings moved.
    """
    prefix = settings.get("summary_prefix", "stable")
    return {
        "summary": f"{prefix} report for {report_key}",
        "format": settings.get("format", "plain"),
    }


def new_generator(report_key: str, settings: dict[str, Any]) -> dict[str, Any]:
    """The experimental version: a different summary layout and richer payload."""
    prefix = settings.get("summary_prefix", "new")
    detail = settings.get("detail_level", "standard")
    return {
        "summary": f"[{prefix}] enhanced {report_key} ({detail})",
        "format": settings.get("format", "rich"),
        "detail_level": detail,
    }


def slow_generator(report_key: str, settings: dict[str, Any]) -> dict[str, Any]:
    """
    Wraps any effective settings to emulate a long running report.

    The sleep duration itself comes from the pinned settings, proving mid-flight
    changes to shared settings cannot reach a job that was already accepted.
    """
    hold_seconds = float(settings.get("hold_seconds", 0.0))
    if hold_seconds:
        time.sleep(hold_seconds)

    # Read through the context helper as a real implementation would.
    observed = current_settings()
    return {
        "summary": f"slow report for {report_key}",
        "observed_prefix": observed.get("summary_prefix"),
    }
