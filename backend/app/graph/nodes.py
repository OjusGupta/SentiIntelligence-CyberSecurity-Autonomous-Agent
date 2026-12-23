"""Deterministic graph node functions for alert analysis."""

import copy
import re
from typing import Any

from app.graph.state import AnalysisState
from app.schemas.alert import ALLOWED_SEVERITIES

_WHITESPACE_RE = re.compile(r"\s+")
_SOURCE_SEP_RE = re.compile(r"[\s\-]+")


def _clean_text(value: str) -> str:
    """Trim outer whitespace and collapse internal whitespace runs."""
    return _WHITESPACE_RE.sub(" ", value).strip()


def _clean_optional_text(value: str | None) -> str | None:
    """Clean an optional string value, returning None if unset or blank."""
    if value is None:
        return None
    cleaned = _clean_text(value)
    return cleaned if cleaned else None


def _normalize_source(source: str) -> str:
    """Normalize source names to lowercase snake_case format."""
    cleaned = _clean_text(source).lower()
    return _SOURCE_SEP_RE.sub("_", cleaned)


def normalize_alert(state: AnalysisState) -> AnalysisState:
    """Deterministically normalize an alert without mutating the original input.

    No LLM is used. The raw event and optional fields are preserved safely.
    """
    original = state.get("original_alert")
    if not isinstance(original, dict):
        return {
            "normalized_alert": None,
            "status": "failed",
            "error": "Missing or invalid 'original_alert' in workflow state.",
        }

    try:
        severity = _clean_text(str(original["severity"])).lower()
        if severity not in ALLOWED_SEVERITIES:
            return {
                "normalized_alert": None,
                "status": "failed",
                "error": f"Unsupported severity value: '{severity}'.",
            }

        raw_event: dict[str, Any] | None = original.get("raw_event")
        raw_event_copy = copy.deepcopy(raw_event) if raw_event is not None else None

        normalized: dict[str, Any] = {
            "alert_id": _clean_text(str(original["alert_id"])),
            "source": _normalize_source(str(original["source"])),
            "timestamp": original["timestamp"],
            "severity": severity,
            "title": _clean_text(str(original["title"])),
            "description": _clean_text(str(original["description"])),
            "source_ip": _clean_optional_text(original.get("source_ip")),
            "destination_ip": _clean_optional_text(original.get("destination_ip")),
            "hostname": _clean_optional_text(original.get("hostname")),
            "raw_event": raw_event_copy,
        }
    except KeyError as exc:
        return {
            "normalized_alert": None,
            "status": "failed",
            "error": f"Missing required alert field: {exc}.",
        }

    return {
        "normalized_alert": normalized,
        "status": "completed",
        "error": None,
    }
