"""Shared LangGraph state definitions for SentinelX alert analysis."""

from typing import Any, TypedDict


class AnalysisState(TypedDict, total=False):
    """Typed state passed through the alert analysis workflow."""

    # Phase 1 fields (preserved)
    original_alert: dict[str, Any]
    normalized_alert: dict[str, Any] | None
    status: str
    error: str | None

    # Phase 2 fields
    triage_result: dict[str, Any] | None
    investigation_result: dict[str, Any] | None
    findings: list[dict[str, Any]]
    errors: list[str]
