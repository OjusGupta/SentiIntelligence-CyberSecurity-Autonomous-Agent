"""Shared LangGraph state definitions for SentinelX alert analysis."""

from typing import Any, TypedDict


class AnalysisState(TypedDict, total=False):
    """Typed state passed through the alert analysis workflow."""

    original_alert: dict[str, Any]
    normalized_alert: dict[str, Any] | None
    status: str
    error: str | None
