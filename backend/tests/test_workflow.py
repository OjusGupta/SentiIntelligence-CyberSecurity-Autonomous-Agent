"""Tests for deterministic normalization and the LangGraph workflow."""

import copy
from datetime import datetime, timezone
from typing import Any

from app.graph.nodes import normalize_alert
from app.graph.workflow import analysis_workflow


def _make_original_alert() -> dict[str, Any]:
    return {
        "alert_id": "  ALT-2001  ",
        "source": "  Microsoft   Defender-Endpoint ",
        "timestamp": datetime(2026, 12, 24, 1, 40, 0, tzinfo=timezone.utc),
        "severity": "  CRITICAL ",
        "title": "  Possible   Credential   Dumping  ",
        "description": "  LSASS memory access   detected. ",
        "source_ip": " 10.0.0.15  ",
        "destination_ip": None,
        "hostname": "  srv-auth-01  ",
        "raw_event": {
            "event_id": 4656,
            "details": {"target": "lsass.exe"},
        },
    }


def test_normalize_alert_cleans_and_preserves_fields() -> None:
    original = _make_original_alert()
    snapshot = copy.deepcopy(original)

    result = normalize_alert({"original_alert": original})

    assert result["status"] == "completed"
    assert result["error"] is None

    normalized = result["normalized_alert"]
    assert normalized is not None
    assert normalized["alert_id"] == "ALT-2001"
    assert normalized["source"] == "microsoft_defender_endpoint"
    assert normalized["severity"] == "critical"
    assert normalized["title"] == "Possible Credential Dumping"
    assert normalized["description"] == "LSASS memory access detected."
    assert normalized["source_ip"] == "10.0.0.15"
    assert normalized["destination_ip"] is None
    assert normalized["hostname"] == "srv-auth-01"
    assert normalized["raw_event"] == snapshot["raw_event"]

    # Ensure original input was never mutated
    assert original == snapshot

    # Ensure raw_event is a deep copy
    assert normalized["raw_event"] is not None
    normalized["raw_event"]["details"]["target"] = "modified"
    assert original["raw_event"]["details"]["target"] == "lsass.exe"


def test_normalize_alert_handles_invalid_severity() -> None:
    original = _make_original_alert()
    original["severity"] = "severe"

    result = normalize_alert({"original_alert": original})

    assert result["status"] == "failed"
    assert result["normalized_alert"] is None
    assert result["error"] is not None
    assert "severe" in result["error"]


def test_normalize_alert_handles_missing_original_alert() -> None:
    result = normalize_alert({})

    assert result["status"] == "failed"
    assert result["normalized_alert"] is None
    assert result["error"] is not None


def test_langgraph_workflow_execution() -> None:
    original = _make_original_alert()
    snapshot = copy.deepcopy(original)

    result = analysis_workflow.invoke({"original_alert": original})

    assert result["status"] == "completed"
    assert result["error"] is None
    assert result["normalized_alert"] is not None
    assert result["normalized_alert"]["severity"] == "critical"
    assert result["normalized_alert"]["source"] == "microsoft_defender_endpoint"
    assert result["original_alert"] == snapshot
