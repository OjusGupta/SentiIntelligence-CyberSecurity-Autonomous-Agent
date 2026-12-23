"""Tests for deterministic normalization and the Phase 3 LangGraph workflow."""

import copy
from datetime import datetime, timezone
from typing import Any

import httpx

from app.config import Settings
from app.graph.nodes import investigate_alert, normalize_alert, triage_alert
from app.graph.workflow import analysis_workflow, build_analysis_workflow
from app.services.threat_intel.service import ThreatIntelService
from app.services.threat_intel.virustotal import VirusTotalProvider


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
    assert result["triage_result"] is not None
    assert result["triage_result"]["category"] == "authentication"
    assert result["investigation_result"] is not None
    assert isinstance(result["findings"], list)
    assert len(result["findings"]) >= 1
    assert isinstance(result["extracted_iocs"], list)
    assert result["enrichment_results"] is not None
    assert result["original_alert"] == snapshot


def test_workflow_preserves_prior_results_on_provider_failure() -> None:
    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("simulated timeout")

    client = httpx.Client(transport=httpx.MockTransport(failing_handler))
    provider = VirusTotalProvider(api_key="test-key", client=client)
    settings = Settings(threat_intel_enabled=True, threat_intel_provider="virustotal")
    service = ThreatIntelService(settings=settings, provider=provider)
    workflow = build_analysis_workflow(threat_intel_service=service)

    original = _make_original_alert()
    original["destination_ip"] = "8.8.8.8"
    result = workflow.invoke({"original_alert": original})

    assert result["status"] == "completed"
    assert result["workflow_status"] == "completed_with_errors"
    assert result["triage_result"] is not None
    assert result["investigation_result"] is not None
    assert len(result["findings"]) >= 1
    assert result["enrichment_results"]["status"] == "unavailable"
    assert result["enrichment_errors"]
    client.close()


def test_downstream_nodes_do_not_fabricate_on_upstream_failure() -> None:
    failed_state = {
        "normalized_alert": None,
        "status": "failed",
        "error": "Normalization failed.",
        "errors": ["Normalization failed."],
    }

    triage_out = triage_alert(failed_state)
    assert triage_out["status"] == "failed"
    assert triage_out["triage_result"] is None

    inv_out = investigate_alert(failed_state)
    assert inv_out["status"] == "failed"
    assert inv_out["investigation_result"] is None
    assert inv_out["findings"] == []


def test_workflow_fails_safely_on_invalid_input() -> None:
    result = analysis_workflow.invoke({"original_alert": {"severity": "invalid"}})

    assert result["status"] == "failed"
    assert result["normalized_alert"] is None
    assert result["triage_result"] is None
    assert result["investigation_result"] is None
    assert result["findings"] == []
    assert result["extracted_iocs"] == []
    assert result["enrichment_results"] is None
    assert result["errors"]
