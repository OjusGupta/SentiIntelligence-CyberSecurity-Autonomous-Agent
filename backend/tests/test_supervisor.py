"""Unit and integration tests for the Phase 4 Supervisor Agent and orchestration."""

from datetime import datetime, timezone
from typing import Any

import httpx

from app.agents.supervisor_agent import decide_next_step
from app.config import Settings
from app.graph.edges import route_from_supervisor
from app.graph.workflow import build_analysis_workflow
from app.services.threat_intel.service import ThreatIntelService
from app.services.threat_intel.virustotal import VirusTotalProvider


def _normalized_alert(**overrides: Any) -> dict[str, Any]:
    alert: dict[str, Any] = {
        "alert_id": "ALT-SUP-001",
        "source": "synthetic_siem",
        "timestamp": datetime(2026, 12, 24, 2, 0, 0, tzinfo=timezone.utc),
        "severity": "high",
        "title": "Outbound connection check",
        "description": "Traffic to 8.8.8.8 observed.",
        "source_ip": "10.0.0.15",
        "destination_ip": "8.8.8.8",
        "hostname": "host-01.example.internal",
        "raw_event": {"event_type": "firewall_block", "destination_port": 443},
    }
    alert.update(overrides)
    return alert


def test_supervisor_routing_sequence_with_external_ioc() -> None:
    state: dict[str, Any] = {
        "status": "completed",
        "normalized_alert": _normalized_alert(),
        "completed_agents": ["normalize_alert"],
        "skipped_agents": [],
        "failed_agents": [],
        "retry_counts": {},
        "supervisor_step_count": 0,
    }

    d1 = decide_next_step(state, threat_intel_enabled=True)
    assert d1.next_node == "triage"

    state["completed_agents"].append("triage_agent")
    state["supervisor_step_count"] = d1.step
    d2 = decide_next_step(state, threat_intel_enabled=True)
    assert d2.next_node == "investigation"

    state["completed_agents"].append("investigation_agent")
    state["supervisor_step_count"] = d2.step
    d3 = decide_next_step(state, threat_intel_enabled=True)
    assert d3.next_node == "ioc_extraction"

    state["completed_agents"].append("ioc_extraction")
    state["extracted_iocs"] = [
        {"normalized_value": "8.8.8.8", "validation_status": "valid_external"}
    ]
    state["supervisor_step_count"] = d3.step
    d4 = decide_next_step(state, threat_intel_enabled=True)
    assert d4.next_node == "threat_intelligence"

    state["completed_agents"].append("threat_intelligence_enrichment")
    state["supervisor_step_count"] = d4.step
    d5 = decide_next_step(state, threat_intel_enabled=True)
    assert d5.next_node == "evidence_correlation"

    state["completed_agents"].append("evidence_correlation")
    state["supervisor_step_count"] = d5.step
    d6 = decide_next_step(state, threat_intel_enabled=True)
    assert d6.next_node == "risk_assessment"

    state["completed_agents"].append("risk_assessment")
    state["supervisor_step_count"] = d6.step
    d7 = decide_next_step(state, threat_intel_enabled=True)
    assert d7.next_node == "response_planning"

    state["completed_agents"].append("response_planning")
    state["supervisor_step_count"] = d7.step
    d8 = decide_next_step(state, threat_intel_enabled=True)
    assert d8.next_node == "finalize"


def test_supervisor_skips_threat_intel_when_no_external_iocs() -> None:
    state: dict[str, Any] = {
        "status": "completed",
        "normalized_alert": _normalized_alert(destination_ip="10.0.0.20"),
        "completed_agents": ["normalize_alert", "triage_agent", "investigation_agent", "ioc_extraction"],
        "extracted_iocs": [
            {"normalized_value": "10.0.0.20", "validation_status": "valid_private_or_reserved"}
        ],
        "skipped_agents": [],
        "failed_agents": [],
        "retry_counts": {},
        "supervisor_step_count": 3,
    }
    decision = decide_next_step(state, threat_intel_enabled=True)
    assert decision.next_node == "evidence_correlation"
    assert "no externally queryable" in decision.reason.lower()


def test_supervisor_skips_threat_intel_when_disabled() -> None:
    state: dict[str, Any] = {
        "status": "completed",
        "normalized_alert": _normalized_alert(),
        "completed_agents": ["normalize_alert", "triage_agent", "investigation_agent", "ioc_extraction"],
        "extracted_iocs": [{"normalized_value": "8.8.8.8", "validation_status": "valid_external"}],
        "skipped_agents": [],
        "failed_agents": [],
        "retry_counts": {},
        "supervisor_step_count": 3,
    }
    decision = decide_next_step(state, threat_intel_enabled=False)
    assert decision.next_node == "evidence_correlation"
    assert "disabled" in decision.reason.lower()


def test_supervisor_prevents_duplicate_execution() -> None:
    state: dict[str, Any] = {
        "status": "completed",
        "normalized_alert": _normalized_alert(),
        "completed_agents": [
            "normalize_alert",
            "triage_agent",
            "investigation_agent",
            "ioc_extraction",
            "threat_intelligence_enrichment",
            "evidence_correlation",
            "risk_assessment",
            "response_planning",
        ],
        "skipped_agents": [],
        "failed_agents": [],
        "retry_counts": {},
        "supervisor_step_count": 4,
    }
    decision = decide_next_step(state, threat_intel_enabled=True)
    assert decision.next_node == "finalize"


def test_supervisor_enforces_max_steps_limit() -> None:
    state: dict[str, Any] = {
        "status": "completed",
        "normalized_alert": _normalized_alert(),
        "completed_agents": ["normalize_alert"],
        "skipped_agents": [],
        "failed_agents": [],
        "retry_counts": {},
        "supervisor_step_count": 5,
    }
    decision = decide_next_step(state, max_steps=5)
    assert decision.next_node == "finalize"
    assert "maximum supervisor step limit" in decision.reason.lower()


def test_supervisor_bounded_retry_behavior() -> None:
    state: dict[str, Any] = {
        "status": "completed",
        "normalized_alert": _normalized_alert(),
        "completed_agents": ["normalize_alert", "triage_agent", "investigation_agent", "ioc_extraction"],
        "extracted_iocs": [{"normalized_value": "8.8.8.8", "validation_status": "valid_external"}],
        "skipped_agents": [],
        "failed_agents": ["threat_intelligence_enrichment"],
        "retry_counts": {"threat_intelligence_enrichment": 0},
        "supervisor_step_count": 4,
    }

    # First retry allowed (0 < max_retries=1).
    d1 = decide_next_step(state, max_retries=1, threat_intel_enabled=True)
    assert d1.next_node == "threat_intelligence"
    assert "retrying" in d1.reason.lower()

    # After retry fails (retry_count == 1 == max_retries), proceed to evidence_correlation
    # so optional enrichment failure does not block risk assessment.
    state["retry_counts"]["threat_intelligence_enrichment"] = 1
    d2 = decide_next_step(state, max_retries=1, threat_intel_enabled=True)
    assert d2.next_node == "evidence_correlation"


def test_supervisor_finalizes_on_normalization_failure() -> None:
    state: dict[str, Any] = {
        "status": "failed",
        "normalized_alert": None,
        "failed_agents": ["normalize_alert"],
        "supervisor_step_count": 0,
    }
    decision = decide_next_step(state)
    assert decision.next_node == "finalize"


def test_route_from_supervisor_defaults_to_finalize() -> None:
    assert route_from_supervisor({"next_node": "triage"}) == "triage"
    assert route_from_supervisor({"next_node": "unknown_node"}) == "finalize"
    assert route_from_supervisor({}) == "finalize"


def test_end_to_end_workflow_trace_and_order() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 1,
                            "suspicious": 0,
                            "harmless": 45,
                            "undetected": 5,
                        },
                        "reputation": -1,
                    }
                }
            },
        )

    client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = VirusTotalProvider(api_key="never-expose-this", client=client)
    settings = Settings(threat_intel_enabled=True, threat_intel_provider="virustotal")
    service = ThreatIntelService(settings=settings, provider=provider)
    workflow = build_analysis_workflow(threat_intel_service=service, max_retries=1)

    result = workflow.invoke(
        {"original_alert": _normalized_alert()},
        config={"recursion_limit": 50},
    )

    assert result["workflow_status"] == "completed"
    trace_names = [item["agent_name"] for item in result["execution_trace"]] if "execution_trace" in result else [
        item["agent_name"] for item in result["execution_history"]
    ]
    assert trace_names == [
        "normalize_alert",
        "triage_agent",
        "investigation_agent",
        "ioc_extraction",
        "threat_intelligence_enrichment",
        "evidence_correlation",
        "risk_assessment",
        "response_planning",
        "finalize",
    ]
    assert [d["next_node"] for d in result["supervisor_decisions"]] == [
        "triage",
        "investigation",
        "ioc_extraction",
        "threat_intelligence",
        "evidence_correlation",
        "risk_assessment",
        "response_planning",
        "finalize",
    ]
    assert "never-expose-this" not in str(result["execution_history"])
    client.close()


def test_end_to_end_retry_and_preserve_prior_results_on_failure() -> None:
    attempts = 0

    def flaky_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(503, json={"error": {"message": "down"}})

    client = httpx.Client(transport=httpx.MockTransport(flaky_handler))
    provider = VirusTotalProvider(api_key="never-expose-this", max_retries=0, client=client)
    settings = Settings(threat_intel_enabled=True, threat_intel_provider="virustotal")
    service = ThreatIntelService(settings=settings, provider=provider)
    workflow = build_analysis_workflow(threat_intel_service=service, max_retries=1)

    result = workflow.invoke(
        {"original_alert": _normalized_alert()},
        config={"recursion_limit": 50},
    )

    # Initial attempt + 1 supervisor retry = 2 calls
    assert attempts == 2
    assert result["status"] == "completed"
    assert result["workflow_status"] == "completed_with_errors"
    assert result["triage_result"] is not None
    assert result["investigation_result"] is not None
    assert "triage_agent" in result["completed_agents"]
    assert "investigation_agent" in result["completed_agents"]
    assert "threat_intelligence_enrichment" in result["failed_agents"]
    assert "never-expose-this" not in str(result["execution_history"])
    client.close()
