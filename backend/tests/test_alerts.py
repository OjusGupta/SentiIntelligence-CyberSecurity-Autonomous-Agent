"""Tests for the health and alert analysis API endpoints."""

from typing import Any

import httpx
from fastapi.testclient import TestClient

from app.api.routes import alerts as alerts_route
from app.graph.workflow import build_analysis_workflow
from app.main import app
from app.config import Settings
from app.services.threat_intel.service import ThreatIntelService
from app.services.threat_intel.virustotal import VirusTotalProvider

client = TestClient(app)


def _sample_alert_payload(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "alert_id": "  ALT-1001  ",
        "source": "  CrowdStrike   Falcon-EDR ",
        "timestamp": "2026-12-24T01:30:00Z",
        "severity": "  HIGH ",
        "title": "  Suspicious   PowerShell Execution  ",
        "description": "  Encoded command observed   on endpoint.  ",
        "source_ip": "  192.0.2.10 ",
        "destination_ip": " 198.51.100.42  ",
        "hostname": "  wkst-01.corp.local  ",
        "raw_event": {
            "event_type": "process_start",
            "command_line": "powershell.exe -NoProfile",
            "nested": {"pid": 4242},
        },
    }
    payload.update(overrides)
    return payload


def test_health_endpoint() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "SentinelX"
    assert body["version"] == "0.1.0"


def test_analyze_valid_alert() -> None:
    payload = _sample_alert_payload()
    response = client.post("/api/v1/alerts/analyze", json=payload)
    assert response.status_code == 200

    body = response.json()
    assert body["alert_id"] == "ALT-1001"
    assert body["status"] == "completed"
    assert "message" in body

    normalized = body["normalized_alert"]
    assert normalized["alert_id"] == "ALT-1001"
    assert normalized["source"] == "crowdstrike_falcon_edr"
    assert normalized["severity"] == "high"
    assert normalized["title"] == "Suspicious PowerShell Execution"
    assert normalized["description"] == "Encoded command observed on endpoint."
    assert normalized["source_ip"] == "192.0.2.10"
    assert normalized["destination_ip"] == "198.51.100.42"
    assert normalized["hostname"] == "wkst-01.corp.local"
    assert normalized["raw_event"] == payload["raw_event"]

    # Phase 2 structured outputs
    assert body["triage"]["category"] == "endpoint"
    assert body["triage"]["original_severity"] == "high"
    assert body["triage"]["assessed_severity"] == "high"
    assert "summary" in body["investigation"]
    assert isinstance(body["findings"], list)
    assert len(body["findings"]) >= 1
    assert body["findings"][0]["finding_type"] == "endpoint_activity"

    # Phase 3 structured outputs (disabled by default)
    assert isinstance(body["extracted_iocs"], list)
    assert body["threat_intelligence"]["enabled"] is False
    assert body["threat_intelligence"]["status"] == "skipped"

    # Phase 4 orchestration outputs
    assert body["workflow_status"] == "completed"
    assert isinstance(body["execution_trace"], list)
    assert len(body["execution_trace"]) >= 5
    assert isinstance(body["supervisor_decisions"], list)
    assert body["supervisor_decisions"][-1]["next_node"] == "finalize"
    assert "triage_agent" in body["completed_agents"]
    assert "investigation_agent" in body["completed_agents"]
    assert "ioc_extraction" in body["completed_agents"]
    assert "evidence_correlation" in body["completed_agents"]
    assert "risk_assessment" in body["completed_agents"]
    assert "response_planning" in body["completed_agents"]
    assert isinstance(body["agent_summaries"], dict)

    # Phase 5 risk assessment & response planning outputs
    assert isinstance(body["correlated_evidence"], list)
    assert body["risk_assessment_status"] == "completed"
    assert 0 <= body["risk_assessment"]["score"] <= 100
    assert body["risk_assessment"]["classification"] in {"low", "medium", "high", "critical"}
    assert 0.0 <= body["risk_assessment"]["confidence"] <= 1.0
    assert isinstance(body["response_recommendations"], list)
    assert isinstance(body["approval_records"], list)
    assert all(r["execution_status"] == "not_executed" for r in body["response_recommendations"])


def test_analyze_alert_with_mocked_enrichment(monkeypatch: Any) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 4,
                            "suspicious": 0,
                            "harmless": 40,
                            "undetected": 5,
                        },
                        "reputation": -5,
                        "country": "DE",
                        "asn": 64496,
                    }
                }
            },
        )

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    provider = VirusTotalProvider(api_key="never-leak-this-key", client=mock_client)
    settings = Settings(threat_intel_enabled=True, threat_intel_provider="virustotal")
    service = ThreatIntelService(settings=settings, provider=provider)
    monkeypatch.setattr(alerts_route, "analysis_workflow", build_analysis_workflow(service))

    payload = _sample_alert_payload(destination_ip="8.8.8.8")
    response = client.post("/api/v1/alerts/analyze", json=payload)
    assert response.status_code == 200

    raw_text = response.text
    assert "never-leak-this-key" not in raw_text

    ti = response.json()["threat_intelligence"]
    assert ti["enabled"] is True
    assert ti["enriched_count"] == 1
    assert ti["status"] == "completed"
    mock_client.close()


def test_analyze_alert_preserves_missing_optional_fields() -> None:
    payload = {
        "alert_id": "ALT-1002",
        "source": "Splunk",
        "timestamp": "2026-12-24T01:35:00Z",
        "severity": "low",
        "title": "Informational login",
        "description": "Routine authentication event.",
    }
    response = client.post("/api/v1/alerts/analyze", json=payload)
    assert response.status_code == 200

    body = response.json()
    normalized = body["normalized_alert"]
    assert normalized["source_ip"] is None
    assert normalized["destination_ip"] is None
    assert normalized["hostname"] is None
    assert normalized["raw_event"] is None
    assert body["investigation"]["insufficient_evidence"] is True
    assert body["extracted_iocs"] == []


def test_analyze_alert_rejects_invalid_severity() -> None:
    payload = _sample_alert_payload(severity="urgent")
    response = client.post("/api/v1/alerts/analyze", json=payload)
    assert response.status_code == 422


def test_analyze_alert_rejects_missing_mandatory_fields() -> None:
    payload = {
        "source": "Splunk",
        "severity": "medium",
    }
    response = client.post("/api/v1/alerts/analyze", json=payload)
    assert response.status_code == 422
    missing_fields = {err["loc"][-1] for err in response.json()["detail"]}
    assert {"alert_id", "timestamp", "title", "description"}.issubset(missing_fields)


def test_analyze_alert_rejects_blank_mandatory_fields() -> None:
    payload = _sample_alert_payload(title="   ")
    response = client.post("/api/v1/alerts/analyze", json=payload)
    assert response.status_code == 422


def test_swagger_docs_accessible() -> None:
    response = client.get("/docs")
    assert response.status_code == 200
    assert "Swagger UI" in response.text

    openapi_response = client.get("/openapi.json")
    assert openapi_response.status_code == 200
    paths = openapi_response.json()["paths"]
    assert "/health" in paths
    assert "/api/v1/alerts/analyze" in paths


def test_cors_allows_configured_frontend_origin() -> None:
    response = client.options(
        "/api/v1/alerts/analyze",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "Content-Type",
        },
    )
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert "access-control-allow-credentials" not in response.headers
