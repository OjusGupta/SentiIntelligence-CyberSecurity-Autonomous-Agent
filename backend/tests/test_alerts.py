"""Tests for the health and alert analysis API endpoints."""

from typing import Any

from fastapi.testclient import TestClient

from app.main import app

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
