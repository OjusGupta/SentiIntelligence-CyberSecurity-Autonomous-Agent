"""Unit tests for the deterministic Alert Triage Agent."""

from datetime import datetime, timezone
from typing import Any

from app.agents.triage_agent import run_triage


def _base_alert(**overrides: Any) -> dict[str, Any]:
    alert: dict[str, Any] = {
        "alert_id": "ALT-T-001",
        "source": "synthetic_siem",
        "timestamp": datetime(2026, 12, 24, 1, 0, 0, tzinfo=timezone.utc),
        "severity": "medium",
        "title": "Generic event",
        "description": "Generic event description.",
        "source_ip": "192.0.2.10",
        "destination_ip": None,
        "hostname": "host-01.example.internal",
        "raw_event": {},
    }
    alert.update(overrides)
    return alert


def test_triage_authentication_alert_and_missing_info() -> None:
    alert = _base_alert(
        severity="high",
        description="Multiple failed login attempts detected.",
        raw_event={"failed_attempts": 8, "event_type": "authentication_failure"},
    )
    result = run_triage(alert)

    assert result.category == "authentication"
    assert result.original_severity == "high"
    assert result.assessed_severity == "high"
    assert 0.0 <= result.confidence <= 1.0
    assert "failed_attempts=8" in result.suspicious_indicators
    assert any("successful login" in item.lower() for item in result.missing_information)
    assert any("reputation" in item.lower() for item in result.missing_information)


def test_triage_network_alert() -> None:
    alert = _base_alert(
        severity="medium",
        title="Outbound firewall block",
        description="Blocked suspicious network connection on port 4444.",
        destination_ip="198.51.100.50",
        raw_event={"event_type": "firewall_block", "destination_port": 4444},
    )
    result = run_triage(alert)

    assert result.category == "network"
    assert result.original_severity == "medium"
    assert result.assessed_severity == "medium"
    assert "destination_port=4444" in result.suspicious_indicators


def test_triage_endpoint_alert() -> None:
    alert = _base_alert(
        severity="high",
        title="PowerShell execution",
        description="Process started on endpoint.",
        raw_event={"event_type": "process_start", "process_name": "powershell.exe"},
    )
    result = run_triage(alert)

    assert result.category == "endpoint"
    assert result.assessed_severity == "high"
    assert "process_name=powershell.exe" in result.suspicious_indicators


def test_triage_preserves_original_severity_on_escalation() -> None:
    alert = _base_alert(
        severity="low",
        title="Login burst",
        description="Repeated failures followed by login.",
        raw_event={
            "event_type": "login_success",
            "failed_attempts": 6,
            "successful_login_after_failures": True,
        },
    )
    result = run_triage(alert)

    assert result.category == "authentication"
    assert result.original_severity == "low"
    assert result.assessed_severity == "high"
    assert "differs from original severity" in result.explanation


def test_triage_downgrades_explicit_authorized_admin_activity() -> None:
    alert = _base_alert(
        severity="medium",
        title="Scheduled admin task",
        description="Planned maintenance script execution.",
        raw_event={"event_type": "process_start", "is_authorized_admin": True},
    )
    result = run_triage(alert)

    assert result.original_severity == "medium"
    assert result.assessed_severity == "low"
    assert "authorized" in result.reasons[-1].lower()


def test_triage_unknown_alert_classification() -> None:
    alert = _base_alert(
        severity="low",
        title="Opaque telemetry item",
        description="No recognizable keywords present.",
        source_ip=None,
        hostname=None,
        raw_event=None,
    )
    result = run_triage(alert)

    assert result.category == "unknown"
    assert result.original_severity == "low"
    assert result.assessed_severity == "low"
    assert any("event_type" in item for item in result.missing_information)
