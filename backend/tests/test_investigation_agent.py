"""Unit tests for the deterministic Log Investigation Agent."""

from datetime import datetime, timezone
from typing import Any

from app.agents.investigation_agent import run_investigation


def _base_alert(**overrides: Any) -> dict[str, Any]:
    alert: dict[str, Any] = {
        "alert_id": "ALT-I-001",
        "source": "synthetic_siem",
        "timestamp": datetime(2026, 12, 24, 1, 0, 0, tzinfo=timezone.utc),
        "severity": "medium",
        "title": "Test alert",
        "description": "Synthetic test alert description.",
        "source_ip": "192.0.2.20",
        "destination_ip": None,
        "hostname": "host-01.example.internal",
        "raw_event": {},
    }
    alert.update(overrides)
    return alert


def test_investigation_detects_repeated_failed_logins() -> None:
    alert = _base_alert(
        severity="high",
        raw_event={
            "event_type": "authentication_failure",
            "username": "jdoe_demo",
            "failed_attempts": 8,
        },
    )
    result = run_investigation(alert)

    assert result.insufficient_evidence is False
    finding_types = [f.finding_type for f in result.findings]
    assert "repeated_authentication_failures" in finding_types
    assert "successful_login_after_failures" not in finding_types

    auth_finding = next(f for f in result.findings if f.finding_type == "repeated_authentication_failures")
    assert "8" in auth_finding.description
    assert 0.0 <= auth_finding.confidence <= 1.0
    assert "Observed fact:" in auth_finding.reasoning


def test_investigation_detects_successful_login_after_failures_only_when_explicit() -> None:
    alert = _base_alert(
        severity="medium",
        raw_event={
            "event_type": "login_success",
            "username": "mchen_demo",
            "failed_attempts": 5,
            "successful_login_after_failures": True,
        },
    )
    result = run_investigation(alert)

    finding_types = [f.finding_type for f in result.findings]
    assert "repeated_authentication_failures" in finding_types
    assert "successful_login_after_failures" in finding_types


def test_investigation_extracts_evidence_and_no_unsupported_assumptions() -> None:
    alert = _base_alert(
        destination_ip="198.51.100.200",
        raw_event={
            "event_type": "outbound_transfer",
            "bytes_transferred": 5000,
            "baseline_bytes": 10000,
        },
    )
    result = run_investigation(alert)

    assert any(item["field"] == "raw_event.bytes_transferred" for item in result.evidence_items)
    transfer = next(f for f in result.findings if f.finding_type == "outbound_data_transfer")
    assert "No suspicious intent is inferred" in transfer.reasoning


def test_investigation_identifies_benign_admin_activity() -> None:
    alert = _base_alert(
        raw_event={
            "event_type": "process_start",
            "username": "admin_demo",
            "is_authorized_admin": True,
            "change_ticket": "CHG-000123",
        },
    )
    result = run_investigation(alert)

    finding_types = [f.finding_type for f in result.findings]
    assert "benign_admin_activity" in finding_types


def test_investigation_handles_insufficient_evidence() -> None:
    alert = _base_alert(
        title="Unclear event",
        description="Minimal alert without raw telemetry.",
        raw_event=None,
    )
    result = run_investigation(alert)

    assert result.insufficient_evidence is True
    assert len(result.findings) == 1
    assert result.findings[0].finding_type == "insufficient_evidence"
    assert result.missing_information
