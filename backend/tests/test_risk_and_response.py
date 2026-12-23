"""Unit tests for Phase 5 evidence correlation, risk assessment, and response planning."""

from app.agents.response_planner import generate_response_plan
from app.services.evidence_correlator import correlate_evidence
from app.services.risk_assessment import assess_risk, classify_score


def test_classify_score_boundaries() -> None:
    assert classify_score(0) == "low"
    assert classify_score(29) == "low"
    assert classify_score(30) == "medium"
    assert classify_score(59) == "medium"
    assert classify_score(60) == "high"
    assert classify_score(79) == "high"
    assert classify_score(80) == "critical"
    assert classify_score(100) == "critical"


def test_correlate_evidence_deduplicates_and_marks_conflicts() -> None:
    triage = {
        "category": "endpoint",
        "original_severity": "high",
        "assessed_severity": "high",
        "confidence": 0.85,
    }
    investigation = {
        "findings": [
            {"finding_type": "endpoint_activity", "description": "Observed powershell.exe", "confidence": 0.75},
            {"finding_type": "endpoint_activity", "description": "Observed powershell.exe", "confidence": 0.75},
            {"finding_type": "benign_admin_activity", "description": "Authorized admin ticket", "confidence": 0.85},
        ]
    }
    iocs = [
        {"normalized_value": "10.0.0.5", "type": "ipv4", "validation_status": "valid_private_or_reserved"},
        {"normalized_value": "8.8.8.8", "type": "ipv4", "validation_status": "valid_external"},
    ]
    enrichment = {
        "results": [
            {
                "indicator": "8.8.8.8",
                "provider": "virustotal",
                "lookup_status": "no_report",
                "error": "No report available.",
            }
        ]
    }

    correlated = correlate_evidence(
        triage_result=triage,
        investigation_result=investigation,
        extracted_iocs=iocs,
        enrichment_results=enrichment,
    )

    # Duplicate endpoint_activity finding must be counted only once.
    endpoint_items = [ev for ev in correlated if ev.evidence_type == "finding:endpoint_activity"]
    assert len(endpoint_items) == 1

    # Benign admin activity conflicts with high triage severity.
    admin_item = next(ev for ev in correlated if ev.evidence_type == "finding:benign_admin_activity")
    assert admin_item.stance == "conflicting"

    # Private IP is context/neutral, never supporting maliciousness.
    priv_item = next(ev for ev in correlated if ev.related_ioc == "10.0.0.5")
    assert priv_item.evidence_category == "context"
    assert priv_item.stance == "neutral"

    # Unavailable TI report is marked unavailable/neutral, never clean.
    ti_item = next(ev for ev in correlated if ev.evidence_type == "threat_intel_unavailable")
    assert ti_item.evidence_category == "unavailable"
    assert ti_item.stance == "neutral"


def test_risk_assessment_low_high_critical_and_determinism() -> None:
    # Low risk (authorized maintenance)
    low_triage = {"category": "endpoint", "original_severity": "medium", "assessed_severity": "low", "confidence": 0.8}
    low_inv = {
        "insufficient_evidence": False,
        "findings": [{"finding_type": "benign_admin_activity", "description": "Authorized ticket", "confidence": 0.85}],
    }
    low_ev = correlate_evidence(triage_result=low_triage, investigation_result=low_inv)
    low_risk = assess_risk(triage_result=low_triage, investigation_result=low_inv, correlated_evidence=low_ev)
    assert low_risk.classification == "low"
    assert low_risk.score == 0  # 10 - 20 clamped to 0
    assert low_risk.mitigating_factors

    # Critical risk (high severity + auth failures + success after failure + malicious TI)
    crit_triage = {"category": "authentication", "original_severity": "critical", "assessed_severity": "critical", "confidence": 0.9}
    crit_inv = {
        "insufficient_evidence": False,
        "findings": [
            {"finding_type": "repeated_authentication_failures", "description": "Observed 8 failed attempts", "confidence": 0.9},
            {"finding_type": "successful_login_after_failures", "description": "Login succeeded after failures", "confidence": 0.9},
        ],
    }
    crit_iocs = [{"normalized_value": "8.8.8.8", "type": "ipv4", "validation_status": "valid_external"}]
    crit_ti = {
        "results": [
            {
                "indicator": "8.8.8.8",
                "provider": "virustotal",
                "lookup_status": "success",
                "malicious_detections": 7,
                "suspicious_detections": 1,
                "harmless_detections": 10,
            }
        ]
    }
    crit_ev = correlate_evidence(
        triage_result=crit_triage,
        investigation_result=crit_inv,
        extracted_iocs=crit_iocs,
        enrichment_results=crit_ti,
    )
    crit_risk_1 = assess_risk(
        triage_result=crit_triage,
        investigation_result=crit_inv,
        extracted_iocs=crit_iocs,
        enrichment_results=crit_ti,
        correlated_evidence=crit_ev,
    )
    crit_risk_2 = assess_risk(
        triage_result=crit_triage,
        investigation_result=crit_inv,
        extracted_iocs=crit_iocs,
        enrichment_results=crit_ti,
        correlated_evidence=crit_ev,
    )
    assert crit_risk_1 == crit_risk_2  # Strictly deterministic
    assert crit_risk_1.classification == "critical"
    assert crit_risk_1.score == 100  # 55 + 30 (capped) + 25 = 110 clamped to 100
    assert crit_risk_1.confidence_level == "high"
    assert crit_risk_1.evidence_references


def test_risk_assessment_ignores_private_and_invalid_iocs_and_missing_ti() -> None:
    triage = {"category": "network", "original_severity": "low", "assessed_severity": "low", "confidence": 0.5}
    inv = {"insufficient_evidence": True, "findings": [{"finding_type": "insufficient_evidence", "description": "None", "confidence": 0.3}]}
    iocs = [
        {"normalized_value": "10.0.0.1", "type": "ipv4", "validation_status": "valid_private_or_reserved"},
        {"normalized_value": "999.1.1.1", "type": "ipv4", "validation_status": "invalid"},
    ]
    ev = correlate_evidence(triage_result=triage, investigation_result=inv, extracted_iocs=iocs, enrichment_results=None)
    risk = assess_risk(triage_result=triage, investigation_result=inv, extracted_iocs=iocs, enrichment_results=None, correlated_evidence=ev)

    assert risk.score == 10
    assert risk.classification == "low"
    assert risk.confidence_level == "medium"


def test_risk_assessment_does_not_double_count_duplicate_findings() -> None:
    triage = {"category": "authentication", "original_severity": "medium", "assessed_severity": "medium", "confidence": 0.8}
    inv = {
        "insufficient_evidence": False,
        "findings": [
            {"finding_type": "repeated_authentication_failures", "description": "8 failures", "confidence": 0.9},
            {"finding_type": "repeated_authentication_failures", "description": "8 failures", "confidence": 0.9},
        ],
    }
    ev = correlate_evidence(triage_result=triage, investigation_result=inv)
    risk = assess_risk(triage_result=triage, investigation_result=inv, correlated_evidence=ev)
    assert risk.score == 37  # 25 + 12 once, NOT 25 + 24


def test_response_planner_requires_human_approval_and_never_executes() -> None:
    triage = {"category": "authentication", "original_severity": "high", "assessed_severity": "high", "confidence": 0.9}
    inv = {
        "insufficient_evidence": False,
        "findings": [
            {"finding_type": "repeated_authentication_failures", "description": "8 failures", "confidence": 0.9},
            {"finding_type": "successful_login_after_failures", "description": "Login succeeded", "confidence": 0.9},
        ],
    }
    ev = correlate_evidence(triage_result=triage, investigation_result=inv)
    risk = assess_risk(triage_result=triage, investigation_result=inv, correlated_evidence=ev)
    recs, approvals = generate_response_plan(
        risk_assessment=risk,
        correlated_evidence=ev,
        triage_result=triage,
        investigation_result=inv,
    )

    assert recs
    assert all(r.execution_status == "not_executed" for r in recs)
    approval_recs = [r for r in recs if r.requires_human_approval]
    assert len(approval_recs) == len(approvals)
    assert len(approvals) >= 1
    assert all(a.status == "pending" for a in approvals)
    assert all(r.supporting_evidence_refs for r in recs)
