"""Deterministic, explainable incident risk assessment engine (Phase 5).

Risk Scoring Formula (version 1.0.0) — clamped to [0, 100]:
    score = base_severity_points
          + finding_points        (deduplicated by finding_type, capped at +30)
          + threat_intel_points   (single highest valid external report, capped at +25)
          - mitigating_points     (explicit benign/admin context or clean TI report)

Default thresholds (centralized in ``RiskThresholds``):
    - critical: 80-100
    - high:     60-79
    - medium:   30-59
    - low:       0-29

Confidence is calculated SEPARATELY from risk score and measures the quality,
independence, and consistency of the available evidence.
"""

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.services.evidence_correlator import CorrelatedEvidence

RiskClassification = Literal["low", "medium", "high", "critical"]
ConfidenceLevel = Literal["low", "medium", "high"]

ASSESSMENT_VERSION = "1.0.0"


class RiskThresholds(BaseModel):
    """Centralized, configurable risk classification thresholds."""

    critical_min: int = Field(default=80, ge=1, le=100)
    high_min: int = Field(default=60, ge=1, le=99)
    medium_min: int = Field(default=30, ge=1, le=98)


DEFAULT_RISK_THRESHOLDS = RiskThresholds()

_BASE_SEVERITY_POINTS: dict[str, int] = {
    "low": 10,
    "medium": 25,
    "high": 40,
    "critical": 55,
}

_FINDING_POINTS_CAP = 30
_THREAT_INTEL_POINTS_CAP = 25


class ScoreFactor(BaseModel):
    """Single explainable contribution or mitigation applied to the risk score."""

    factor: str = Field(..., min_length=1, description="Short factor identifier.")
    points: int = Field(..., description="Signed point contribution applied to the score.")
    reason: str = Field(..., min_length=1, description="Explanation of why this factor applied.")
    evidence_ref: str | None = Field(default=None, description="Related correlated evidence ID.")


class RiskAssessment(BaseModel):
    """Structured, deterministic risk assessment separate from confidence."""

    score: int = Field(..., ge=0, le=100, description="Risk score in [0, 100].")
    classification: RiskClassification = Field(..., description="low, medium, high, or critical.")
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Assessment confidence based on evidence independence and consistency.",
    )
    confidence_level: ConfidenceLevel = Field(..., description="low, medium, or high confidence.")
    confidence_explanation: str = Field(..., min_length=1)
    contributing_factors: list[ScoreFactor] = Field(default_factory=list)
    mitigating_factors: list[ScoreFactor] = Field(default_factory=list)
    evidence_references: list[str] = Field(default_factory=list)
    explanation: str = Field(..., min_length=1)
    assessment_version: str = Field(default=ASSESSMENT_VERSION)


def classify_score(score: int, thresholds: RiskThresholds = DEFAULT_RISK_THRESHOLDS) -> RiskClassification:
    """Map a numeric score in [0, 100] to a risk classification."""
    if score >= thresholds.critical_min:
        return "critical"
    if score >= thresholds.high_min:
        return "high"
    if score >= thresholds.medium_min:
        return "medium"
    return "low"


def _compute_confidence(
    *,
    triage_result: dict[str, Any] | None,
    investigation_result: dict[str, Any] | None,
    extracted_iocs: list[dict[str, Any]] | None,
    enrichment_results: dict[str, Any] | None,
    correlated_evidence: list[CorrelatedEvidence],
) -> tuple[float, ConfidenceLevel, str]:
    """Compute evidence confidence independently from risk score."""
    score = 0.25
    notes: list[str] = ["base confidence (+0.25)"]

    if isinstance(triage_result, dict):
        score += 0.15
        notes.append("triage classification present (+0.15)")

    has_actionable_finding = False
    has_insufficient = False
    if isinstance(investigation_result, dict):
        has_insufficient = bool(investigation_result.get("insufficient_evidence"))
        findings = investigation_result.get("findings") or []
        has_actionable_finding = any(
            isinstance(f, dict) and f.get("finding_type") != "insufficient_evidence"
            for f in findings
        )
        if has_actionable_finding:
            score += 0.20
            notes.append("structured investigation finding present (+0.20)")
        elif has_insufficient:
            score -= 0.10
            notes.append("investigation reported insufficient evidence (-0.10)")

    valid_iocs = [
        item
        for item in (extracted_iocs or [])
        if isinstance(item, dict) and item.get("validation_status") in {"valid_external", "valid_private_or_reserved"}
    ]
    if valid_iocs:
        score += 0.15
        notes.append("validated IOC telemetry present (+0.15)")

    has_ti_report = False
    if isinstance(enrichment_results, dict):
        has_ti_report = any(
            isinstance(r, dict) and r.get("lookup_status") == "success"
            for r in (enrichment_results.get("results") or [])
        )
        if has_ti_report:
            score += 0.20
            notes.append("external threat intelligence report retrieved (+0.20)")
        else:
            notes.append("no external threat intelligence report available (+0.00)")

    has_conflict = any(ev.stance == "conflicting" for ev in correlated_evidence)
    if has_conflict:
        score -= 0.15
        notes.append("conflicting evidence detected (-0.15)")

    confidence = round(min(max(score, 0.10), 1.00), 2)
    if confidence >= 0.75:
        level: ConfidenceLevel = "high"
    elif confidence >= 0.45:
        level = "medium"
    else:
        level = "low"

    explanation = f"Confidence '{level}' ({confidence}): " + "; ".join(notes) + "."
    return confidence, level, explanation


def assess_risk(
    *,
    triage_result: dict[str, Any] | None = None,
    investigation_result: dict[str, Any] | None = None,
    extracted_iocs: list[dict[str, Any]] | None = None,
    enrichment_results: dict[str, Any] | None = None,
    correlated_evidence: list[CorrelatedEvidence] | None = None,
    thresholds: RiskThresholds = DEFAULT_RISK_THRESHOLDS,
) -> RiskAssessment:
    """Compute a deterministic, explainable RiskAssessment from correlated analysis data."""
    evidence_list = list(correlated_evidence or [])
    contributing: list[ScoreFactor] = []
    mitigating: list[ScoreFactor] = []
    evidence_refs: list[str] = []

    def _ref_for_prefix(prefix: str) -> str | None:
        for ev in evidence_list:
            if ev.evidence_type.startswith(prefix):
                return ev.evidence_id
        return None

    # 1. Base score from assessed severity (fallback to original severity).
    raw_severity = "low"
    if isinstance(triage_result, dict):
        raw_severity = str(
            triage_result.get("assessed_severity") or triage_result.get("original_severity") or "low"
        ).lower()
    base_points = _BASE_SEVERITY_POINTS.get(raw_severity, 10)
    triage_ref = _ref_for_prefix("triage_classification")
    if triage_ref:
        evidence_refs.append(triage_ref)
    contributing.append(
        ScoreFactor(
            factor="base_severity",
            points=base_points,
            reason=f"Base score from assessed severity '{raw_severity}'.",
            evidence_ref=triage_ref,
        )
    )

    # 2. Investigation findings (deduplicated by finding_type, capped at +30).
    seen_findings: set[str] = set()
    finding_total = 0
    if isinstance(investigation_result, dict):
        for finding in investigation_result.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            ftype = str(finding.get("finding_type", ""))
            if not ftype or ftype in seen_findings:
                continue
            seen_findings.add(ftype)
            desc = str(finding.get("description", ""))
            ev_ref = _ref_for_prefix(f"finding:{ftype}")
            if ev_ref and ev_ref not in evidence_refs:
                evidence_refs.append(ev_ref)

            if ftype == "benign_admin_activity":
                mitigating.append(
                    ScoreFactor(
                        factor="benign_admin_activity",
                        points=-20,
                        reason="Explicit authorized administrative context mitigates assessed risk.",
                        evidence_ref=ev_ref,
                    )
                )
                continue

            pts = 0
            reason = ""
            if ftype == "successful_login_after_failures":
                pts = 20
                reason = "Explicitly observed successful login following failed attempts."
            elif ftype == "repeated_authentication_failures":
                pts = 12
                reason = "Repeated failed authentication attempts observed."
            elif ftype == "outbound_data_transfer":
                if "exceeding" in desc.lower() or "threshold" in desc.lower():
                    pts = 15
                    reason = "Outbound transfer exceeded baseline or review threshold."
            elif ftype == "endpoint_activity":
                pts = 12
                reason = "Notable endpoint process telemetry observed."

            if pts > 0 and finding_total < _FINDING_POINTS_CAP:
                applied = min(pts, _FINDING_POINTS_CAP - finding_total)
                finding_total += applied
                contributing.append(
                    ScoreFactor(
                        factor=ftype,
                        points=applied,
                        reason=reason,
                        evidence_ref=ev_ref,
                    )
                )

    # 3. Threat intelligence observations (single strongest valid external report, capped at +25).
    best_ti_positive: ScoreFactor | None = None
    best_ti_clean: ScoreFactor | None = None
    if isinstance(enrichment_results, dict):
        for res in enrichment_results.get("results") or []:
            if not isinstance(res, dict) or res.get("lookup_status") != "success":
                continue
            indicator = str(res.get("indicator", ""))
            mal = res.get("malicious_detections")
            susp = res.get("suspicious_detections")
            harm = res.get("harmless_detections")
            mal_n = int(mal) if isinstance(mal, int) else 0
            susp_n = int(susp) if isinstance(susp, int) else 0
            harm_n = int(harm) if isinstance(harm, int) else 0

            ev_ref = next(
                (
                    ev.evidence_id
                    for ev in evidence_list
                    if ev.evidence_type == "threat_intel_observation" and ev.related_ioc == indicator
                ),
                None,
            )

            if mal_n >= 5:
                candidate = ScoreFactor(
                    factor="threat_intel_malicious",
                    points=min(25, _THREAT_INTEL_POINTS_CAP),
                    reason=f"Provider reported {mal_n} malicious detections for '{indicator}'.",
                    evidence_ref=ev_ref,
                )
            elif mal_n >= 1:
                candidate = ScoreFactor(
                    factor="threat_intel_malicious",
                    points=15,
                    reason=f"Provider reported {mal_n} malicious detection(s) for '{indicator}'.",
                    evidence_ref=ev_ref,
                )
            elif susp_n >= 1:
                candidate = ScoreFactor(
                    factor="threat_intel_suspicious",
                    points=8,
                    reason=f"Provider reported {susp_n} suspicious detection(s) for '{indicator}'.",
                    evidence_ref=ev_ref,
                )
            else:
                candidate = None
                if harm_n > 0 and best_ti_clean is None:
                    best_ti_clean = ScoreFactor(
                        factor="threat_intel_clean_context",
                        points=-5,
                        reason=f"Provider reported 0 malicious/suspicious and {harm_n} harmless detections for '{indicator}'.",
                        evidence_ref=ev_ref,
                    )

            if candidate is not None:
                if best_ti_positive is None or candidate.points > best_ti_positive.points:
                    best_ti_positive = candidate

    if best_ti_positive is not None:
        if best_ti_positive.evidence_ref and best_ti_positive.evidence_ref not in evidence_refs:
            evidence_refs.append(best_ti_positive.evidence_ref)
        contributing.append(best_ti_positive)
    elif best_ti_clean is not None:
        if best_ti_clean.evidence_ref and best_ti_clean.evidence_ref not in evidence_refs:
            evidence_refs.append(best_ti_clean.evidence_ref)
        mitigating.append(best_ti_clean)

    raw_score = sum(f.points for f in contributing) + sum(f.points for f in mitigating)
    final_score = max(0, min(100, raw_score))
    classification = classify_score(final_score, thresholds=thresholds)

    confidence, confidence_level, confidence_explanation = _compute_confidence(
        triage_result=triage_result,
        investigation_result=investigation_result,
        extracted_iocs=extracted_iocs,
        enrichment_results=enrichment_results,
        correlated_evidence=evidence_list,
    )

    clamp_note = (
        f" (raw total {raw_score} clamped to [0, 100])"
        if raw_score != final_score
        else ""
    )
    explanation = (
        f"Risk assessed as '{classification}' (score {final_score}/100{clamp_note}) using "
        f"deterministic formula v{ASSESSMENT_VERSION} with {len(contributing)} contributing "
        f"factor(s) and {len(mitigating)} mitigating factor(s). "
        f"Evidence confidence is '{confidence_level}' ({confidence}), evaluated separately "
        "from risk severity."
    )

    return RiskAssessment(
        score=final_score,
        classification=classification,
        confidence=confidence,
        confidence_level=confidence_level,
        confidence_explanation=confidence_explanation,
        contributing_factors=contributing,
        mitigating_factors=mitigating,
        evidence_references=evidence_refs,
        explanation=explanation,
        assessment_version=ASSESSMENT_VERSION,
    )
