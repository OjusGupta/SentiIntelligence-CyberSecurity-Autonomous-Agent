"""Evidence-driven defensive response planning and human approval models (Phase 5).

SentinelX NEVER executes disruptive actions autonomously. Every consequential
or disruptive recommendation requires explicit human approval and is emitted
with ``execution_status="not_executed"`` and a pending ``ApprovalRecord``.
"""

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.services.evidence_correlator import CorrelatedEvidence
from app.services.risk_assessment import RiskAssessment

ApprovalStatus = Literal["pending", "approved", "rejected", "expired"]
RecommendationPriority = Literal["low", "medium", "high", "critical"]
OperationalImpact = Literal["none", "low", "medium", "high"]
RecommendationCategory = Literal[
    "monitor",
    "investigate",
    "credential_review",
    "log_review",
    "endpoint_inspection",
    "network_investigation",
    "threat_hunting",
    "escalation",
    "containment_recommendation",
]


class ResponseRecommendation(BaseModel):
    """Structured defensive recommendation grounded in correlated evidence."""

    recommendation_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    priority: RecommendationPriority
    rationale: str = Field(..., min_length=1)
    supporting_evidence_refs: list[str] = Field(default_factory=list)
    category: RecommendationCategory
    requires_human_approval: bool = Field(
        default=False,
        description="True for consequential/disruptive actions requiring explicit human approval.",
    )
    operational_impact: OperationalImpact = Field(default="low")
    execution_status: Literal["not_executed"] = Field(
        default="not_executed",
        description="Phase 5 never executes actions automatically.",
    )


class ApprovalRecord(BaseModel):
    """Human approval tracking record for consequential recommendations."""

    approval_id: str = Field(..., min_length=1)
    recommendation_id: str = Field(..., min_length=1)
    action_title: str = Field(..., min_length=1)
    status: ApprovalStatus = Field(default="pending")
    required_role: str = Field(default="soc_analyst")
    reason: str = Field(..., min_length=1)
    decided_by: str | None = Field(default=None)
    decided_at: datetime | None = Field(default=None)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


def _refs_matching(evidence: list[CorrelatedEvidence], prefix: str) -> list[str]:
    return [ev.evidence_id for ev in evidence if ev.evidence_type.startswith(prefix)]


def generate_response_plan(
    *,
    risk_assessment: RiskAssessment,
    correlated_evidence: list[CorrelatedEvidence],
    triage_result: dict[str, Any] | None = None,
    investigation_result: dict[str, Any] | None = None,
    enrichment_results: dict[str, Any] | None = None,
) -> tuple[list[ResponseRecommendation], list[ApprovalRecord]]:
    """Generate prioritized, evidence-grounded defensive recommendations and approval records."""
    recommendations: list[ResponseRecommendation] = []
    approvals: list[ApprovalRecord] = []

    def _add(
        *,
        title: str,
        description: str,
        priority: RecommendationPriority,
        rationale: str,
        refs: list[str],
        category: RecommendationCategory,
        requires_human_approval: bool = False,
        operational_impact: OperationalImpact = "low",
        approval_reason: str | None = None,
    ) -> None:
        rec_id = f"REC-{len(recommendations) + 1:03d}"
        recommendations.append(
            ResponseRecommendation(
                recommendation_id=rec_id,
                title=title,
                description=description,
                priority=priority,
                rationale=rationale,
                supporting_evidence_refs=refs,
                category=category,
                requires_human_approval=requires_human_approval,
                operational_impact=operational_impact,
                execution_status="not_executed",
            )
        )
        if requires_human_approval:
            approvals.append(
                ApprovalRecord(
                    approval_id=f"APR-{len(approvals) + 1:03d}",
                    recommendation_id=rec_id,
                    action_title=title,
                    status="pending",
                    required_role="soc_lead" if priority in {"high", "critical"} else "soc_analyst",
                    reason=approval_reason or "Consequential defensive action requires explicit human approval.",
                )
            )

    findings = (
        investigation_result.get("findings") or []
        if isinstance(investigation_result, dict)
        else []
    )
    finding_types = {str(f.get("finding_type", "")) for f in findings if isinstance(f, dict)}
    category = str(triage_result.get("category", "unknown")) if isinstance(triage_result, dict) else "unknown"

    # 1. Authentication-specific recommendations
    if "repeated_authentication_failures" in finding_types:
        refs = _refs_matching(correlated_evidence, "finding:repeated_authentication_failures")
        _add(
            title="Review authentication logs and account activity",
            description=(
                "Inspect identity provider and gateway logs around the reported failed attempts "
                "to confirm source pattern and check for additional targeted accounts."
            ),
            priority="high" if risk_assessment.classification in {"high", "critical"} else "medium",
            rationale="Repeated failed authentication attempts were directly observed in the alert.",
            refs=refs,
            category="credential_review",
            requires_human_approval=False,
            operational_impact="none",
        )

    if "successful_login_after_failures" in finding_types:
        refs = _refs_matching(correlated_evidence, "finding:successful_login_after_failures")
        _add(
            title="Recommend credential reset and active session review",
            description=(
                "Consider revoking active sessions and requiring a password reset/MFA verification "
                "for the affected account pending analyst confirmation."
            ),
            priority="critical" if risk_assessment.classification == "critical" else "high",
            rationale="Successful login explicitly followed prior failed attempts.",
            refs=refs,
            category="containment_recommendation",
            requires_human_approval=True,
            operational_impact="medium",
            approval_reason="Resetting credentials or revoking sessions impacts user access and requires human approval.",
        )

    # 2. Outbound transfer recommendations
    if "outbound_data_transfer" in finding_types:
        refs = _refs_matching(correlated_evidence, "finding:outbound_data_transfer")
        _add(
            title="Investigate outbound data transfer logs",
            description=(
                "Review proxy, DLP, and flow logs for the transfer destination, protocol, "
                "and business justification."
            ),
            priority="high" if risk_assessment.classification in {"high", "critical"} else "medium",
            rationale="Outbound data transfer evidence was reported in the alert.",
            refs=refs,
            category="network_investigation",
            requires_human_approval=False,
            operational_impact="none",
        )
        if risk_assessment.classification in {"high", "critical"}:
            _add(
                title="Consider temporary egress restriction for destination",
                description=(
                    "Evaluate restricting outbound traffic to the observed destination if the "
                    "transfer cannot be verified as authorized business activity."
                ),
                priority=risk_assessment.classification,
                rationale="High/critical risk assessment with outbound transfer exceeding baseline or threshold.",
                refs=refs,
                category="containment_recommendation",
                requires_human_approval=True,
                operational_impact="high",
                approval_reason="Modifying firewall/egress policies requires explicit human approval.",
            )

    # 3. Endpoint inspection recommendations
    if "endpoint_activity" in finding_types:
        refs = _refs_matching(correlated_evidence, "finding:endpoint_activity")
        _add(
            title="Inspect endpoint process lineage and binary metadata",
            description=(
                "Review parent process, command-line context, executable hash, and code "
                "signature on the affected host."
            ),
            priority="high" if risk_assessment.classification in {"high", "critical"} else "medium",
            rationale="Endpoint process telemetry was directly observed in the alert.",
            refs=refs,
            category="endpoint_inspection",
            requires_human_approval=False,
            operational_impact="none",
        )
        if risk_assessment.classification in {"high", "critical"}:
            _add(
                title="Consider isolating affected endpoint pending review",
                description=(
                    "Evaluate network containment of the affected host if endpoint inspection "
                    "identifies unauthorized execution."
                ),
                priority=risk_assessment.classification,
                rationale="High/critical risk assessment with notable endpoint execution evidence.",
                refs=refs,
                category="containment_recommendation",
                requires_human_approval=True,
                operational_impact="high",
                approval_reason="Isolating an endpoint disrupts host operations and requires explicit human approval.",
            )

    # 4. Threat intelligence malicious indicator recommendations
    malicious_ti_refs: list[str] = []
    if isinstance(enrichment_results, dict):
        for res in enrichment_results.get("results") or []:
            if (
                isinstance(res, dict)
                and res.get("lookup_status") == "success"
                and isinstance(res.get("malicious_detections"), int)
                and res["malicious_detections"] >= 1
            ):
                indicator = str(res.get("indicator", ""))
                malicious_ti_refs.extend(
                    ev.evidence_id
                    for ev in correlated_evidence
                    if ev.evidence_type == "threat_intel_observation" and ev.related_ioc == indicator
                )
    if malicious_ti_refs:
        _add(
            title="Hunt historical logs for flagged external indicator(s)",
            description=(
                "Search SIEM and proxy logs for any additional communications or references "
                "involving the indicator(s) with provider malicious detections."
            ),
            priority="high",
            rationale="External threat intelligence reported malicious detections for at least one valid indicator.",
            refs=malicious_ti_refs,
            category="threat_hunting",
            requires_human_approval=False,
            operational_impact="none",
        )
        _add(
            title="Consider blocking flagged external indicator(s)",
            description=(
                "Evaluate adding the externally flagged indicator(s) to perimeter blocklists "
                "after verifying no legitimate business dependency exists."
            ),
            priority=risk_assessment.classification,
            rationale="Provider reported malicious detections on an externally queryable indicator.",
            refs=malicious_ti_refs,
            category="containment_recommendation",
            requires_human_approval=True,
            operational_impact="high",
            approval_reason="Blocking external IPs or domains requires explicit human approval.",
        )

    # 5. Benign administrative context
    if "benign_admin_activity" in finding_types:
        refs = _refs_matching(correlated_evidence, "finding:benign_admin_activity")
        _add(
            title="Verify authorized change ticket and monitor",
            description=(
                "Confirm the referenced maintenance window or change ticket matches the "
                "observed activity and continue passive monitoring."
            ),
            priority="low",
            rationale="Explicit authorized administrative context was reported in raw_event.",
            refs=refs,
            category="monitor",
            requires_human_approval=False,
            operational_impact="none",
        )

    # 6. Insufficient evidence
    if "insufficient_evidence" in finding_types or not recommendations:
        refs = _refs_matching(correlated_evidence, "finding:insufficient_evidence") or _refs_matching(
            correlated_evidence, "triage_classification"
        )
        _add(
            title="Collect additional telemetry for manual review",
            description=(
                "Gather missing log context identified during triage and investigation before "
                "deciding on any containment action."
            ),
            priority="low" if risk_assessment.classification == "low" else "medium",
            rationale=f"Available evidence for '{category}' alert is insufficient for specific containment.",
            refs=refs,
            category="log_review",
            requires_human_approval=False,
            operational_impact="none",
        )

    # 7. Escalation for high/critical risk
    if risk_assessment.classification in {"high", "critical"}:
        _add(
            title="Escalate incident package for senior SOC review",
            description=(
                "Share the correlated evidence, risk breakdown, and missing-context checklist "
                "with Tier 2 / Incident Response leadership."
            ),
            priority=risk_assessment.classification,
            rationale=f"Overall risk classification is '{risk_assessment.classification}' (score {risk_assessment.score}/100).",
            refs=list(risk_assessment.evidence_references),
            category="escalation",
            requires_human_approval=False,
            operational_impact="none",
        )

    return recommendations, approvals
