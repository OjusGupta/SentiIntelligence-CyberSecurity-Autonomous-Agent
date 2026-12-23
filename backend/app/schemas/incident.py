"""Pydantic schemas for triage, investigation, findings, orchestration, risk, and responses."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.agents.response_planner import ApprovalRecord, ResponseRecommendation
from app.schemas.alert import NormalizedAlert, SeverityLevel
from app.services.evidence_correlator import CorrelatedEvidence
from app.services.ioc_extractor import IOC
from app.services.risk_assessment import RiskAssessment
from app.services.threat_intel.schemas import ThreatIntelligenceSummary

AnalysisStatus = Literal["completed", "failed"]
WorkflowStatus = Literal["completed", "completed_with_errors", "failed"]
AgentExecutionStatus = Literal["pending", "running", "completed", "failed", "skipped"]
RouteTarget = Literal[
    "triage",
    "investigation",
    "ioc_extraction",
    "threat_intelligence",
    "evidence_correlation",
    "risk_assessment",
    "response_planning",
    "finalize",
]

AlertCategory = Literal[
    "authentication",
    "network",
    "endpoint",
    "data_access",
    "suspicious_activity",
    "unknown",
]


class SecurityFinding(BaseModel):
    """Structured, evidence-backed finding produced by a security agent.

    Note: ``confidence`` indicates how strongly the supplied evidence supports
    this finding. It is not the probability that a malicious attack occurred.
    """

    finding_type: str = Field(..., min_length=1, description="Machine-readable finding type identifier.")
    description: str = Field(..., min_length=1, description="Concise factual summary of the finding.")
    evidence: list[dict[str, Any] | str] = Field(
        default_factory=list,
        description="Observed evidence items directly extracted from the supplied alert.",
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Strength of evidence support (0.0-1.0), not attack probability.",
    )
    reasoning: str = Field(
        ...,
        min_length=1,
        description="Transparent explanation distinguishing observed facts from hypotheses.",
    )


class TriageResult(BaseModel):
    """Deterministic classification and severity assessment produced by the Alert Triage Agent."""

    category: AlertCategory = Field(..., description="Assigned alert category.")
    original_severity: SeverityLevel = Field(..., description="Original severity reported on the alert.")
    assessed_severity: SeverityLevel = Field(..., description="Severity assessed by explicit triage rules.")
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Confidence in the classification based on available alert fields (0.0-1.0).",
    )
    reasons: list[str] = Field(
        default_factory=list,
        description="Explicit rule-based reasons supporting the classification and severity.",
    )
    suspicious_indicators: list[str] = Field(
        default_factory=list,
        description="Notable indicators directly observed in the supplied alert data.",
    )
    missing_information: list[str] = Field(
        default_factory=list,
        description="Context missing from the alert that would aid further investigation.",
    )
    explanation: str = Field(
        ...,
        min_length=1,
        description="Concise human-readable explanation of the triage outcome.",
    )


class InvestigationResult(BaseModel):
    """Structured evidence review produced by the Log Investigation Agent."""

    summary: str = Field(..., min_length=1, description="Concise summary of observed evidence and patterns.")
    findings: list[SecurityFinding] = Field(
        default_factory=list,
        description="Evidence-backed findings identified from the supplied alert.",
    )
    evidence_items: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Normalized key-value evidence extracted directly from the alert.",
    )
    insufficient_evidence: bool = Field(
        default=False,
        description="True when supplied data is insufficient to support a specific pattern.",
    )
    missing_information: list[str] = Field(
        default_factory=list,
        description="Additional telemetry or context needed to complete investigation.",
    )


class SupervisorDecision(BaseModel):
    """Structured routing decision made by the Supervisor Agent."""

    step: int = Field(..., ge=1, description="1-based supervisor decision counter.")
    next_node: RouteTarget = Field(..., description="Next workflow node selected by the supervisor.")
    reason: str = Field(..., min_length=1, description="Concise explanation for selecting this node.")
    timestamp: datetime = Field(..., description="UTC timestamp when the routing decision was made.")


class AgentExecutionRecord(BaseModel):
    """Execution audit record for a single agent or pipeline node invocation."""

    agent_name: str = Field(..., min_length=1, description="Name of the executed agent/node.")
    status: AgentExecutionStatus = Field(..., description="Outcome status for this execution.")
    started_at: datetime | None = Field(default=None, description="UTC start timestamp.")
    ended_at: datetime | None = Field(default=None, description="UTC completion timestamp.")
    duration_ms: float | None = Field(default=None, ge=0.0, description="Execution duration in milliseconds.")
    routing_reason: str | None = Field(default=None, description="Supervisor reason for invoking this agent.")
    summary: str | None = Field(default=None, description="Concise outcome summary (no secrets).")
    error: str | None = Field(default=None, description="Safe error detail if execution failed.")
    attempt: int = Field(default=1, ge=1, description="1-based attempt number for this agent.")


class AnalysisResponse(BaseModel):
    """Response returned after running the Phase 5 supervisor-orchestrated workflow."""

    alert_id: str = Field(..., min_length=1, description="Identifier of the analyzed alert.")
    status: AnalysisStatus = Field(..., description="Overall analysis status (backward compatible).")
    workflow_status: WorkflowStatus = Field(
        default="completed",
        description="Detailed orchestration status: completed, completed_with_errors, or failed.",
    )
    normalized_alert: NormalizedAlert = Field(..., description="Deterministically normalized alert data.")
    triage: TriageResult = Field(..., description="Structured Alert Triage Agent output.")
    investigation: InvestigationResult = Field(..., description="Structured Log Investigation Agent output.")
    findings: list[SecurityFinding] = Field(
        default_factory=list,
        description="Aggregated findings produced during analysis.",
    )
    extracted_iocs: list[IOC] = Field(
        default_factory=list,
        description="Validated Indicators of Compromise extracted from the alert and evidence.",
    )
    threat_intelligence: ThreatIntelligenceSummary = Field(
        ...,
        description="Passive threat intelligence enrichment summary (contextual, not proof of compromise).",
    )
    correlated_evidence: list[CorrelatedEvidence] = Field(
        default_factory=list,
        description="Deduplicated, traceable evidence correlated across specialist agents.",
    )
    risk_assessment: RiskAssessment | None = Field(
        default=None,
        description="Deterministic, explainable risk score and separate confidence assessment.",
    )
    risk_assessment_status: str = Field(
        default="completed",
        description="Execution status of the risk assessment stage.",
    )
    response_recommendations: list[ResponseRecommendation] = Field(
        default_factory=list,
        description="Prioritized, evidence-grounded defensive recommendations (not executed).",
    )
    approval_records: list[ApprovalRecord] = Field(
        default_factory=list,
        description="Human approval records for consequential/disruptive recommendations.",
    )
    execution_trace: list[AgentExecutionRecord] = Field(
        default_factory=list,
        description="Chronological execution trace of all agents and orchestration steps.",
    )
    supervisor_decisions: list[SupervisorDecision] = Field(
        default_factory=list,
        description="Ordered routing decisions made by the Supervisor Agent.",
    )
    completed_agents: list[str] = Field(default_factory=list, description="Agents completed successfully.")
    skipped_agents: list[str] = Field(default_factory=list, description="Agents intentionally skipped.")
    failed_agents: list[str] = Field(default_factory=list, description="Agents that encountered failures.")
    agent_summaries: dict[str, str] = Field(
        default_factory=dict,
        description="Short human-readable summary keyed by agent name.",
    )
    message: str = Field(..., min_length=1, description="Human-readable outcome summary.")
