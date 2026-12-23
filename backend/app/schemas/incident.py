"""Pydantic schemas for triage, investigation, findings, and incident responses."""

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.alert import NormalizedAlert, SeverityLevel
from app.services.ioc_extractor import IOC
from app.services.threat_intel.schemas import ThreatIntelligenceSummary

AnalysisStatus = Literal["completed", "failed"]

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


class AnalysisResponse(BaseModel):
    """Response returned after running the Phase 3 alert analysis workflow."""

    alert_id: str = Field(..., min_length=1, description="Identifier of the analyzed alert.")
    status: AnalysisStatus = Field(..., description="Workflow execution status.")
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
    message: str = Field(..., min_length=1, description="Human-readable outcome summary.")
