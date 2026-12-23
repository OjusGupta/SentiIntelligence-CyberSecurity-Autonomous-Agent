"""Alert ingestion and analysis endpoints."""

from fastapi import APIRouter, HTTPException, status

from app.agents.response_planner import ApprovalRecord, ResponseRecommendation
from app.graph.workflow import analysis_workflow
from app.schemas.alert import AlertRequest, NormalizedAlert
from app.schemas.incident import (
    AgentExecutionRecord,
    AnalysisResponse,
    InvestigationResult,
    SecurityFinding,
    SupervisorDecision,
    TriageResult,
    WorkflowStatus,
)
from app.services.evidence_correlator import CorrelatedEvidence
from app.services.ioc_extractor import IOC
from app.services.risk_assessment import RiskAssessment
from app.services.threat_intel.schemas import ThreatIntelligenceSummary

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.post(
    "/analyze",
    response_model=AnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Orchestrate analysis, IOC enrichment, risk assessment, and response planning",
)
def analyze_alert(alert: AlertRequest) -> AnalysisResponse:
    """Accept an AlertRequest, run the Phase 5 supervisor workflow, and return AnalysisResponse."""
    result = analysis_workflow.invoke(
        {"original_alert": alert.model_dump(mode="python")},
        config={"recursion_limit": 80},
    )

    overall_status = result.get("status", "failed")
    workflow_status_raw = result.get("workflow_status", overall_status)
    workflow_status: WorkflowStatus = (
        workflow_status_raw
        if workflow_status_raw in {"completed", "completed_with_errors", "failed"}
        else "failed"
    )
    normalized_data = result.get("normalized_alert")
    triage_data = result.get("triage_result")
    investigation_data = result.get("investigation_result")
    findings_data = result.get("findings") or []
    extracted_iocs_data = result.get("extracted_iocs") or []
    enrichment_data = result.get("enrichment_results")
    correlated_data = result.get("correlated_evidence") or []
    risk_data = result.get("risk_assessment")
    risk_status = str(result.get("risk_assessment_status") or "failed")
    recommendations_data = result.get("response_recommendations") or []
    approvals_data = result.get("approval_records") or []
    execution_history_data = result.get("execution_history") or []
    supervisor_decisions_data = result.get("supervisor_decisions") or []
    error = result.get("error")

    if (
        overall_status != "completed"
        or workflow_status == "failed"
        or normalized_data is None
        or triage_data is None
        or investigation_data is None
        or enrichment_data is None
    ):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=error or "Alert analysis workflow failed.",
        )

    normalized_alert = NormalizedAlert.model_validate(normalized_data)
    triage = TriageResult.model_validate(triage_data)
    investigation = InvestigationResult.model_validate(investigation_data)
    findings = [SecurityFinding.model_validate(item) for item in findings_data]
    extracted_iocs = [IOC.model_validate(item) for item in extracted_iocs_data]
    threat_intel = ThreatIntelligenceSummary.model_validate(enrichment_data)
    correlated_evidence = [CorrelatedEvidence.model_validate(item) for item in correlated_data]
    risk_assessment = RiskAssessment.model_validate(risk_data) if risk_data is not None else None
    recommendations = [ResponseRecommendation.model_validate(item) for item in recommendations_data]
    approvals = [ApprovalRecord.model_validate(item) for item in approvals_data]
    execution_trace = [AgentExecutionRecord.model_validate(item) for item in execution_history_data]
    supervisor_decisions = [SupervisorDecision.model_validate(item) for item in supervisor_decisions_data]

    message = (
        "Alert analyzed with non-fatal errors in one or more optional stages."
        if workflow_status == "completed_with_errors"
        else "Alert analyzed, risk-assessed, and response plan generated successfully."
    )

    return AnalysisResponse(
        alert_id=normalized_alert.alert_id,
        status="completed",
        workflow_status=workflow_status,
        normalized_alert=normalized_alert,
        triage=triage,
        investigation=investigation,
        findings=findings,
        extracted_iocs=extracted_iocs,
        threat_intelligence=threat_intel,
        correlated_evidence=correlated_evidence,
        risk_assessment=risk_assessment,
        risk_assessment_status=risk_status,
        response_recommendations=recommendations,
        approval_records=approvals,
        execution_trace=execution_trace,
        supervisor_decisions=supervisor_decisions,
        completed_agents=list(result.get("completed_agents") or []),
        skipped_agents=list(result.get("skipped_agents") or []),
        failed_agents=list(result.get("failed_agents") or []),
        agent_summaries=dict(result.get("agent_summaries") or {}),
        message=message,
    )
