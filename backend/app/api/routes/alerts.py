"""Alert ingestion and analysis endpoints."""

from fastapi import APIRouter, HTTPException, status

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
from app.services.ioc_extractor import IOC
from app.services.threat_intel.schemas import ThreatIntelligenceSummary

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.post(
    "/analyze",
    response_model=AnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Orchestrate normalization, triage, investigation, IOC extraction, and enrichment",
)
def analyze_alert(alert: AlertRequest) -> AnalysisResponse:
    """Accept an AlertRequest, run the Phase 4 supervisor workflow, and return AnalysisResponse."""
    result = analysis_workflow.invoke(
        {"original_alert": alert.model_dump(mode="python")},
        config={"recursion_limit": 50},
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
    execution_trace = [AgentExecutionRecord.model_validate(item) for item in execution_history_data]
    supervisor_decisions = [SupervisorDecision.model_validate(item) for item in supervisor_decisions_data]

    message = (
        "Alert analyzed with non-fatal errors in one or more optional stages."
        if workflow_status == "completed_with_errors"
        else "Alert analyzed successfully by the supervisor-orchestrated workflow."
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
        execution_trace=execution_trace,
        supervisor_decisions=supervisor_decisions,
        completed_agents=list(result.get("completed_agents") or []),
        skipped_agents=list(result.get("skipped_agents") or []),
        failed_agents=list(result.get("failed_agents") or []),
        agent_summaries=dict(result.get("agent_summaries") or {}),
        message=message,
    )
