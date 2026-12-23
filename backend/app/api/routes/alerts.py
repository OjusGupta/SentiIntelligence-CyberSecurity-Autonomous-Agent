"""Alert ingestion and analysis endpoints."""

from fastapi import APIRouter, HTTPException, status

from app.graph.workflow import analysis_workflow
from app.schemas.alert import AlertRequest, NormalizedAlert
from app.schemas.incident import (
    AnalysisResponse,
    InvestigationResult,
    SecurityFinding,
    TriageResult,
)
from app.services.ioc_extractor import IOC
from app.services.threat_intel.schemas import ThreatIntelligenceSummary

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.post(
    "/analyze",
    response_model=AnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Normalize, triage, investigate, and enrich a security alert",
)
def analyze_alert(alert: AlertRequest) -> AnalysisResponse:
    """Accept an AlertRequest, run the Phase 3 LangGraph workflow, and return AnalysisResponse."""
    result = analysis_workflow.invoke({"original_alert": alert.model_dump(mode="python")})

    workflow_status = result.get("status", "failed")
    normalized_data = result.get("normalized_alert")
    triage_data = result.get("triage_result")
    investigation_data = result.get("investigation_result")
    findings_data = result.get("findings") or []
    extracted_iocs_data = result.get("extracted_iocs") or []
    enrichment_data = result.get("enrichment_results")
    error = result.get("error")

    if (
        workflow_status != "completed"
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

    return AnalysisResponse(
        alert_id=normalized_alert.alert_id,
        status="completed",
        normalized_alert=normalized_alert,
        triage=triage,
        investigation=investigation,
        findings=findings,
        extracted_iocs=extracted_iocs,
        threat_intelligence=threat_intel,
        message="Alert normalized, triaged, investigated, and processed for IOC enrichment.",
    )
