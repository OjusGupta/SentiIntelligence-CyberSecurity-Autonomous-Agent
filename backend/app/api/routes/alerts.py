"""Alert ingestion and analysis endpoints."""

from fastapi import APIRouter, HTTPException, status

from app.graph.workflow import analysis_workflow
from app.schemas.alert import AlertRequest, NormalizedAlert
from app.schemas.incident import AnalysisResponse

router = APIRouter(prefix="/api/v1/alerts", tags=["alerts"])


@router.post(
    "/analyze",
    response_model=AnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Normalize and analyze a security alert",
)
def analyze_alert(alert: AlertRequest) -> AnalysisResponse:
    """Accept an AlertRequest, run the LangGraph workflow, and return AnalysisResponse."""
    result = analysis_workflow.invoke({"original_alert": alert.model_dump(mode="python")})

    workflow_status = result.get("status", "failed")
    normalized_data = result.get("normalized_alert")
    error = result.get("error")

    if workflow_status != "completed" or normalized_data is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=error or "Alert analysis workflow failed.",
        )

    normalized_alert = NormalizedAlert.model_validate(normalized_data)
    return AnalysisResponse(
        alert_id=normalized_alert.alert_id,
        status="completed",
        normalized_alert=normalized_alert,
        message="Alert normalized and processed successfully.",
    )
