"""Pydantic schemas for incident analysis responses."""

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.alert import NormalizedAlert

AnalysisStatus = Literal["completed", "failed"]


class AnalysisResponse(BaseModel):
    """Response returned after running the alert analysis workflow."""

    alert_id: str = Field(..., min_length=1, description="Identifier of the analyzed alert.")
    status: AnalysisStatus = Field(..., description="Workflow execution status.")
    normalized_alert: NormalizedAlert = Field(..., description="Deterministically normalized alert data.")
    message: str = Field(..., min_length=1, description="Human-readable outcome summary.")
