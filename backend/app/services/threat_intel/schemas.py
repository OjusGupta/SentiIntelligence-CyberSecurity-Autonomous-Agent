"""Normalized Pydantic schemas for threat intelligence enrichment."""

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field

from app.services.ioc_extractor import IOCType


class LookupStatus(str, Enum):
    """Explicit outcome status for a threat intelligence indicator lookup."""

    SUCCESS = "success"
    NO_REPORT = "no_report"
    SKIPPED = "skipped"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    FAILED = "failed"


class IOCEnrichment(BaseModel):
    """Normalized passive threat intelligence observation for a single IOC.

    Provider observations are contextual intelligence only and must not be
    interpreted as definitive proof of compromise or attack probability.
    """

    indicator: str = Field(..., min_length=1, description="Normalized IOC value.")
    indicator_type: IOCType = Field(..., description="Type of the indicator.")
    provider: str = Field(..., min_length=1, description="Threat intelligence provider name.")
    lookup_status: LookupStatus = Field(..., description="Status of the lookup attempt.")
    malicious_detections: int | None = Field(default=None, ge=0)
    suspicious_detections: int | None = Field(default=None, ge=0)
    harmless_detections: int | None = Field(default=None, ge=0)
    undetected: int | None = Field(default=None, ge=0)
    reputation: int | None = Field(default=None)
    country: str | None = Field(default=None)
    asn: int | str | None = Field(default=None)
    last_analysis_date: str | None = Field(default=None)
    report_url: str | None = Field(default=None)
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw_summary: str | None = Field(
        default=None,
        description="Concise human-readable summary of provider observations (not full payload).",
    )
    error: str | None = Field(
        default=None,
        description="Safe error message if lookup failed, was skipped, or was unavailable.",
    )


class ThreatIntelligenceSummary(BaseModel):
    """Aggregated enrichment output returned for a single alert."""

    enabled: bool = Field(..., description="Whether external threat intelligence was enabled.")
    provider: str = Field(..., description="Configured threat intelligence provider.")
    status: str = Field(
        ...,
        description="Overall enrichment outcome: completed, skipped, partial_failure, or unavailable.",
    )
    total_iocs_considered: int = Field(default=0, ge=0)
    enriched_count: int = Field(default=0, ge=0)
    skipped_count: int = Field(default=0, ge=0)
    failed_count: int = Field(default=0, ge=0)
    results: list[IOCEnrichment] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    note: str = Field(
        default=(
            "Threat intelligence provides contextual observations only and is not "
            "definitive proof of compromise or attack probability."
        )
    )
