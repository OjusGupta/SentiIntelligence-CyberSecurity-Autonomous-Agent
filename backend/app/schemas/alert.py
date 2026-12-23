"""Pydantic schemas for incoming and normalized security alerts."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SeverityLevel = Literal["low", "medium", "high", "critical"]
ALLOWED_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})


class AlertRequest(BaseModel):
    """Incoming security alert payload submitted for analysis."""

    model_config = ConfigDict(str_strip_whitespace=False)

    alert_id: str = Field(..., min_length=1, description="Unique alert identifier.")
    source: str = Field(..., min_length=1, description="Originating security tool or log source.")
    timestamp: datetime = Field(..., description="ISO-8601 timestamp when the alert occurred.")
    severity: str = Field(..., min_length=1, description="Alert severity: low, medium, high, or critical.")
    title: str = Field(..., min_length=1, description="Concise summary of the security alert.")
    description: str = Field(..., min_length=1, description="Detailed description of the alert.")
    source_ip: str | None = Field(default=None, description="Optional source IP address.")
    destination_ip: str | None = Field(default=None, description="Optional destination IP address.")
    hostname: str | None = Field(default=None, description="Optional affected hostname.")
    raw_event: dict[str, Any] | None = Field(default=None, description="Optional original raw event data.")

    @field_validator("alert_id", "source", "title", "description")
    @classmethod
    def validate_non_blank(cls, value: str) -> str:
        """Reject strings that contain only whitespace."""
        if not value.strip():
            raise ValueError("Field must not be blank or whitespace-only.")
        return value

    @field_validator("severity")
    @classmethod
    def validate_severity(cls, value: str) -> str:
        """Ensure severity maps to one of the supported levels."""
        candidate = value.strip().lower()
        if candidate not in ALLOWED_SEVERITIES:
            allowed = ", ".join(sorted(ALLOWED_SEVERITIES))
            raise ValueError(f"Unsupported severity '{value}'. Must be one of: {allowed}.")
        return value


class NormalizedAlert(BaseModel):
    """Deterministically normalized representation of a security alert."""

    alert_id: str
    source: str
    timestamp: datetime
    severity: SeverityLevel
    title: str
    description: str
    source_ip: str | None = None
    destination_ip: str | None = None
    hostname: str | None = None
    raw_event: dict[str, Any] | None = None
