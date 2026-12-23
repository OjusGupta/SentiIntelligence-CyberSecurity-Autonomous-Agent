"""Health check endpoint."""

from fastapi import APIRouter
from pydantic import BaseModel

from app.config import get_settings

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    """Application health status payload."""

    status: str
    service: str
    version: str


@router.get("/health", response_model=HealthResponse, summary="Check backend health")
def health_check() -> HealthResponse:
    """Return the current status, name, and version of the SentinelX backend."""
    settings = get_settings()
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
    )
