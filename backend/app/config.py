"""Application configuration loaded from environment variables."""

from functools import lru_cache

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """SentinelX backend settings."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SentinelX"
    app_version: str = "0.1.0"
    app_env: str = "development"
    debug: bool = False
    log_level: str = "INFO"

    host: str = "127.0.0.1"
    port: int = 8000

    # CORS configuration (explicit origins only; no wildcard with credentials)
    cors_allowed_origins: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        ],
        description="Allowed browser origins for CORS requests.",
    )

    # Threat intelligence settings (external enrichment disabled by default)
    virustotal_api_key: SecretStr | None = Field(
        default=None,
        description="VirusTotal API v3 key loaded from environment. Never log or expose.",
    )
    threat_intel_enabled: bool = Field(
        default=False,
        description="Enable passive external threat intelligence lookups.",
    )
    threat_intel_provider: str = Field(
        default="virustotal",
        description="Configured threat intelligence provider name.",
    )
    threat_intel_timeout_seconds: float = Field(
        default=10.0,
        gt=0.0,
        le=60.0,
        description="HTTP request timeout (seconds) for external threat intel lookups.",
    )
    threat_intel_max_indicators_per_alert: int = Field(
        default=10,
        ge=1,
        le=100,
        description="Maximum number of unique external IOCs queried per alert.",
    )

    def get_virustotal_api_key(self) -> str | None:
        """Return the VirusTotal API key value if non-empty, else None."""
        if self.virustotal_api_key is None:
            return None
        value = self.virustotal_api_key.get_secret_value().strip()
        return value if value else None


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
