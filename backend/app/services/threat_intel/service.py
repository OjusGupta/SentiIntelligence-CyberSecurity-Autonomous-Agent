"""Orchestration service for passive threat intelligence IOC enrichment."""

from app.config import Settings, get_settings
from app.services.ioc_extractor import IOC, IOCType
from app.services.threat_intel.base import ThreatIntelProvider
from app.services.threat_intel.schemas import (
    IOCEnrichment,
    LookupStatus,
    ThreatIntelligenceSummary,
)
from app.services.threat_intel.virustotal import VirusTotalProvider


def _build_provider(settings: Settings) -> ThreatIntelProvider | None:
    provider_name = settings.threat_intel_provider.strip().lower()
    if provider_name == "virustotal":
        return VirusTotalProvider(
            api_key=settings.get_virustotal_api_key(),
            timeout_seconds=settings.threat_intel_timeout_seconds,
        )
    return None


class ThreatIntelService:
    """Coordinates deduplication, safety checks, limits, and provider lookups."""

    def __init__(
        self,
        settings: Settings | None = None,
        provider: ThreatIntelProvider | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._provider = provider

    def enrich_iocs(self, iocs: list[IOC]) -> ThreatIntelligenceSummary:
        """Enrich validated IOCs without crashing on individual lookup failures."""
        provider_name = (
            self._provider.name
            if self._provider is not None
            else self._settings.threat_intel_provider.strip().lower()
        )

        # Deduplicate by (type, normalized_value).
        unique_iocs: list[IOC] = []
        seen: set[tuple[IOCType, str]] = set()
        for ioc in iocs:
            key = (ioc.type, ioc.normalized_value)
            if key not in seen:
                seen.add(key)
                unique_iocs.append(ioc)

        if not self._settings.threat_intel_enabled:
            return ThreatIntelligenceSummary(
                enabled=False,
                provider=provider_name,
                status="skipped",
                total_iocs_considered=len(unique_iocs),
                skipped_count=len(unique_iocs),
                results=[
                    IOCEnrichment(
                        indicator=ioc.normalized_value,
                        indicator_type=ioc.type,
                        provider=provider_name,
                        lookup_status=LookupStatus.SKIPPED,
                        error="External threat intelligence enrichment is disabled.",
                    )
                    for ioc in unique_iocs
                ],
                errors=[],
            )

        provider = self._provider or _build_provider(self._settings)
        if provider is None:
            error_msg = f"Unsupported threat intelligence provider: '{provider_name}'."
            return ThreatIntelligenceSummary(
                enabled=True,
                provider=provider_name,
                status="unavailable",
                total_iocs_considered=len(unique_iocs),
                skipped_count=len(unique_iocs),
                results=[],
                errors=[error_msg],
            )

        if (
            self._provider is None
            and provider_name == "virustotal"
            and not self._settings.get_virustotal_api_key()
        ):
            return ThreatIntelligenceSummary(
                enabled=True,
                provider=provider_name,
                status="skipped",
                total_iocs_considered=len(unique_iocs),
                skipped_count=len(unique_iocs),
                results=[
                    IOCEnrichment(
                        indicator=ioc.normalized_value,
                        indicator_type=ioc.type,
                        provider=provider_name,
                        lookup_status=LookupStatus.SKIPPED,
                        error="Threat intelligence API key is not configured.",
                    )
                    for ioc in unique_iocs
                ],
                errors=["VIRUSTOTAL_API_KEY is not configured."],
            )

        max_items = self._settings.threat_intel_max_indicators_per_alert
        results: list[IOCEnrichment] = []
        errors: list[str] = []
        enriched_count = 0
        skipped_count = 0
        failed_count = 0
        queried_count = 0

        for ioc in unique_iocs:
            if ioc.validation_status != "valid_external":
                skipped_count += 1
                results.append(
                    IOCEnrichment(
                        indicator=ioc.normalized_value,
                        indicator_type=ioc.type,
                        provider=provider.name,
                        lookup_status=LookupStatus.SKIPPED,
                        error=(
                            f"Indicator skipped because validation_status is "
                            f"'{ioc.validation_status}'."
                        ),
                    )
                )
                continue

            if queried_count >= max_items:
                skipped_count += 1
                results.append(
                    IOCEnrichment(
                        indicator=ioc.normalized_value,
                        indicator_type=ioc.type,
                        provider=provider.name,
                        lookup_status=LookupStatus.SKIPPED,
                        error=f"Exceeded per-alert indicator lookup limit ({max_items}).",
                    )
                )
                continue

            queried_count += 1
            try:
                enrichment = provider.lookup_ioc(ioc)
            except Exception as exc:
                error_msg = f"Lookup failed for '{ioc.normalized_value}': {type(exc).__name__}"
                errors.append(error_msg)
                failed_count += 1
                results.append(
                    IOCEnrichment(
                        indicator=ioc.normalized_value,
                        indicator_type=ioc.type,
                        provider=provider.name,
                        lookup_status=LookupStatus.FAILED,
                        error=error_msg,
                    )
                )
                continue

            results.append(enrichment)
            if enrichment.lookup_status in {LookupStatus.SUCCESS, LookupStatus.NO_REPORT}:
                enriched_count += 1
            elif enrichment.lookup_status == LookupStatus.SKIPPED:
                skipped_count += 1
            else:
                failed_count += 1
                if enrichment.error:
                    errors.append(f"{ioc.normalized_value}: {enrichment.error}")

        if failed_count > 0 and enriched_count > 0:
            overall_status = "partial_failure"
        elif failed_count > 0 and enriched_count == 0:
            overall_status = "unavailable"
        elif enriched_count == 0 and skipped_count > 0:
            overall_status = "skipped"
        else:
            overall_status = "completed"

        return ThreatIntelligenceSummary(
            enabled=True,
            provider=provider.name,
            status=overall_status,
            total_iocs_considered=len(unique_iocs),
            enriched_count=enriched_count,
            skipped_count=skipped_count,
            failed_count=failed_count,
            results=results,
            errors=errors,
        )
