"""Passive VirusTotal API v3 adapter.

Official reference:
- Overview: https://docs.virustotal.com/reference/overview
- Authentication: https://docs.virustotal.com/reference/authentication

Strict safety constraints:
- HTTPS passive GET report retrieval only.
- No uploads, submissions, rescans, downloads, or active scanning.
- Private/reserved/invalid indicators are never sent externally.
- API key is passed solely via the ``x-apikey`` header and never logged or returned.

Privacy note:
Queries sent to VirusTotal's public API may be added to its dataset and shared
with the community, and are subject to strict rate limits and usage terms.
"""

import base64
from datetime import datetime, timezone
import time
from typing import Any

import httpx

from app.services.ioc_extractor import IOC
from app.services.threat_intel.schemas import IOCEnrichment, LookupStatus

_VT_BASE_URL = "https://www.virustotal.com/api/v3"
_VT_GUI_BASE = "https://www.virustotal.com/gui"
_MAX_RETRY_AFTER_SECONDS = 2.0


def encode_url_id(url: str) -> str:
    """Encode a URL into the VirusTotal API v3 URL identifier.

    Per VirusTotal v3 documentation, URL IDs are unpadded URL-safe base64.
    """
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _unix_to_iso(value: Any) -> str | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
    return None


def _safe_int(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def _endpoint_for_ioc(ioc: IOC) -> tuple[str, str] | None:
    """Return (api_path, gui_report_url) for a supported IOC type."""
    if ioc.type in {"ipv4", "ipv6"}:
        return (
            f"/ip_addresses/{ioc.normalized_value}",
            f"{_VT_GUI_BASE}/ip-address/{ioc.normalized_value}",
        )
    if ioc.type == "domain":
        return (
            f"/domains/{ioc.normalized_value}",
            f"{_VT_GUI_BASE}/domain/{ioc.normalized_value}",
        )
    if ioc.type in {"md5", "sha1", "sha256"}:
        return (
            f"/files/{ioc.normalized_value}",
            f"{_VT_GUI_BASE}/file/{ioc.normalized_value}",
        )
    if ioc.type == "url":
        url_id = encode_url_id(ioc.normalized_value)
        return (
            f"/urls/{url_id}",
            f"{_VT_GUI_BASE}/url/{url_id}",
        )
    return None


class VirusTotalProvider:
    """Passive read-only VirusTotal API v3 client."""

    name = "virustotal"

    def __init__(
        self,
        api_key: str | None,
        timeout_seconds: float = 10.0,
        max_retries: int = 1,
        client: httpx.Client | None = None,
    ) -> None:
        self._api_key = api_key.strip() if api_key else None
        self._timeout = timeout_seconds
        self._max_retries = max(0, min(max_retries, 2))
        self._client = client

    def _base_enrichment(
        self,
        ioc: IOC,
        lookup_status: LookupStatus,
        *,
        error: str | None = None,
        report_url: str | None = None,
    ) -> IOCEnrichment:
        return IOCEnrichment(
            indicator=ioc.normalized_value,
            indicator_type=ioc.type,
            provider=self.name,
            lookup_status=lookup_status,
            report_url=report_url,
            error=error,
        )

    def _parse_report(self, ioc: IOC, payload: Any, report_url: str) -> IOCEnrichment:
        if not isinstance(payload, dict):
            return self._base_enrichment(
                ioc,
                LookupStatus.FAILED,
                error="Unexpected VirusTotal response structure (expected JSON object).",
            )

        data = payload.get("data")
        if not isinstance(data, dict):
            return self._base_enrichment(
                ioc,
                LookupStatus.FAILED,
                error="Unexpected VirusTotal response structure (missing 'data' object).",
            )

        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            return self._base_enrichment(
                ioc,
                LookupStatus.FAILED,
                error="Unexpected VirusTotal response structure (missing 'attributes' object).",
            )

        stats = attributes.get("last_analysis_stats")
        stats_dict = stats if isinstance(stats, dict) else {}

        malicious = _safe_int(stats_dict.get("malicious"))
        suspicious = _safe_int(stats_dict.get("suspicious"))
        harmless = _safe_int(stats_dict.get("harmless"))
        undetected = _safe_int(stats_dict.get("undetected"))
        reputation = _safe_int(attributes.get("reputation"))
        country = attributes.get("country") if isinstance(attributes.get("country"), str) else None
        asn_raw = attributes.get("asn")
        asn: int | str | None = asn_raw if isinstance(asn_raw, (int, str)) and not isinstance(asn_raw, bool) else None
        last_analysis_date = _unix_to_iso(attributes.get("last_analysis_date"))

        summary_parts: list[str] = []
        if malicious is not None:
            summary_parts.append(f"malicious={malicious}")
        if suspicious is not None:
            summary_parts.append(f"suspicious={suspicious}")
        if harmless is not None:
            summary_parts.append(f"harmless={harmless}")
        if undetected is not None:
            summary_parts.append(f"undetected={undetected}")
        if reputation is not None:
            summary_parts.append(f"reputation={reputation}")
        raw_summary = (
            f"VirusTotal report retrieved ({', '.join(summary_parts)})."
            if summary_parts
            else "VirusTotal report retrieved with no analysis statistics present."
        )

        return IOCEnrichment(
            indicator=ioc.normalized_value,
            indicator_type=ioc.type,
            provider=self.name,
            lookup_status=LookupStatus.SUCCESS,
            malicious_detections=malicious,
            suspicious_detections=suspicious,
            harmless_detections=harmless,
            undetected=undetected,
            reputation=reputation,
            country=country,
            asn=asn,
            last_analysis_date=last_analysis_date,
            report_url=report_url,
            raw_summary=raw_summary,
            error=None,
        )

    def _retry_delay(self, response: httpx.Response) -> float:
        header = response.headers.get("Retry-After")
        if header is not None:
            try:
                delay = float(header)
                if 0.0 < delay <= _MAX_RETRY_AFTER_SECONDS:
                    return delay
            except ValueError:
                pass
        return 0.0

    def _perform_get(self, client: httpx.Client, url: str) -> httpx.Response:
        headers = {
            "x-apikey": self._api_key or "",
            "Accept": "application/json",
        }
        return client.get(url, headers=headers, timeout=self._timeout)

    def lookup_ioc(self, ioc: IOC) -> IOCEnrichment:
        """Retrieve an existing passive VirusTotal v3 report for a valid external IOC."""
        if not self._api_key:
            return self._base_enrichment(
                ioc,
                LookupStatus.SKIPPED,
                error="VirusTotal API key is not configured.",
            )

        if ioc.validation_status != "valid_external":
            return self._base_enrichment(
                ioc,
                LookupStatus.SKIPPED,
                error=f"Indicator skipped because validation_status is '{ioc.validation_status}'.",
            )

        target = _endpoint_for_ioc(ioc)
        if target is None:
            return self._base_enrichment(
                ioc,
                LookupStatus.SKIPPED,
                error=f"Unsupported IOC type '{ioc.type}' for VirusTotal.",
            )

        path, report_url = target
        url = f"{_VT_BASE_URL}{path}"

        owns_client = self._client is None
        client = self._client or httpx.Client(timeout=self._timeout)
        try:
            attempts = 0
            while True:
                attempts += 1
                try:
                    response = self._perform_get(client, url)
                except httpx.TimeoutException:
                    return self._base_enrichment(
                        ioc,
                        LookupStatus.PROVIDER_UNAVAILABLE,
                        error="VirusTotal request timed out.",
                    )
                except httpx.RequestError:
                    if attempts <= self._max_retries:
                        continue
                    return self._base_enrichment(
                        ioc,
                        LookupStatus.PROVIDER_UNAVAILABLE,
                        error="VirusTotal connection error.",
                    )

                code = response.status_code

                if code == 200:
                    try:
                        payload = response.json()
                    except ValueError:
                        return self._base_enrichment(
                            ioc,
                            LookupStatus.FAILED,
                            error="VirusTotal returned invalid JSON.",
                        )
                    return self._parse_report(ioc, payload, report_url)

                if code == 404:
                    return self._base_enrichment(
                        ioc,
                        LookupStatus.NO_REPORT,
                        report_url=report_url,
                        error="No VirusTotal report available for this indicator (not a clean verdict).",
                    )

                if code in {401, 403}:
                    return self._base_enrichment(
                        ioc,
                        LookupStatus.PROVIDER_UNAVAILABLE,
                        error=f"VirusTotal authentication/authorization failed (HTTP {code}).",
                    )

                if code == 400:
                    return self._base_enrichment(
                        ioc,
                        LookupStatus.FAILED,
                        error="VirusTotal rejected the indicator lookup request (HTTP 400).",
                    )

                if code == 429:
                    retry_after = response.headers.get("Retry-After")
                    detail = (
                        f"VirusTotal rate limit exceeded (HTTP 429; Retry-After: {retry_after}s)."
                        if retry_after
                        else "VirusTotal rate limit exceeded (HTTP 429)."
                    )
                    return self._base_enrichment(
                        ioc,
                        LookupStatus.PROVIDER_UNAVAILABLE,
                        error=detail,
                    )

                if 500 <= code < 600:
                    if attempts <= self._max_retries:
                        delay = self._retry_delay(response)
                        if delay > 0.0:
                            time.sleep(delay)
                        continue
                    return self._base_enrichment(
                        ioc,
                        LookupStatus.PROVIDER_UNAVAILABLE,
                        error=f"VirusTotal server error (HTTP {code}).",
                    )

                return self._base_enrichment(
                    ioc,
                    LookupStatus.FAILED,
                    error=f"Unexpected VirusTotal HTTP status {code}.",
                )
        finally:
            if owns_client:
                client.close()
