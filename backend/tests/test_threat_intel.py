"""Unit tests for the ThreatIntelService and mocked VirusTotalProvider."""

from typing import Any

import httpx

from app.config import Settings
from app.services.ioc_extractor import IOC
from app.services.threat_intel.schemas import LookupStatus
from app.services.threat_intel.service import ThreatIntelService
from app.services.threat_intel.virustotal import VirusTotalProvider, encode_url_id


def _make_ioc(
    value: str,
    ioc_type: str = "ipv4",
    validation_status: str = "valid_external",
) -> IOC:
    return IOC(
        value=value,
        type=ioc_type,  # type: ignore[arg-type]
        normalized_value=value.lower(),
        source_field="test",
        validation_status=validation_status,  # type: ignore[arg-type]
    )


def _vt_success_payload(
    *,
    malicious: int = 3,
    suspicious: int = 1,
    harmless: int = 50,
    undetected: int = 10,
    reputation: int = -12,
    country: str | None = "US",
    asn: int | None = 13335,
) -> dict[str, Any]:
    attrs: dict[str, Any] = {
        "last_analysis_stats": {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
        },
        "reputation": reputation,
        "last_analysis_date": 1700000000,
    }
    if country is not None:
        attrs["country"] = country
    if asn is not None:
        attrs["asn"] = asn
    return {"data": {"attributes": attrs}}


def _mock_client(handler: Any) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_service_disabled_by_default() -> None:
    settings = Settings(threat_intel_enabled=False, virustotal_api_key=None)
    service = ThreatIntelService(settings=settings)
    summary = service.enrich_iocs([_make_ioc("8.8.8.8")])

    assert summary.enabled is False
    assert summary.status == "skipped"
    assert summary.skipped_count == 1
    assert summary.results[0].lookup_status == LookupStatus.SKIPPED


def test_service_missing_api_key_when_enabled() -> None:
    settings = Settings(threat_intel_enabled=True, virustotal_api_key=None)
    service = ThreatIntelService(settings=settings)
    summary = service.enrich_iocs([_make_ioc("8.8.8.8")])

    assert summary.enabled is True
    assert summary.status == "skipped"
    assert summary.results[0].lookup_status == LookupStatus.SKIPPED
    assert summary.errors


def test_virustotal_ip_domain_hash_url_success() -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        assert request.headers.get("x-apikey") == "test-key-not-real"
        assert request.url.scheme == "https"
        return httpx.Response(200, json=_vt_success_payload())

    client = _mock_client(handler)
    provider = VirusTotalProvider(api_key="test-key-not-real", client=client)

    ip_res = provider.lookup_ioc(_make_ioc("8.8.8.8", "ipv4"))
    assert ip_res.lookup_status == LookupStatus.SUCCESS
    assert ip_res.malicious_detections == 3
    assert ip_res.suspicious_detections == 1
    assert ip_res.harmless_detections == 50
    assert ip_res.undetected == 10
    assert ip_res.reputation == -12
    assert ip_res.country == "US"
    assert ip_res.asn == 13335
    assert ip_res.last_analysis_date is not None

    dom_res = provider.lookup_ioc(_make_ioc("example-check.org", "domain"))
    assert dom_res.lookup_status == LookupStatus.SUCCESS

    sha256 = "a" * 64
    hash_res = provider.lookup_ioc(_make_ioc(sha256, "sha256"))
    assert hash_res.lookup_status == LookupStatus.SUCCESS

    url = "https://example-check.org/login"
    url_res = provider.lookup_ioc(_make_ioc(url, "url"))
    assert url_res.lookup_status == LookupStatus.SUCCESS

    expected_url_id = encode_url_id(url)
    assert f"https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8" in seen_urls
    assert f"https://www.virustotal.com/api/v3/domains/example-check.org" in seen_urls
    assert f"https://www.virustotal.com/api/v3/files/{sha256}" in seen_urls
    assert f"https://www.virustotal.com/api/v3/urls/{expected_url_id}" in seen_urls
    client.close()


def test_virustotal_never_queries_private_ip() -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json=_vt_success_payload())

    client = _mock_client(handler)
    provider = VirusTotalProvider(api_key="test-key-not-real", client=client)
    res = provider.lookup_ioc(_make_ioc("10.0.0.5", "ipv4", "valid_private_or_reserved"))

    assert called is False
    assert res.lookup_status == LookupStatus.SKIPPED
    client.close()


def test_virustotal_error_responses() -> None:
    for status_code, expected_status in (
        (401, LookupStatus.PROVIDER_UNAVAILABLE),
        (404, LookupStatus.NO_REPORT),
        (429, LookupStatus.PROVIDER_UNAVAILABLE),
        (503, LookupStatus.PROVIDER_UNAVAILABLE),
        (400, LookupStatus.FAILED),
    ):
        def handler(request: httpx.Request, code: int = status_code) -> httpx.Response:
            headers = {"Retry-After": "0"} if code in {429, 503} else {}
            return httpx.Response(code, headers=headers, json={"error": {"message": "err"}})

        client = _mock_client(handler)
        provider = VirusTotalProvider(api_key="secret-test-key", max_retries=0, client=client)
        res = provider.lookup_ioc(_make_ioc("8.8.8.8", "ipv4"))

        assert res.lookup_status == expected_status
        assert res.harmless_detections is None
        assert "secret-test-key" not in (res.error or "")
        client.close()


def test_virustotal_timeout_and_invalid_json() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.TimeoutException("timed out")

    t_client = _mock_client(timeout_handler)
    t_provider = VirusTotalProvider(api_key="secret-test-key", client=t_client)
    t_res = t_provider.lookup_ioc(_make_ioc("8.8.8.8", "ipv4"))
    assert t_res.lookup_status == LookupStatus.PROVIDER_UNAVAILABLE
    assert "secret-test-key" not in (t_res.error or "")
    t_client.close()

    def bad_json_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not-json{{{")

    j_client = _mock_client(bad_json_handler)
    j_provider = VirusTotalProvider(api_key="secret-test-key", client=j_client)
    j_res = j_provider.lookup_ioc(_make_ioc("8.8.8.8", "ipv4"))
    assert j_res.lookup_status == LookupStatus.FAILED
    j_client.close()

    def bad_schema_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": True})

    s_client = _mock_client(bad_schema_handler)
    s_provider = VirusTotalProvider(api_key="secret-test-key", client=s_client)
    s_res = s_provider.lookup_ioc(_make_ioc("8.8.8.8", "ipv4"))
    assert s_res.lookup_status == LookupStatus.FAILED
    s_client.close()


def test_service_independent_failure_handling_and_max_limit() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "8.8.8.8" in str(request.url):
            return httpx.Response(500, json={})
        return httpx.Response(200, json=_vt_success_payload(malicious=2))

    client = _mock_client(handler)
    provider = VirusTotalProvider(api_key="secret-test-key", max_retries=0, client=client)
    settings = Settings(
        threat_intel_enabled=True,
        threat_intel_max_indicators_per_alert=2,
    )
    service = ThreatIntelService(settings=settings, provider=provider)

    summary = service.enrich_iocs(
        [
            _make_ioc("10.0.0.1", "ipv4", "valid_private_or_reserved"),
            _make_ioc("8.8.8.8", "ipv4"),
            _make_ioc("8.8.4.4", "ipv4"),
            _make_ioc("9.9.9.9", "ipv4"),
        ]
    )

    assert summary.status == "partial_failure"
    assert summary.total_iocs_considered == 4
    assert summary.enriched_count == 1  # 8.8.4.4
    assert summary.failed_count == 1  # 8.8.8.8
    assert summary.skipped_count == 2  # 10.0.0.1 (private) + 9.9.9.9 (over limit)
    client.close()
