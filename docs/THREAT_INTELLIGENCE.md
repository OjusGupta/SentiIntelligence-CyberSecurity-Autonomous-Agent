# SentinelX Threat Intelligence & IOC Enrichment (Phase 3)

> **Important:** Threat intelligence provides contextual observations only. It is **not** proof of compromise, malicious intent, or a definitive attack probability.

## Architecture

Phase 3 extends the LangGraph workflow with two deterministic stages:

```text
START
  ↓
normalize_alert
  ↓
triage_agent
  ↓
investigation_agent
  ↓
ioc_extraction
  ↓
threat_intelligence_enrichment
  ↓
END
```

- **IOC Extractor:** `backend/app/services/ioc_extractor.py`
- **Provider Abstraction:** `backend/app/services/threat_intel/base.py`
- **Normalized Schemas:** `backend/app/services/threat_intel/schemas.py`
- **VirusTotal v3 Adapter:** `backend/app/services/threat_intel/virustotal.py`
- **Enrichment Service:** `backend/app/services/threat_intel/service.py`

## Supported IOC Types

- IPv4 addresses (validated via Python `ipaddress`)
- IPv6 addresses (validated via Python `ipaddress`)
- Domains (strict syntax check; common executable/file extensions excluded)
- URLs (parsed via `urllib.parse.urlsplit`; normalized scheme/host)
- MD5 hashes (32 hex chars)
- SHA-1 hashes (40 hex chars)
- SHA-256 hashes (64 hex chars)

Each extracted IOC is assigned a `validation_status`:
- `valid_external` — Valid and eligible for passive external lookup.
- `valid_private_or_reserved` — Private, loopback, link-local, multicast, unspecified, reserved, or test/documentation range. **Never sent externally.**
- `invalid` — Malformed indicator. **Never sent externally.**

## Provider Abstraction

`ThreatIntelProvider` (`base.py`) defines a minimal protocol:

```python
class ThreatIntelProvider(Protocol):
    name: str
    def lookup_ioc(self, ioc: IOC) -> IOCEnrichment: ...
```

Additional providers (e.g., AbuseIPDB) can be added later without modifying the LangGraph workflow or API routes.

## VirusTotal API v3 Integration

Passive HTTPS `GET` report retrieval only:

- IP: `GET /api/v3/ip_addresses/{ip}`
- Domain: `GET /api/v3/domains/{domain}`
- File hash: `GET /api/v3/files/{hash}`
- URL: `GET /api/v3/urls/{url_id}` (unpadded URL-safe base64 per official docs)

No uploads, submissions, rescans, downloads, or active scans are implemented.

## Configuration

External enrichment is **disabled by default**. Configure via environment variables (see `.env.example` and `backend/.env.example`):

```env
VIRUSTOTAL_API_KEY=
THREAT_INTEL_ENABLED=false
THREAT_INTEL_PROVIDER=virustotal
THREAT_INTEL_TIMEOUT_SECONDS=10
THREAT_INTEL_MAX_INDICATORS_PER_ALERT=10
```

`VIRUSTOTAL_API_KEY` is stored using Pydantic `SecretStr` and is never logged or returned in API responses.

## Privacy, Rate Limits & Usage Restrictions

- VirusTotal's public API warns that queried indicators may be added to its dataset and accessible to the community.
- Never submit confidential, internal, private, or personally identifiable indicators.
- Public VirusTotal API keys are subject to strict rate limits and non-commercial usage restrictions. Review VirusTotal's terms before any production or commercial use.
- Missing or unavailable reports (`no_report` / `provider_unavailable`) are **never** interpreted as harmless/clean verdicts.

## Running Without an API Key

Leave `THREAT_INTEL_ENABLED=false` (the default) and `VIRUSTOTAL_API_KEY` empty. The workflow still runs normalization, triage, investigation, and IOC extraction, and returns `threat_intelligence.status = "skipped"`.

## Testing With Mocked Responses

All automated tests use `httpx.MockTransport` and never make live external API calls:

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```

## Example API Request & Response (Disabled Enrichment)

Request (`POST /api/v1/alerts/analyze`):

```json
{
  "alert_id": "SYN-NET-001",
  "source": "Synthetic SIEM",
  "timestamp": "2026-12-24T02:00:00Z",
  "severity": "medium",
  "title": "Outbound connection check",
  "description": "Connection observed to 8.8.8.8",
  "source_ip": "10.0.0.15",
  "destination_ip": "8.8.8.8"
}
```

Response excerpt:

```json
{
  "alert_id": "SYN-NET-001",
  "status": "completed",
  "extracted_iocs": [
    {
      "value": "10.0.0.15",
      "type": "ipv4",
      "normalized_value": "10.0.0.15",
      "source_field": "source_ip",
      "validation_status": "valid_private_or_reserved"
    },
    {
      "value": "8.8.8.8",
      "type": "ipv4",
      "normalized_value": "8.8.8.8",
      "source_field": "destination_ip",
      "validation_status": "valid_external"
    }
  ],
  "threat_intelligence": {
    "enabled": false,
    "provider": "virustotal",
    "status": "skipped",
    "total_iocs_considered": 2,
    "enriched_count": 0,
    "skipped_count": 2,
    "failed_count": 0
  }
}
```
