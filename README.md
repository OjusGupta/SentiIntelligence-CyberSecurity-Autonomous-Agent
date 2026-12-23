# SentinelX

**Defensive, supervisor-orchestrated multi-agent cybersecurity platform for alert triage, investigation, IOC enrichment, risk scoring, and human-approved response planning.**

Built with FastAPI, LangGraph, Pydantic v2, React 18, TypeScript, Vite, Tailwind CSS, React Flow, Recharts, and Three.js.

[What It Does](#what-it-does) · [Walkthrough](#investigation-walkthrough-syn-auth-002) · [Risk Model](#risk-and-confidence-model) · [Agent Graph](#agent-operations) · [Quick Start](#quick-start) · [API](#api-reference) · [Security & Limits](#security-and-limitations) · [Roadmap](#roadmap)

---

## Overview

Security teams triage high alert volumes across disconnected logs where observed facts and analyst hypotheses are often blurred. SentinelX routes each alert through a deterministic, auditable LangGraph workflow so every classification, evidence link, risk score, and recommended action is explainable and strictly defensive.

> **Screenshots:** Automated browser capture is unavailable in this environment (`chrome_devtools` MCP not exposed). No mockup or placeholder images are included. See [Manual Screenshot Checklist](#manual-screenshot-checklist) to capture genuine `1440x900` views into `docs/images/`.

---

## What It Does

- **Alert Intake & Normalization:** Validates incoming JSON alerts (`AlertRequest`), cleans whitespace, normalizes severity and source names, and preserves `raw_event` unmutated.
- **Supervisor Orchestration:** Routes each alert conditionally through LangGraph with dependency enforcement, bounded retries, loop limits, and per-node timing traces.
- **Triage & Investigation:** Classifies alerts into 6 categories, preserves original vs triage-assessed severity, matches 5 deterministic patterns, and separates observed facts from unconfirmed hypotheses.
- **IOC Extraction & Passive Enrichment:** Extracts and validates IPv4, IPv6, domain, URL, MD5, SHA-1, and SHA-256 indicators; never sends private, loopback, reserved, or test ranges externally; supports optional passive VirusTotal API v3 `GET` lookups (disabled by default).
- **Evidence Correlation & Risk Scoring:** Deduplicates traceable evidence items and computes a deterministic `0-100` risk score alongside an independent confidence rating.
- **Defensive Response Planning:** Emits prioritized recommendations strictly marked `not_executed` and creates read-only `pending` human approval records for consequential actions.
- **Seven-Workspace Web Console:** Command Center (3D dotted-land globe bundled from Natural Earth Public Domain data), Incident Intake, Investigation, Threat Intel (orbital IOC map), AI Agent Ops (radial hexagonal supervisor graph with manual trace replay), Risk & Response (tick-marked gauge + factor waterfall), and Settings.

---

## Investigation Walkthrough (`SYN-AUTH-002`)

### 1. Input alert (`data/test_alerts/successful_login_after_failures.json`)

```json
{
  "alert_id": "SYN-AUTH-002",
  "source": "Synthetic Identity Provider",
  "timestamp": "2026-12-24T01:15:00Z",
  "severity": "medium",
  "title": "Successful login after multiple failures",
  "description": "Synthetic test alert where a fictional user login succeeded immediately after prior failed attempts.",
  "source_ip": "203.0.113.77",
  "destination_ip": "198.51.100.10",
  "hostname": "vpn-edge-01.example.internal",
  "raw_event": {
    "_synthetic_notice": "SYNTHETIC TEST DATA - not a real security incident.",
    "event_type": "login_success",
    "username": "mchen_demo",
    "failed_attempts": 6,
    "login_succeeded": true,
    "successful_login_after_failures": true,
    "auth_method": "password"
  }
}
```

### 2. API request

```bash
curl -X POST http://127.0.0.1:8000/api/v1/alerts/analyze \
  -H "Content-Type: application/json" \
  -d @data/test_alerts/successful_login_after_failures.json
```

### 3. Shortened actual API response (`HTTP 200`, enrichment disabled)

```json
{
  "alert_id": "SYN-AUTH-002",
  "status": "completed",
  "workflow_status": "completed",
  "triage": {
    "category": "authentication",
    "original_severity": "medium",
    "assessed_severity": "high"
  },
  "findings": [
    "repeated_authentication_failures",
    "successful_login_after_failures"
  ],
  "extracted_iocs": [
    { "value": "203.0.113.77", "type": "ipv4", "validation_status": "valid_private_or_reserved" },
    { "value": "198.51.100.10", "type": "ipv4", "validation_status": "valid_private_or_reserved" }
  ],
  "threat_intelligence": {
    "enabled": false,
    "provider": "virustotal",
    "status": "skipped",
    "skipped_count": 2
  },
  "risk_assessment": {
    "score": 70,
    "classification": "high",
    "confidence": 0.75,
    "confidence_level": "high",
    "confidence_explanation": "Confidence 'high' (0.75): base confidence (+0.25); triage classification present (+0.15); structured investigation finding present (+0.20); validated IOC telemetry present (+0.15); no external threat intelligence report available (+0.00).",
    "contributing_factors": [
      { "factor": "base_severity", "points": 40 },
      { "factor": "repeated_authentication_failures", "points": 12 },
      { "factor": "successful_login_after_failures", "points": 18 }
    ]
  },
  "response_recommendations": [
    { "id": "REC-001", "title": "Review authentication logs and account activity", "requires_human_approval": false, "execution_status": "not_executed" },
    { "id": "REC-002", "title": "Recommend credential reset and active session review", "requires_human_approval": true, "execution_status": "not_executed" },
    { "id": "REC-003", "title": "Escalate incident package for senior SOC review", "requires_human_approval": false, "execution_status": "not_executed" }
  ],
  "approval_records": [
    { "id": "APR-001", "recommendation_id": "REC-002", "status": "pending", "required_role": "soc_lead" }
  ]
}
```

### 4. What happened

1. Triage escalated severity from `medium` (original) to `high` because `successful_login_after_failures` was explicitly `true`.
2. Investigation matched two factual patterns without inventing extra login events.
3. IOC extraction flagged both RFC 5737 test IPs as `valid_private_or_reserved`, so they were skipped from external lookup.
4. Risk assessment summed `40 + 12 + 18 = 70` (`high`, with finding points capped at `+30`).
5. Response planning emitted 3 recommendations (`not_executed`) and 1 `pending` approval record (`APR-001`) for credential reset/session review.

---

## Risk and Confidence Model

| Field (`SYN-AUTH-002`) | Value | Meaning |
|------------------------|-------|---------|
| Original alert severity | `medium` | Reported by the input source (`AlertRequest.severity`) |
| Triage-assessed severity | `high` | Escalated by deterministic triage rule |
| Calculated risk score | `70 / 100` (`high`) | `base_severity (40)` + capped finding points (`12 + 18 = 30`) |
| Evidence confidence | `0.75` (`high`) | Measures evidence independence and consistency, not attack probability |

- **Risk formula (`v1.0.0`):** `clamp(0, 100, base_severity + finding_points [cap +30] + threat_intel_points [cap +25] - mitigating_points)`.
- **Risk thresholds:** `critical` 80–100 · `high` 60–79 · `medium` 30–59 · `low` 0–29.
- **Confidence formula:** `clamp(0.10, 1.00, 0.25 [base] + 0.15 [triage] + (0.20 [actionable finding] or -0.10 [insufficient]) + 0.15 [valid IOCs] + 0.20 [successful TI report] - 0.15 [conflict])`.
  - Levels: `high` (`>= 0.75`) · `medium` (`>= 0.45`) · `low` (`< 0.45`).

---

## Agent Operations

```mermaid
flowchart TD
    START([START]) --> NORM[normalize_alert]
    NORM --> SUP{supervisor}
    SUP -->|triage| TRI[triage_agent]
    SUP -->|investigation| INV[investigation_agent]
    SUP -->|ioc_extraction| IOC[ioc_extraction]
    SUP -->|threat_intelligence| TI[threat_intelligence_enrichment]
    SUP -->|evidence_correlation| CORR[evidence_correlation]
    SUP -->|risk_assessment| RISK[risk_assessment]
    SUP -->|response_planning| RESP[response_planning]
    SUP -->|finalize| FIN[finalize]
    TRI --> SUP
    INV --> SUP
    IOC --> SUP
    TI --> SUP
    CORR --> SUP
    RISK --> SUP
    RESP --> SUP
    FIN --> END([END])
```

| Node | Responsibility |
|------|----------------|
| `normalize_alert` | Cleans whitespace, lowercases severity, snake-cases source, deep-copies `raw_event` |
| `supervisor` | Deterministic router enforcing order, skipping disabled TI, bounding retries and steps |
| `triage_agent` | Classifies alert category, assesses severity, lists missing telemetry |
| `investigation_agent` | Evaluates 5 deterministic patterns and separates facts from hypotheses |
| `ioc_extraction` | Extracts, normalizes, deduplicates, and classifies 7 IOC types |
| `threat_intelligence_enrichment` | Optional passive VirusTotal API v3 `GET` lookup (disabled by default) |
| `evidence_correlation` | Deduplicates single-alert observations with source traceability |
| `risk_assessment` | Computes `0-100` risk score (`v1.0.0`) and separate confidence rating |
| `response_planning` | Emits `not_executed` recommendations and `pending` approval records |
| `finalize` | Sets `workflow_status` (`completed`, `completed_with_errors`, `failed`) |

---

## Quick Start

**Prerequisites:** Python `3.11+` (tested on `3.12.10`), Node.js LTS (tested on `v26.15.1` / npm `11.21.3`). Run backend and frontend in **two separate terminals**.

### Windows PowerShell *(Tested)*

```powershell
# Clone
git clone https://github.com/OjusGupta/SentiIntelligence-CyberSecurity-Autonomous-Agent.git
cd SentiIntelligence-CyberSecurity-Autonomous-Agent

# Terminal 1 — Backend
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2 — Frontend
cd frontend
npm install
npm run dev
```

### macOS / Linux *(Untested in this Windows environment)*

```bash
# Terminal 1 — Backend
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Terminal 2 — Frontend
cd frontend
npm install
npm run dev
```

| Service | Local URL |
|---------|-----------|
| Frontend Console | `http://127.0.0.1:5173` |
| Backend Health Check | `http://127.0.0.1:8000/health` |
| Swagger / OpenAPI Docs | `http://127.0.0.1:8000/docs` |

### Environment Variables

No API key is required to run or test SentinelX. Optional templates live in `.env.example`, `backend/.env.example`, and `frontend/.env.example`:

- **Backend:** `THREAT_INTEL_ENABLED=false`, `THREAT_INTEL_PROVIDER=virustotal`, `VIRUSTOTAL_API_KEY=` (`SecretStr`, never logged or returned), `THREAT_INTEL_TIMEOUT_SECONDS=10`, `THREAT_INTEL_MAX_INDICATORS_PER_ALERT=10`.
- **Frontend:** `VITE_API_BASE_URL=http://127.0.0.1:8000` (copy to `frontend/.env.local` to override, or update in **Settings**).

---

## API Reference

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| `GET` | `/health` | Returns `{ status, service, version }` | None |
| `POST` | `/api/v1/alerts/analyze` | Validates `AlertRequest`, runs the LangGraph workflow, returns `AnalysisResponse` | None |

---

## Project Structure

```text
├── backend/
│   ├── app/
│   │   ├── agents/       # supervisor_agent, triage_agent, investigation_agent, response_planner
│   │   ├── api/routes/   # health.py, alerts.py
│   │   ├── graph/        # state.py, edges.py, nodes.py, workflow.py
│   │   ├── schemas/      # alert.py, incident.py
│   │   ├── services/     # ioc_extractor, evidence_correlator, risk_assessment, threat_intel/
│   │   ├── config.py
│   │   └── main.py
│   └── tests/            # 8 pytest modules
├── data/test_alerts/     # 5 synthetic JSON alert fixtures
├── docs/                 # ARCHITECTURE, AGENT_WORKFLOW, ORCHESTRATION, THREAT_INTELLIGENCE, RISK_ASSESSMENT, DEVELOPMENT_PLAN
└── frontend/
    └── src/
        ├── app/          # App.tsx (lazy routes), AnalysisContext.tsx (session runs)
        ├── components/   # layout, dashboard, agents, intelligence, risk, ui
        ├── pages/        # 7 workspace pages
        ├── services/api/ # client.ts, health.ts, alerts.ts
        ├── styles/       # globals.css (#05080F tokens, grain, focus rings)
        └── types/        # sentinelx.ts
```

---

## Testing and Verification

```powershell
# Backend test suite (no API key required)
cd backend
.\.venv\Scripts\python.exe -m pytest -q

# Frontend typecheck and production build
cd frontend
npx tsc --noEmit
npm run build
```

Latest verified results: **57 backend tests passed**, **`tsc --noEmit` 0 errors**, **`vite build` succeeded** (2508 modules transformed).

---

## Security and Limitations

| Area | Current Behavior |
|------|------------------|
| Response execution | None — every recommendation has `execution_status: "not_executed"` |
| Human approvals | Generated in `pending` state; read-only (no mutation endpoints yet) |
| Frontend history | Session-only browser memory; clears on page refresh |
| Persistence | No database persistence yet (PostgreSQL deferred) |
| Threat intelligence | Passive VirusTotal v3 `GET` only; disabled by default; private/test IPs never queried |
| Agent reasoning | Deterministic rule-based logic; no live LLM calls or cross-alert correlation |
| Test data | All 5 fixtures in `data/test_alerts/` are synthetic (RFC 5737 / RFC 1918 IPs) |
| Secrets | Environment variables only (`.env` gitignored); never logged or returned in responses |

---

## Roadmap

Not yet implemented:

- PostgreSQL persistence for alerts, incidents, IOC caches, and audit logs.
- Approval state transition endpoints (`approved`, `rejected`, `expired`).
- Cross-alert event correlation and multi-event incident timelines.
- Optional LLM-backed reasoning and supervisor planning with deterministic fallback.
- Additional passive threat intelligence providers (e.g., AbuseIPDB).
- Structured confidence breakdown array in the API response.
- Authentication/RBAC, Docker containerization, and automated browser E2E tests.

---

## Manual Screenshot Checklist

To add genuine `1440x900` screenshots into `docs/images/`:
1. Run backend on `:8000` and frontend on `:5173`.
2. Open Chrome DevTools (`F12`) → Device Toolbar (`Ctrl+Shift+M`) → Responsive `1440 x 900`.
3. In **Incident intake**, load **Success After Failures (`SYN-AUTH-002`)** and click **Run analysis workflow**.
4. Capture full-page screenshots for `/`, `/alerts`, `/investigation`, `/intelligence`, `/agents`, and `/risk`.

---

## Documentation

- [Architecture](docs/ARCHITECTURE.md) · [Agent Workflow](docs/AGENT_WORKFLOW.md) · [Orchestration](docs/ORCHESTRATION.md) · [Threat Intelligence](docs/THREAT_INTELLIGENCE.md) · [Risk Assessment](docs/RISK_ASSESSMENT.md) · [Development Plan](docs/DEVELOPMENT_PLAN.md) · [AGENTS.md](AGENTS.md)
