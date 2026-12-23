# SentinelX

A defensive, supervisor-orchestrated multi-agent cybersecurity triage, investigation, threat intelligence, and risk assessment platform with a React + TypeScript security operations console.

## Problem Statement

Security operations teams face high alert volumes, fragmented telemetry, and slow manual triage across disconnected tools. Analysts often lack transparent explanations separating observed facts from hypotheses when deciding whether an alert warrants escalation. SentinelX addresses this by routing each alert through a deterministic, auditable LangGraph workflow that normalizes evidence, scores risk explainably, and recommends human-approved defensive actions.

## What the Platform Currently Does

- **Alert Ingestion & Validation:** Accepts structured alerts via FastAPI (`POST /api/v1/alerts/analyze`) with Pydantic v2 validation and deterministic normalization.
- **Supervisor-Driven Orchestration:** Routes alerts through a conditional LangGraph workflow with bounded retries, loop limits, and a full per-agent execution trace.
- **Rule-Based Triage & Investigation:** Classifies alerts, preserves original vs triage-assessed severity, extracts facts vs hypotheses, and reports missing telemetry without an LLM.
- **IOC Extraction & Passive Enrichment:** Extracts and validates IPv4, IPv6, domain, URL, MD5, SHA-1, and SHA-256 indicators; excludes private/reserved/test ranges from external lookups; supports optional passive VirusTotal API v3 `GET` reports (disabled by default).
- **Evidence Correlation & Risk Assessment:** Deduplicates traceable evidence across agents and computes a deterministic risk score (`0–100`) and a separate confidence rating.
- **Defensive Response Planning:** Generates evidence-grounded recommendations marked `not_executed` and emits read-only `pending` human approval records for consequential actions.
- **Seven-Workspace Web Console (`frontend/`):** Command Center (with offline 3D dotted-land globe using Natural Earth Public Domain data), Incident Intake, Investigation, Threat Intel, AI Agent Ops (radial hexagonal graph + manual trace replay), Risk & Response, and Settings.

## Implemented LangGraph Workflow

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

- **`normalize_alert`:** Cleans whitespace, lowercases severity, snake-cases source, and deep-copies `raw_event` without mutating the input.
- **`supervisor`:** Evaluates state, enforces dependency order, skips disabled/no-external-IOC enrichment, bounds retries, and prevents infinite loops.
- **`triage_agent`:** Classifies alerts into 6 categories, assesses severity via explicit rules, and lists missing context.
- **`investigation_agent`:** Matches 5 deterministic patterns, separates observed facts from hypotheses, or emits `insufficient_evidence`.
- **`ioc_extraction`:** Recursively extracts, normalizes, deduplicates, and classifies 7 IOC types (`valid_external`, `valid_private_or_reserved`, `invalid`).
- **`threat_intelligence_enrichment`:** Runs optional passive VirusTotal API v3 lookups via `ThreatIntelProvider` (skipped cleanly when disabled or no external IOCs exist).
- **`evidence_correlation`:** Deduplicates observations across completed stages and flags supporting, conflicting, neutral, and unavailable items.
- **`risk_assessment`:** Computes the deterministic `0–100` risk score (`v1.0.0`) and separate evidence confidence rating.
- **`response_planning`:** Produces prioritized recommendations (`not_executed`) and `pending` approval records for disruptive actions.
- **`finalize`:** Records final `workflow_status` (`completed`, `completed_with_errors`, or `failed`) and preserves all prior successful outputs.

## Key Design Decisions

- **Deterministic risk scoring:** `score = clamp(0, 100, base_severity + finding_points [cap +30] + threat_intel_points [cap +25] - mitigating_points)`. Thresholds: `critical` 80–100, `high` 60–79, `medium` 30–59, `low` 0–29.
- **Independent confidence:** Confidence measures evidence independence and consistency (`clamp(0.10, 1.00, 0.25 [base] + 0.15 [triage] + 0.20 [actionable finding] or -0.10 [insufficient] + 0.15 [valid IOCs] + 0.20 [successful TI report] - 0.15 [conflict])`), never conflated with risk severity.
- **Facts vs hypotheses:** Every investigation finding explicitly distinguishes directly observed telemetry from unconfirmed hypotheses.
- **Human approval & no autonomous execution:** Consequential actions (credential resets, egress restrictions, host isolation, indicator blocking) require explicit human approval. Every recommendation stays `execution_status: "not_executed"`.

## Screenshots

Automated browser screenshot capture is not available in this session (`chrome_devtools` MCP unavailable), so no screenshots are committed yet under `docs/images/`. Capture genuine `1440×900` screenshots locally from `http://127.0.0.1:5173` for:
- **Command Center** (`/`)
- **AI Agent Operations** (`/agents`)
- **Investigation** (`/investigation`)
- **Risk & Response** (`/risk`)

## Setup & Running Locally

### Windows PowerShell *(Tested)*

**Backend:**
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Frontend:**
```powershell
cd frontend
npm install
npm run dev
```

### macOS / Linux *(Untested in this Windows environment)*

**Backend:**
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Frontend:**
```bash
cd frontend
npm install
npm run dev
```

- Frontend console: `http://127.0.0.1:5173` (override backend URL via `VITE_API_BASE_URL` in `frontend/.env.local` or in **Settings**)
- Health check: `http://127.0.0.1:8000/health`
- Swagger UI: `http://127.0.0.1:8000/docs`

## Synthetic Alert Walkthrough (`SYN-AUTH-002`)

Input fixture: [successful_login_after_failures.json](data/test_alerts/successful_login_after_failures.json)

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

Actual excerpt from `POST /api/v1/alerts/analyze` (`HTTP 200`, enrichment disabled by default):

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

## API Endpoints, Tests & Project Structure

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Returns `{ status, service, version }` |
| `POST` | `/api/v1/alerts/analyze` | Runs the complete supervisor-driven LangGraph workflow and returns `AnalysisResponse` |

Run automated checks:
```powershell
# Backend (57 tests, no API key required)
cd backend; .\.venv\Scripts\python.exe -m pytest -q

# Frontend typecheck & production build
cd frontend; npx tsc --noEmit; npm run build
```

```text
├── backend/
│   ├── app/
│   │   ├── agents/          # supervisor, triage, investigation, response_planner
│   │   ├── api/routes/      # health.py, alerts.py
│   │   ├── graph/           # state.py, edges.py, nodes.py, workflow.py
│   │   ├── schemas/         # alert.py, incident.py
│   │   ├── services/        # ioc_extractor, evidence_correlator, risk_assessment, threat_intel/
│   │   ├── config.py, main.py
│   └── tests/               # 8 pytest modules (57 passing tests)
├── data/test_alerts/        # 5 synthetic JSON alert fixtures
├── docs/                    # Architecture, workflow, TI, orchestration, risk, development plan
└── frontend/                # React 18 + TS + Vite 7-workspace console
```

## Current Limitations

- **Session-only frontend history:** Analyses live in browser memory and reset on refresh.
- **No database persistence:** No PostgreSQL storage or historical analytics yet.
- **No autonomous execution:** All recommendations are strictly `not_executed`.
- **Read-only approvals:** Approval records are emitted as `pending` with no mutation endpoints.
- **Passive threat intelligence:** VirusTotal API v3 integration is `GET`-only and disabled by default (`THREAT_INTEL_ENABLED=false`).
- **Deterministic agents only:** Single-alert scope; no LLM reasoning or cross-alert correlation yet.

## Roadmap (Not Yet Implemented)

- PostgreSQL persistence for alerts, incidents, IOC caches, and audit trails.
- Approval state transition endpoints (`approved`, `rejected`, `expired`).
- Cross-alert event correlation and timeline reconstruction.
- Optional LLM-backed reasoning and supervisor planning with deterministic fallback.
- Additional threat intelligence providers (e.g., AbuseIPDB).
- Structured confidence breakdown array returned by the API.
- Authentication/RBAC, Docker containerization, and end-to-end browser tests.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Agent Workflow](docs/AGENT_WORKFLOW.md)
- [Threat Intelligence & IOC Enrichment](docs/THREAT_INTELLIGENCE.md)
- [Multi-Agent Supervisor & Orchestration](docs/ORCHESTRATION.md)
- [Risk Assessment & Response Planning](docs/RISK_ASSESSMENT.md)
- [Development Plan](docs/DEVELOPMENT_PLAN.md)
- [AI Agent Guidelines](AGENTS.md)
