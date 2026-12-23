# SentinelX Architecture

## Overview

SentinelX is a modular, defensive cybersecurity platform separating the HTTP API layer, Pydantic validation schemas, deterministic services, supervisor-orchestrated LangGraph workflow, and React analyst console.

## Current Architecture (Phases 1–6 Implemented)

```text
   [Frontend UI — React + TS]     frontend/ (Implemented, session-only)
              │
              ▼
      [FastAPI Backend]           backend/app/
  ┌─────────────────────────┐
  │ API Routes              │  api/routes/ (health.py, alerts.py)
  │ Pydantic Schemas        │  schemas/ (alert.py, incident.py)
  │ CORS & Settings         │  main.py, config.py
  └───────────┬─────────────┘
              ▼
  [LangGraph Supervisor Flow]     graph/ (state, edges, nodes, workflow)
  ┌─────────────────────────┐
  │ normalize_alert         │
  │ supervisor (router)     │
  │   ├── triage_agent      │  agents/triage_agent.py
  │   ├── investigation     │  agents/investigation_agent.py
  │   ├── ioc_extraction    │  services/ioc_extractor.py
  │   ├── threat_intel      │  services/threat_intel/ (passive VT v3)
  │   ├── evidence_corr.    │  services/evidence_correlator.py
  │   ├── risk_assessment   │  services/risk_assessment.py
  │   ├── response_planning │  agents/response_planner.py
  │   └── finalize          │
  └─────────────────────────┘
```

## Implemented Layers

- **API Layer (`backend/app/api/routes/`):** Exposes `GET /health` and `POST /api/v1/alerts/analyze` with explicit CORS origins (no wildcard credentials).
- **Schema Layer (`backend/app/schemas/`):** Pydantic v2 models for alerts, normalized alerts, findings, triage, investigation, orchestration trace, risk, recommendations, and approvals.
- **Services Layer (`backend/app/services/`):** Deterministic IOC extraction/validation, provider-independent passive threat intelligence (`VirusTotalProvider`, disabled by default), single-alert evidence correlation, and risk scoring (`v1.0.0`).
- **Agents Layer (`backend/app/agents/`):** Deterministic Python modules (`supervisor_agent`, `triage_agent`, `investigation_agent`, `response_planner`). No LLM calls are implemented yet.
- **Graph Layer (`backend/app/graph/`):** Shared typed `AnalysisState`, conditional routing edges, instrumented nodes with timing/error tracking, and compiled `StateGraph`.
- **Frontend (`frontend/`):** Seven-workspace React 18 + TypeScript + Vite console using in-memory session state.

## Reserved / Planned Layers (Not Yet Implemented)

- **`backend/app/database/`:** Reserved for PostgreSQL persistence, migrations, and audit logs.
- **`backend/app/tools/` & `backend/app/utils/`:** Reserved for future shared defensive tooling.
- **LLM integrations, cross-alert correlation, approval mutations, authentication, and Docker:** Deferred to later phases.

## Security Principles

- Defensive-only design with human approval required for consequential recommendations (`execution_status = "not_executed"`).
- Zero trust for ingested alerts, logs, and external indicators (no code/shell execution).
- Environment-based secret management (`SecretStr` for API keys; never committed or logged).
- Explainable outputs linking risk scores and recommendations to correlated evidence references.
