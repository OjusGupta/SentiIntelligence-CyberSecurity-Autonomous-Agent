# SentinelX Development Plan

## Phase 1 — Repository Initialization (Current)
- Establish the target directory layout for backend, data, frontend, docs, and tests.
- Create core documentation: `README.md`, `AGENTS.md`, `docs/ARCHITECTURE.md`, `docs/AGENT_WORKFLOW.md`, and `docs/DEVELOPMENT_PLAN.md`.
- Create initial `backend/requirements.txt`, `.gitignore`, and `.env.example` templates.
- Do not implement agents, LLM integrations, database connections, or frontend code.

## Phase 2 — Backend Foundation & API Contracts
- Implement Pydantic settings in `backend/app/config.py`.
- Create FastAPI application entrypoint in `backend/app/main.py`.
- Define Pydantic schemas in `backend/app/schemas/alert.py` and `incident.py`.
- Implement initial routes in `backend/app/api/routes/health.py` and `alerts.py`.
- Add baseline tests in `backend/tests/test_alerts.py`.

## Phase 3 — LangGraph Workflow Skeleton
- Define typed workflow state in `backend/app/graph/state.py`.
- Create stubbed/deterministic nodes and conditional routing in `nodes.py` and `edges.py`.
- Assemble the compiled graph in `backend/app/graph/workflow.py`.
- Add workflow tests in `backend/tests/test_workflow.py`.

## Phase 4 — Defensive Multi-Agent & Tooling Implementation
- Implement specialized agents under `backend/app/agents/`.
- Add safe, read-only indicator parsing and threat intelligence enrichment tools under `backend/app/tools/`.
- Integrate LLM provider configuration securely via environment variables.
- Add unit tests with mocked external calls and deterministic fixtures from `data/`.

## Phase 5 — Persistence & Event Correlation
- Integrate PostgreSQL in `backend/app/database/`.
- Persist alerts, enriched indicators, correlated incidents, timelines, and audit logs.
- Add service-layer coordination in `backend/app/services/`.

## Phase 6 — React Analyst Frontend
- Initialize the React application inside `frontend/`.
- Build views for alert submission, investigation traces, enriched indicators, timelines, risk breakdown, and response recommendations.

## Phase 7 — Containerization, Security Hardening & Evaluation
- Add Dockerfiles and local orchestration configuration.
- Expand automated tests (unit, integration, and security regression tests).
- Benchmark workflow quality and explainability against curated `data/test_alerts/` scenarios.
