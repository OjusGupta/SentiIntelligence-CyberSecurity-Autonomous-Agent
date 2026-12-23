# SentinelX

SentinelX is a defensive multi-agent cybersecurity threat intelligence and incident response platform.

## Problem Statement

Modern security operations teams face high alert volumes, fragmented telemetry, and slow manual triage. Critical indicators often remain buried across disparate logs, making it difficult to correlate events accurately, assess true risk, and produce timely, explainable defensive response actions.

SentinelX addresses this by orchestrating specialized defensive AI agents through a structured workflow to analyze security alerts, investigate suspicious activity, enrich threat indicators, correlate related events, assess incident risk, and generate explainable defensive response recommendations.

## Planned Multi-Agent Architecture

SentinelX is designed around a stateful, graph-orchestrated multi-agent backend powered by LangGraph and LangChain:

- **Ingestion & Triage Agent** — Normalizes incoming security alerts, validates schemas, and determines initial priority and routing.
- **Investigation Agent** — Examines alert context, related logs, and host/network artifacts to identify suspicious behavior.
- **Threat Intelligence Enrichment Agent** — Enriches indicators of compromise (IPs, domains, hashes, URLs) using defensive intelligence sources.
- **Event Correlation Agent** — Links related alerts and events over time to reconstruct potential incident timelines and attack chains.
- **Risk Assessment Agent** — Evaluates severity, confidence, asset criticality, and potential impact to assign an explainable risk score.
- **Response Recommendation Agent** — Produces structured, auditable, human-reviewable defensive containment and remediation recommendations.

All agent outputs are strictly defensive and intended to support human analysts with clear reasoning and traceability.

## Technology Stack

- **Language:** Python 3.11+
- **API Framework:** FastAPI & Uvicorn
- **Validation & Settings:** Pydantic & pydantic-settings
- **Agent Orchestration:** LangGraph & LangChain
- **Environment Management:** python-dotenv
- **Testing:** Pytest & httpx
- **Database (Later Phase):** PostgreSQL
- **Frontend (Later Phase):** React
- **Containerization (Later Phase):** Docker

## Project Development Phases

1. **Phase 1 — Repository Initialization (Current):** Establish project structure, documentation, configuration templates, and ignore rules. No agents, LLM calls, database connections, or frontend code yet.
2. **Phase 2 — Core Backend & Schemas:** Implement FastAPI application setup, configuration loading, Pydantic alert/incident schemas, health endpoint, and basic alert API routes with tests.
3. **Phase 3 — LangGraph Workflow Skeleton:** Define graph state, nodes, edges, and deterministic workflow execution with unit tests (no live LLM required yet).
4. **Phase 4 — Multi-Agent & Tool Implementation:** Implement specialized defensive agents, threat indicator enrichment tools, and LLM integrations with strict guardrails.
5. **Phase 5 — Persistence & Event Correlation:** Integrate PostgreSQL for storing alerts, incidents, enriched indicators, and audit trails.
6. **Phase 6 — Frontend Dashboard:** Build the React analyst interface for alert submission, investigation inspection, risk views, and response approval.
7. **Phase 7 — Hardening, Evaluation & Deployment:** Add Docker support, end-to-end tests, security hardening, and evaluation datasets.

See [docs/DEVELOPMENT_PLAN.md](docs/DEVELOPMENT_PLAN.md) for more detail.

## Repository Layout

```text
SentinelX/
├── backend/         # FastAPI app, schemas, agents, LangGraph workflow, tools, tests
├── data/            # Sample security logs and test alerts
├── frontend/        # React UI (later phase)
├── docs/            # Architecture, workflow, and development plan documentation
├── AGENTS.md        # Guidelines for AI coding agents
├── README.md        # Project overview
├── .gitignore       # Git ignore rules
└── .env.example     # Root environment variable template
```

## Running the Backend

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

- Health check: `http://127.0.0.1:8000/health`
- Swagger UI: `http://127.0.0.1:8000/docs`
- Analyze endpoint: `POST http://127.0.0.1:8000/api/v1/alerts/analyze`

External threat intelligence enrichment is **disabled by default** (`THREAT_INTEL_ENABLED=false`). No API key is required to run or test locally.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Agent Workflow](docs/AGENT_WORKFLOW.md)
- [Threat Intelligence & IOC Enrichment](docs/THREAT_INTELLIGENCE.md)
- [Multi-Agent Supervisor & Orchestration](docs/ORCHESTRATION.md)
- [Risk Assessment & Response Planning](docs/RISK_ASSESSMENT.md)
- [Development Plan](docs/DEVELOPMENT_PLAN.md)
- [AI Agent Guidelines](AGENTS.md)
