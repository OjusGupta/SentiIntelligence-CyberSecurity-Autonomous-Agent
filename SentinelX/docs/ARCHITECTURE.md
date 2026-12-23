# SentinelX Architecture

## Overview

SentinelX is designed as a modular, defensive cybersecurity platform separating the API layer, data validation schemas, stateful multi-agent orchestration, defensive tooling, persistence, and analyst UI.

## High-Level Components

```text
[Analyst / SIEM / Log Sources]
              │
              ▼
   [Frontend UI (React)]          (Later Phase)
              │
              ▼
     [FastAPI Backend]
  ┌───────────────────────┐
  │ API Routes            │  backend/app/api/routes/
  │ Pydantic Schemas      │  backend/app/schemas/
  │ Application Services  │  backend/app/services/
  └───────────┬───────────┘
              ▼
   [LangGraph Workflow]           backend/app/graph/
  ┌───────────────────────┐
  │ Shared Graph State    │  state.py
  │ Agent & Utility Nodes │  nodes.py
  │ Routing Edges         │  edges.py
  │ Compiled Workflow     │  workflow.py
  └───────────┬───────────┘
              ▼
  [Specialized Agents & Tools]    backend/app/agents/ & tools/
              │
              ▼
  [PostgreSQL Database]           backend/app/database/ (Later Phase)
```

## Layer Responsibilities

### 1. API Layer (`backend/app/api/`)
- Exposes HTTP endpoints for health checks (`health.py`) and alert/incident ingestion and retrieval (`alerts.py`).
- Remains thin: delegates validation to Pydantic schemas and orchestration to services.

### 2. Schema Layer (`backend/app/schemas/`)
- Defines canonical Pydantic models for incoming security alerts (`alert.py`) and correlated incidents/recommendations (`incident.py`).
- Enforces strict input validation and predictable output contracts across API, graph, and storage layers.

### 3. Services Layer (`backend/app/services/`)
- Encapsulates business logic bridging API routes, workflow execution, and persistence.
- Ensures routes do not directly manipulate LangGraph internals or database sessions.

### 4. Graph Orchestration Layer (`backend/app/graph/`)
- `state.py` — Typed shared state passed through the LangGraph workflow.
- `nodes.py` — Discrete node functions invoking agents, enrichment, correlation, or formatting logic.
- `edges.py` — Conditional and linear routing rules controlling investigation paths.
- `workflow.py` — Assembles and compiles the LangGraph `StateGraph`.

### 5. Agents Layer (`backend/app/agents/`)
- Contains specialized defensive agents with clearly bounded responsibilities, prompts, and structured output schemas.

### 6. Tools Layer (`backend/app/tools/`)
- Provides safe, read-only/defensive utilities (e.g., indicator parsing, log lookup, threat intelligence enrichment).
- All external input is treated as untrusted data.

### 7. Database Layer (`backend/app/database/`)
- Reserved for PostgreSQL models, migrations, and repository helpers in a later phase.

### 8. Utilities (`backend/app/utils/`)
- Shared helpers such as safe logging, timestamp normalization, and identifier extraction.

### 9. Data Directory (`data/`)
- `sample_logs/` — Synthetic or sanitized sample logs for development and evaluation.
- `test_alerts/` — Fixture alert payloads for repeatable testing.

### 10. Frontend (`frontend/`)
- Reserved for the React analyst dashboard in a later phase.

## Security Principles

- Defensive-only design with human-in-the-loop approval for response actions.
- Zero trust for ingested alerts, logs, and external indicators (no code execution).
- Environment-based secret management; API keys are never committed or logged.
- Explainable outputs linking every risk score and recommendation to supporting evidence.
