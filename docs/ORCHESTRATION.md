# SentinelX Multi-Agent Supervisor & Orchestration (Phase 4)

## Overview

Phase 4 replaces the fixed sequential LangGraph pipeline with a deterministic, supervisor-driven multi-agent orchestration architecture. The supervisor inspects the shared `AnalysisState`, enforces dependencies, skips unnecessary optional stages, prevents duplicate runs and infinite loops, applies bounded retries, and records a complete execution trace.

## Architecture Diagram

```mermaid
flowchart TD
    START([START]) --> NORM[normalize_alert]
    NORM --> SUP{supervisor}
    SUP -->|triage| TRI[triage_agent]
    SUP -->|investigation| INV[investigation_agent]
    SUP -->|ioc_extraction| IOC[ioc_extraction]
    SUP -->|threat_intelligence| TI[threat_intelligence_enrichment]
    SUP -->|finalize| FIN[finalize]
    TRI --> SUP
    INV --> SUP
    IOC --> SUP
    TI --> SUP
    FIN --> END([END])
```

## Supervisor Responsibilities

Implemented in `backend/app/agents/supervisor_agent.py`:

- Emits structured `SupervisorDecision` objects (`step`, `next_node`, `reason`, `timestamp`).
- Enforces dependency ordering: `normalize_alert` → `triage_agent` → `investigation_agent` → `ioc_extraction` → `threat_intelligence_enrichment` → `finalize`.
- Skips `threat_intelligence_enrichment` when external lookups are disabled or when no `valid_external` IOCs were extracted.
- Prevents duplicate execution of completed/skipped agents.
- Enforces a hard `max_steps` limit (default `12`) to prevent infinite loops.
- Allows bounded retries (`max_retries`, default `1`) for failed specialist agents.
- Routes directly to `finalize` if normalization fails or core specialists exhaust retries.

No LLM is required in Phase 4. The supervisor is intentionally deterministic and modular so an optional LLM-backed planner with deterministic fallback can be introduced later.

## Shared State & Execution Tracking

`AnalysisState` (`backend/app/graph/state.py`) tracks:

- Phase 1–3 fields (`original_alert`, `normalized_alert`, `triage_result`, `investigation_result`, `findings`, `extracted_iocs`, `enrichment_results`, `enrichment_errors`).
- Orchestration fields (`current_stage`, `next_node`, `completed_agents`, `pending_agents`, `skipped_agents`, `failed_agents`, `execution_history`, `supervisor_decisions`, `retry_counts`, `supervisor_step_count`, `max_steps`, `workflow_status`, `agent_summaries`).

Every node appends an `AgentExecutionRecord` containing:
- `agent_name`, `status` (`completed`, `failed`, `skipped`, etc.)
- `started_at`, `ended_at`, `duration_ms`
- `routing_reason`, `summary`, `error`, `attempt`

API keys, credentials, and raw secrets are never written to execution traces.

## Failure Recovery

- A failure in optional `threat_intelligence_enrichment` never erases successful triage or investigation results.
- The supervisor retries failed agents up to `max_retries` and then finalizes safely.
- `workflow_status` distinguishes:
  - `completed` — All executed stages succeeded.
  - `completed_with_errors` — Core analysis succeeded; an optional stage failed.
  - `failed` — Core analysis failed (normalization, triage, or investigation).
- Backward-compatible `status` remains `"completed"` when core analysis succeeds.

## Running Tests & Backend

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

## Known Limitations

- Deterministic routing rules only (no LLM supervisor yet).
- Single-alert execution; no cross-alert correlation, persistence, or risk scoring engine yet.
- Retry policy is uniform across transient node failures; provider-specific HTTP retry rules live inside `VirusTotalProvider`.
