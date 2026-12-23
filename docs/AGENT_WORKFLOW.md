# SentinelX Agent Workflow

## Implemented Workflow (Phases 2–5)

SentinelX orchestrates single-alert analysis through a deterministic, supervisor-driven LangGraph `StateGraph`. Each node updates a typed `AnalysisState` and records an `AgentExecutionRecord` with status, timestamps, duration, routing reason, summary, error, and attempt count.

```text
START → normalize_alert → supervisor
      ├── triage               → triage_agent                   → supervisor
      ├── investigation        → investigation_agent            → supervisor
      ├── ioc_extraction       → ioc_extraction                 → supervisor
      ├── threat_intelligence  → threat_intelligence_enrichment → supervisor
      ├── evidence_correlation → evidence_correlation           → supervisor
      ├── risk_assessment      → risk_assessment                → supervisor
      ├── response_planning    → response_planning              → supervisor
      └── finalize             → finalize                       → END
```

## Implemented Nodes & Responsibilities

1. **`normalize_alert`:** Trims/collapses whitespace, lowercases severity, normalizes `source` to `snake_case`, deep-copies `raw_event`, and preserves the original input unmutated.
2. **`supervisor` (`supervisor_agent.py`):** Deterministic router emitting structured `SupervisorDecision` objects. Enforces dependency order, skips threat intelligence when disabled or no external IOCs exist, bounds retries (`max_retries=1`), and enforces `max_steps=20`.
3. **`triage_agent` (`triage_agent.py`):** Rule-based classification (`authentication`, `network`, `endpoint`, `data_access`, `suspicious_activity`, `unknown`), independent `original_severity` vs `assessed_severity`, suspicious indicators, and missing-information list.
4. **`investigation_agent` (`investigation_agent.py`):** Evaluates 5 patterns (repeated auth failures, explicit success after failures, outbound data transfer, endpoint activity, benign admin context) and separates observed facts from hypotheses; emits `insufficient_evidence` when telemetry is lacking.
5. **`ioc_extraction` (`ioc_extractor.py`):** Extracts and validates IPv4, IPv6, domain, URL, MD5, SHA-1, and SHA-256 indicators; marks private/reserved/test ranges so they are never sent externally.
6. **`threat_intelligence_enrichment` (`services/threat_intel/`):** Optional passive VirusTotal API v3 `GET` lookups (disabled by default via `THREAT_INTEL_ENABLED=false`).
7. **`evidence_correlation` (`evidence_correlator.py`):** Single-alert deduplication and categorization (`fact`, `context`, `unavailable`; `supporting`, `conflicting`, `neutral`) with traceability back to source findings.
8. **`risk_assessment` (`risk_assessment.py`):** Deterministic `0–100` risk score (`v1.0.0`) and separate confidence rating.
9. **`response_planning` (`response_planner.py`):** Produces prioritized, evidence-grounded recommendations (`execution_status="not_executed"`) and `pending` approval records for consequential actions.
10. **`finalize`:** Records final `workflow_status` (`completed`, `completed_with_errors`, `failed`) while preserving all prior successful outputs.

## Planned Enhancements (Not Yet Implemented)

- Optional LLM-backed reasoning and supervisor planning with deterministic fallback.
- Cross-alert event correlation and multi-event timeline reconstruction.
- Persistent storage of workflow runs and approval state transitions.

## Guardrails

- No agent executes destructive or automated remediation actions autonomously.
- No LLM prompts or external API calls are required to run tests or default analysis.
- Secrets and API credentials are never logged or returned in workflow traces.
