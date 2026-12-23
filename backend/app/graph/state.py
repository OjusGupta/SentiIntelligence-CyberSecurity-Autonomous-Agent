"""Shared LangGraph state definitions for SentinelX alert analysis."""

from typing import Any, TypedDict


class AnalysisState(TypedDict, total=False):
    """Typed state passed through the supervisor-orchestrated alert analysis workflow."""

    # Phase 1 fields (preserved)
    original_alert: dict[str, Any]
    normalized_alert: dict[str, Any] | None
    status: str
    error: str | None

    # Phase 2 fields (preserved)
    triage_result: dict[str, Any] | None
    investigation_result: dict[str, Any] | None
    findings: list[dict[str, Any]]
    errors: list[str]

    # Phase 3 fields (preserved)
    extracted_iocs: list[dict[str, Any]]
    enrichment_results: dict[str, Any] | None
    enrichment_errors: list[str]

    # Phase 4 orchestration fields (preserved)
    current_stage: str
    next_node: str | None
    completed_agents: list[str]
    pending_agents: list[str]
    skipped_agents: list[str]
    failed_agents: list[str]
    execution_history: list[dict[str, Any]]
    supervisor_decisions: list[dict[str, Any]]
    retry_counts: dict[str, int]
    supervisor_step_count: int
    max_steps: int
    workflow_status: str
    agent_summaries: dict[str, str]

    # Phase 5 risk assessment & response planning fields
    correlated_evidence: list[dict[str, Any]]
    risk_assessment: dict[str, Any] | None
    risk_assessment_status: str
    response_recommendations: list[dict[str, Any]]
    approval_records: list[dict[str, Any]]
