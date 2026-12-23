"""Deterministic, rule-based Supervisor Agent for multi-agent orchestration.

No LLM is required. The supervisor inspects the shared AnalysisState, enforces
execution dependencies, prevents duplicate runs and infinite loops, handles
bounded retries, and emits structured SupervisorDecision objects.
"""

from datetime import datetime, timezone
from typing import Any

from app.schemas.incident import RouteTarget, SupervisorDecision

DEFAULT_MAX_SUPERVISOR_STEPS = 20
DEFAULT_MAX_RETRIES_PER_AGENT = 1

ALL_SPECIALIST_AGENTS: tuple[str, ...] = (
    "triage_agent",
    "investigation_agent",
    "ioc_extraction",
    "threat_intelligence_enrichment",
    "evidence_correlation",
    "risk_assessment",
    "response_planning",
)


def _has_external_iocs(extracted_iocs: list[dict[str, Any]]) -> bool:
    return any(
        isinstance(item, dict) and item.get("validation_status") == "valid_external"
        for item in extracted_iocs
    )


def _can_attempt(
    agent_name: str,
    completed: set[str],
    skipped: set[str],
    failed: set[str],
    retry_counts: dict[str, int],
    max_retries: int,
) -> bool:
    if agent_name in completed or agent_name in skipped:
        return False
    if agent_name in failed:
        return retry_counts.get(agent_name, 0) < max_retries
    return True


def _make_decision(step: int, next_node: RouteTarget, reason: str) -> SupervisorDecision:
    return SupervisorDecision(
        step=step,
        next_node=next_node,
        reason=reason,
        timestamp=datetime.now(timezone.utc),
    )


def decide_next_step(
    state: dict[str, Any],
    *,
    max_steps: int = DEFAULT_MAX_SUPERVISOR_STEPS,
    max_retries: int = DEFAULT_MAX_RETRIES_PER_AGENT,
    threat_intel_enabled: bool = False,
) -> SupervisorDecision:
    """Return the next deterministic routing decision for the current workflow state."""
    step = int(state.get("supervisor_step_count") or 0) + 1
    completed = set(state.get("completed_agents") or [])
    skipped = set(state.get("skipped_agents") or [])
    failed = set(state.get("failed_agents") or [])
    retry_counts: dict[str, int] = dict(state.get("retry_counts") or {})
    extracted_iocs: list[dict[str, Any]] = list(state.get("extracted_iocs") or [])

    # 1. Hard step limit prevents infinite routing loops.
    if step > max_steps:
        return _make_decision(
            step,
            "finalize",
            f"Maximum supervisor step limit ({max_steps}) reached; finalizing safely.",
        )

    # 2. Normalization must succeed before any specialist agent can execute.
    if state.get("status") == "failed" or not isinstance(state.get("normalized_alert"), dict):
        return _make_decision(
            step,
            "finalize",
            "Alert normalization did not succeed; skipping specialist agents and finalizing.",
        )

    # 3. Triage agent runs first after normalization.
    if _can_attempt("triage_agent", completed, skipped, failed, retry_counts, max_retries):
        reason = (
            "Retrying triage_agent after transient failure."
            if "triage_agent" in failed
            else "Alert is normalized; routing to triage_agent for classification and severity assessment."
        )
        return _make_decision(step, "triage", reason)

    if "triage_agent" in failed and "triage_agent" not in completed:
        return _make_decision(
            step,
            "finalize",
            "triage_agent failed and exhausted retries; finalizing without fabricating downstream results.",
        )

    # 4. Investigation agent depends on completed triage.
    if _can_attempt("investigation_agent", completed, skipped, failed, retry_counts, max_retries):
        reason = (
            "Retrying investigation_agent after transient failure."
            if "investigation_agent" in failed
            else "Triage completed; routing to investigation_agent for evidence-based analysis."
        )
        return _make_decision(step, "investigation", reason)

    if "investigation_agent" in failed and "investigation_agent" not in completed:
        return _make_decision(
            step,
            "finalize",
            "investigation_agent failed and exhausted retries; finalizing with preserved triage results.",
        )

    # 5. IOC extraction runs after investigation so evidence items are available.
    if _can_attempt("ioc_extraction", completed, skipped, failed, retry_counts, max_retries):
        reason = (
            "Retrying ioc_extraction after transient failure."
            if "ioc_extraction" in failed
            else "Investigation completed; routing to ioc_extraction to extract and validate indicators."
        )
        return _make_decision(step, "ioc_extraction", reason)

    # 6. Threat intelligence enrichment depends on completed IOC extraction.
    ti_pending = _can_attempt(
        "threat_intelligence_enrichment",
        completed,
        skipped,
        failed,
        retry_counts,
        max_retries,
    )
    if "ioc_extraction" in completed and ti_pending:
        if not threat_intel_enabled:
            # Skip TI and proceed to evidence correlation.
            if _can_attempt("evidence_correlation", completed, skipped, failed, retry_counts, max_retries):
                return _make_decision(
                    step,
                    "evidence_correlation",
                    "External threat intelligence is disabled; skipping enrichment and routing to evidence_correlation.",
                )
        elif not _has_external_iocs(extracted_iocs):
            if _can_attempt("evidence_correlation", completed, skipped, failed, retry_counts, max_retries):
                return _make_decision(
                    step,
                    "evidence_correlation",
                    "No externally queryable IOCs extracted; skipping enrichment and routing to evidence_correlation.",
                )
        else:
            reason = (
                "Retrying threat_intelligence_enrichment after transient failure."
                if "threat_intelligence_enrichment" in failed
                else "Externally queryable IOCs extracted and threat intelligence is enabled; routing to enrichment."
            )
            return _make_decision(step, "threat_intelligence", reason)

    # 7. Evidence correlation runs after investigation, IOC extraction, and TI (or skip/exhausted).
    if _can_attempt("evidence_correlation", completed, skipped, failed, retry_counts, max_retries):
        reason = (
            "Retrying evidence_correlation after transient failure."
            if "evidence_correlation" in failed
            else "Evidence collection finished; routing to evidence_correlation to deduplicate and link observations."
        )
        return _make_decision(step, "evidence_correlation", reason)

    # 8. Risk assessment depends on evidence correlation.
    if (
        "evidence_correlation" in completed
        and _can_attempt("risk_assessment", completed, skipped, failed, retry_counts, max_retries)
    ):
        reason = (
            "Retrying risk_assessment after transient failure."
            if "risk_assessment" in failed
            else "Evidence correlation completed; routing to risk_assessment for deterministic scoring."
        )
        return _make_decision(step, "risk_assessment", reason)

    # If risk assessment failed permanently, do NOT fabricate response recommendations.
    if "risk_assessment" in failed and "risk_assessment" not in completed:
        return _make_decision(
            step,
            "finalize",
            "risk_assessment failed and exhausted retries; finalizing without fabricated recommendations.",
        )

    # 9. Response planning depends on completed risk assessment.
    if (
        "risk_assessment" in completed
        and _can_attempt("response_planning", completed, skipped, failed, retry_counts, max_retries)
    ):
        reason = (
            "Retrying response_planning after transient failure."
            if "response_planning" in failed
            else "Risk assessment completed; routing to response_planning for defensive recommendations."
        )
        return _make_decision(step, "response_planning", reason)

    # 10. All applicable stages are done (completed, skipped, or exhausted retries).
    return _make_decision(
        step,
        "finalize",
        "All applicable specialist agents have completed, been skipped, or reached retry limits; finalizing.",
    )
