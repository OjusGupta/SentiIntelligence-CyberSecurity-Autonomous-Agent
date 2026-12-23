"""Instrumented LangGraph node functions for supervisor-orchestrated alert analysis."""

import copy
from datetime import datetime, timezone
import re
import time
from typing import Any

from app.agents.investigation_agent import run_investigation
from app.agents.response_planner import generate_response_plan
from app.agents.supervisor_agent import (
    ALL_SPECIALIST_AGENTS,
    DEFAULT_MAX_RETRIES_PER_AGENT,
    DEFAULT_MAX_SUPERVISOR_STEPS,
    decide_next_step,
)
from app.agents.triage_agent import run_triage
from app.config import get_settings
from app.graph.state import AnalysisState
from app.schemas.alert import ALLOWED_SEVERITIES
from app.schemas.incident import AgentExecutionRecord, TriageResult
from app.services.evidence_correlator import CorrelatedEvidence, correlate_evidence
from app.services.ioc_extractor import IOC, extract_iocs
from app.services.risk_assessment import RiskAssessment, assess_risk
from app.services.threat_intel.schemas import IOCEnrichment, LookupStatus, ThreatIntelligenceSummary
from app.services.threat_intel.service import ThreatIntelService

_WHITESPACE_RE = re.compile(r"\s+")
_SOURCE_SEP_RE = re.compile(r"[\s\-]+")


def _clean_text(value: str) -> str:
    """Trim outer whitespace and collapse internal whitespace runs."""
    return _WHITESPACE_RE.sub(" ", value).strip()


def _clean_optional_text(value: str | None) -> str | None:
    """Clean an optional string value, returning None if unset or blank."""
    if value is None:
        return None
    cleaned = _clean_text(value)
    return cleaned if cleaned else None


def _normalize_source(source: str) -> str:
    """Normalize source names to lowercase snake_case format."""
    cleaned = _clean_text(source).lower()
    return _SOURCE_SEP_RE.sub("_", cleaned)


def _append_unique(items: list[str] | None, value: str) -> list[str]:
    result = list(items or [])
    if value not in result:
        result.append(value)
    return result


def _remove_value(items: list[str] | None, value: str) -> list[str]:
    return [item for item in (items or []) if item != value]


def _append_error(state: AnalysisState, message: str) -> list[str]:
    existing = list(state.get("errors") or [])
    existing.append(message)
    return existing


def _last_routing_reason(state: AnalysisState, expected_node: str | None = None) -> str | None:
    decisions = state.get("supervisor_decisions") or []
    for decision in reversed(decisions):
        if not isinstance(decision, dict):
            continue
        if expected_node is None or decision.get("next_node") == expected_node:
            reason = decision.get("reason")
            return str(reason) if reason is not None else None
    return None


def _compute_pending(completed: list[str], skipped: list[str], failed: list[str]) -> list[str]:
    done = set(completed) | set(skipped) | set(failed)
    return [agent for agent in ALL_SPECIALIST_AGENTS if agent not in done]


def _build_record(
    *,
    agent_name: str,
    status: str,
    started_at: datetime | None,
    ended_at: datetime | None,
    duration_ms: float | None,
    routing_reason: str | None,
    summary: str | None,
    error: str | None = None,
    attempt: int = 1,
) -> dict[str, Any]:
    record = AgentExecutionRecord(
        agent_name=agent_name,
        status=status,  # type: ignore[arg-type]
        started_at=started_at,
        ended_at=ended_at,
        duration_ms=round(duration_ms, 3) if duration_ms is not None else None,
        routing_reason=routing_reason,
        summary=summary,
        error=error,
        attempt=attempt,
    )
    return record.model_dump(mode="python")


def normalize_alert(state: AnalysisState) -> AnalysisState:
    """Deterministically normalize an alert without mutating the original input.

    No LLM is used. The raw event and optional fields are preserved safely.
    """
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    original = state.get("original_alert")
    history = list(state.get("execution_history") or [])
    summaries = dict(state.get("agent_summaries") or {})
    completed = list(state.get("completed_agents") or [])
    skipped = list(state.get("skipped_agents") or [])
    failed = list(state.get("failed_agents") or [])

    if not isinstance(original, dict):
        message = "Missing or invalid 'original_alert' in workflow state."
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        history.append(
            _build_record(
                agent_name="normalize_alert",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason="Entry point normalization step.",
                summary=None,
                error=message,
            )
        )
        failed = _append_unique(failed, "normalize_alert")
        return {
            "normalized_alert": None,
            "status": "failed",
            "workflow_status": "failed",
            "current_stage": "normalize_alert",
            "error": message,
            "errors": _append_error(state, message),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    try:
        severity = _clean_text(str(original["severity"])).lower()
        if severity not in ALLOWED_SEVERITIES:
            message = f"Unsupported severity value: '{severity}'."
            ended_at = datetime.now(timezone.utc)
            duration_ms = (time.perf_counter() - t0) * 1000.0
            history.append(
                _build_record(
                    agent_name="normalize_alert",
                    status="failed",
                    started_at=started_at,
                    ended_at=ended_at,
                    duration_ms=duration_ms,
                    routing_reason="Entry point normalization step.",
                    summary=None,
                    error=message,
                )
            )
            failed = _append_unique(failed, "normalize_alert")
            return {
                "normalized_alert": None,
                "status": "failed",
                "workflow_status": "failed",
                "current_stage": "normalize_alert",
                "error": message,
                "errors": _append_error(state, message),
                "completed_agents": completed,
                "skipped_agents": skipped,
                "failed_agents": failed,
                "pending_agents": _compute_pending(completed, skipped, failed),
                "execution_history": history,
                "agent_summaries": summaries,
            }

        raw_event: dict[str, Any] | None = original.get("raw_event")
        raw_event_copy = copy.deepcopy(raw_event) if raw_event is not None else None

        normalized: dict[str, Any] = {
            "alert_id": _clean_text(str(original["alert_id"])),
            "source": _normalize_source(str(original["source"])),
            "timestamp": original["timestamp"],
            "severity": severity,
            "title": _clean_text(str(original["title"])),
            "description": _clean_text(str(original["description"])),
            "source_ip": _clean_optional_text(original.get("source_ip")),
            "destination_ip": _clean_optional_text(original.get("destination_ip")),
            "hostname": _clean_optional_text(original.get("hostname")),
            "raw_event": raw_event_copy,
        }
    except KeyError as exc:
        message = f"Missing required alert field: {exc}."
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        history.append(
            _build_record(
                agent_name="normalize_alert",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason="Entry point normalization step.",
                summary=None,
                error=message,
            )
        )
        failed = _append_unique(failed, "normalize_alert")
        return {
            "normalized_alert": None,
            "status": "failed",
            "workflow_status": "failed",
            "current_stage": "normalize_alert",
            "error": message,
            "errors": _append_error(state, message),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    ended_at = datetime.now(timezone.utc)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    summary = f"Normalized alert '{normalized['alert_id']}' from source '{normalized['source']}'."
    completed = _append_unique(completed, "normalize_alert")
    summaries["normalize_alert"] = summary
    history.append(
        _build_record(
            agent_name="normalize_alert",
            status="completed",
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            routing_reason="Entry point normalization step.",
            summary=summary,
        )
    )

    return {
        "normalized_alert": normalized,
        "status": "completed",
        "current_stage": "normalize_alert",
        "error": None,
        "errors": list(state.get("errors") or []),
        "completed_agents": completed,
        "skipped_agents": skipped,
        "failed_agents": failed,
        "pending_agents": _compute_pending(completed, skipped, failed),
        "execution_history": history,
        "agent_summaries": summaries,
    }


def supervisor_node(
    state: AnalysisState,
    *,
    max_steps: int = DEFAULT_MAX_SUPERVISOR_STEPS,
    max_retries: int = DEFAULT_MAX_RETRIES_PER_AGENT,
    threat_intel_enabled: bool | None = None,
) -> AnalysisState:
    """Invoke the deterministic Supervisor Agent and record its routing decision."""
    ti_enabled = (
        threat_intel_enabled
        if threat_intel_enabled is not None
        else get_settings().threat_intel_enabled
    )
    decision = decide_next_step(
        dict(state),
        max_steps=max_steps,
        max_retries=max_retries,
        threat_intel_enabled=ti_enabled,
    )

    decisions = list(state.get("supervisor_decisions") or [])
    decisions.append(decision.model_dump(mode="python"))

    retry_counts = dict(state.get("retry_counts") or {})
    failed_set = set(state.get("failed_agents") or [])
    route_to_agent = {
        "triage": "triage_agent",
        "investigation": "investigation_agent",
        "ioc_extraction": "ioc_extraction",
        "threat_intelligence": "threat_intelligence_enrichment",
        "evidence_correlation": "evidence_correlation",
        "risk_assessment": "risk_assessment",
        "response_planning": "response_planning",
    }
    target_agent = route_to_agent.get(decision.next_node)
    if target_agent and target_agent in failed_set:
        retry_counts[target_agent] = retry_counts.get(target_agent, 0) + 1

    return {
        "current_stage": "supervisor",
        "next_node": decision.next_node,
        "supervisor_step_count": decision.step,
        "max_steps": max_steps,
        "supervisor_decisions": decisions,
        "retry_counts": retry_counts,
    }


def triage_alert(state: AnalysisState) -> AnalysisState:
    """Run the deterministic Alert Triage Agent on normalized_alert."""
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    routing_reason = _last_routing_reason(state, "triage")
    attempt = dict(state.get("retry_counts") or {}).get("triage_agent", 0) + 1
    history = list(state.get("execution_history") or [])
    summaries = dict(state.get("agent_summaries") or {})
    completed = list(state.get("completed_agents") or [])
    skipped = list(state.get("skipped_agents") or [])
    failed = list(state.get("failed_agents") or [])

    if state.get("status") == "failed" or not isinstance(state.get("normalized_alert"), dict):
        message = state.get("error") or "Cannot triage alert without a valid normalized_alert."
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        history.append(
            _build_record(
                agent_name="triage_agent",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=message,
                attempt=attempt,
            )
        )
        failed = _append_unique(failed, "triage_agent")
        return {
            "triage_result": None,
            "status": "failed",
            "current_stage": "triage_agent",
            "error": message,
            "errors": list(state.get("errors") or []),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    try:
        triage = run_triage(state["normalized_alert"])
    except Exception as exc:
        message = f"Alert triage failed: {type(exc).__name__}"
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        history.append(
            _build_record(
                agent_name="triage_agent",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=message,
                attempt=attempt,
            )
        )
        failed = _append_unique(failed, "triage_agent")
        return {
            "triage_result": None,
            "current_stage": "triage_agent",
            "error": message,
            "errors": _append_error(state, message),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    ended_at = datetime.now(timezone.utc)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    summary = (
        f"Classified alert as '{triage.category}' "
        f"(original: {triage.original_severity}, assessed: {triage.assessed_severity})."
    )
    completed = _append_unique(completed, "triage_agent")
    failed = _remove_value(failed, "triage_agent")
    summaries["triage_agent"] = summary
    history.append(
        _build_record(
            agent_name="triage_agent",
            status="completed",
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            routing_reason=routing_reason,
            summary=summary,
            attempt=attempt,
        )
    )

    return {
        "triage_result": triage.model_dump(mode="python"),
        "status": "completed",
        "current_stage": "triage_agent",
        "error": None,
        "errors": list(state.get("errors") or []),
        "completed_agents": completed,
        "skipped_agents": skipped,
        "failed_agents": failed,
        "pending_agents": _compute_pending(completed, skipped, failed),
        "execution_history": history,
        "agent_summaries": summaries,
    }


def investigate_alert(state: AnalysisState) -> AnalysisState:
    """Run the deterministic Log Investigation Agent on normalized_alert and triage output."""
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    routing_reason = _last_routing_reason(state, "investigation")
    attempt = dict(state.get("retry_counts") or {}).get("investigation_agent", 0) + 1
    history = list(state.get("execution_history") or [])
    summaries = dict(state.get("agent_summaries") or {})
    completed = list(state.get("completed_agents") or [])
    skipped = list(state.get("skipped_agents") or [])
    failed = list(state.get("failed_agents") or [])

    if state.get("status") == "failed" or not isinstance(state.get("normalized_alert"), dict):
        message = state.get("error") or "Cannot investigate alert without a valid normalized_alert."
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        history.append(
            _build_record(
                agent_name="investigation_agent",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=message,
                attempt=attempt,
            )
        )
        failed = _append_unique(failed, "investigation_agent")
        return {
            "investigation_result": None,
            "findings": [],
            "status": "failed",
            "current_stage": "investigation_agent",
            "error": message,
            "errors": list(state.get("errors") or []),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    triage_obj: TriageResult | None = None
    raw_triage = state.get("triage_result")
    if isinstance(raw_triage, dict):
        try:
            triage_obj = TriageResult.model_validate(raw_triage)
        except Exception as exc:
            message = f"Invalid triage result passed to investigation agent: {type(exc).__name__}"
            ended_at = datetime.now(timezone.utc)
            duration_ms = (time.perf_counter() - t0) * 1000.0
            history.append(
                _build_record(
                    agent_name="investigation_agent",
                    status="failed",
                    started_at=started_at,
                    ended_at=ended_at,
                    duration_ms=duration_ms,
                    routing_reason=routing_reason,
                    summary=None,
                    error=message,
                    attempt=attempt,
                )
            )
            failed = _append_unique(failed, "investigation_agent")
            return {
                "investigation_result": None,
                "findings": [],
                "current_stage": "investigation_agent",
                "error": message,
                "errors": _append_error(state, message),
                "completed_agents": completed,
                "skipped_agents": skipped,
                "failed_agents": failed,
                "pending_agents": _compute_pending(completed, skipped, failed),
                "execution_history": history,
                "agent_summaries": summaries,
            }

    try:
        investigation = run_investigation(state["normalized_alert"], triage=triage_obj)
    except Exception as exc:
        message = f"Alert investigation failed: {type(exc).__name__}"
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        history.append(
            _build_record(
                agent_name="investigation_agent",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=message,
                attempt=attempt,
            )
        )
        failed = _append_unique(failed, "investigation_agent")
        return {
            "investigation_result": None,
            "findings": [],
            "current_stage": "investigation_agent",
            "error": message,
            "errors": _append_error(state, message),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    findings_dicts = [finding.model_dump(mode="python") for finding in investigation.findings]
    ended_at = datetime.now(timezone.utc)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    summary = investigation.summary
    completed = _append_unique(completed, "investigation_agent")
    failed = _remove_value(failed, "investigation_agent")
    summaries["investigation_agent"] = summary
    history.append(
        _build_record(
            agent_name="investigation_agent",
            status="completed",
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            routing_reason=routing_reason,
            summary=summary,
            attempt=attempt,
        )
    )

    return {
        "investigation_result": investigation.model_dump(mode="python"),
        "findings": findings_dicts,
        "status": "completed",
        "current_stage": "investigation_agent",
        "error": None,
        "errors": list(state.get("errors") or []),
        "completed_agents": completed,
        "skipped_agents": skipped,
        "failed_agents": failed,
        "pending_agents": _compute_pending(completed, skipped, failed),
        "execution_history": history,
        "agent_summaries": summaries,
    }


def extract_iocs_node(state: AnalysisState) -> AnalysisState:
    """Extract and validate IOCs from normalized_alert and investigation evidence."""
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    routing_reason = _last_routing_reason(state, "ioc_extraction")
    attempt = dict(state.get("retry_counts") or {}).get("ioc_extraction", 0) + 1
    history = list(state.get("execution_history") or [])
    summaries = dict(state.get("agent_summaries") or {})
    completed = list(state.get("completed_agents") or [])
    skipped = list(state.get("skipped_agents") or [])
    failed = list(state.get("failed_agents") or [])
    enrichment_errors = list(state.get("enrichment_errors") or [])

    if state.get("status") == "failed" or not isinstance(state.get("normalized_alert"), dict):
        return {
            "extracted_iocs": [],
            "enrichment_errors": enrichment_errors,
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    try:
        iocs = extract_iocs(
            alert=state["normalized_alert"],
            investigation=state.get("investigation_result"),
        )
    except Exception as exc:
        error_msg = f"IOC extraction failed: {type(exc).__name__}"
        enrichment_errors.append(error_msg)
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        failed = _append_unique(failed, "ioc_extraction")
        history.append(
            _build_record(
                agent_name="ioc_extraction",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=error_msg,
                attempt=attempt,
            )
        )
        return {
            "extracted_iocs": [],
            "current_stage": "ioc_extraction",
            "enrichment_errors": enrichment_errors,
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    external_count = sum(1 for ioc in iocs if ioc.validation_status == "valid_external")
    summary = f"Extracted {len(iocs)} unique IOC(s) ({external_count} externally queryable)."
    ended_at = datetime.now(timezone.utc)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    completed = _append_unique(completed, "ioc_extraction")
    failed = _remove_value(failed, "ioc_extraction")
    summaries["ioc_extraction"] = summary
    history.append(
        _build_record(
            agent_name="ioc_extraction",
            status="completed",
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            routing_reason=routing_reason,
            summary=summary,
            attempt=attempt,
        )
    )

    return {
        "extracted_iocs": [ioc.model_dump(mode="python") for ioc in iocs],
        "current_stage": "ioc_extraction",
        "enrichment_errors": enrichment_errors,
        "completed_agents": completed,
        "skipped_agents": skipped,
        "failed_agents": failed,
        "pending_agents": _compute_pending(completed, skipped, failed),
        "execution_history": history,
        "agent_summaries": summaries,
    }


def enrich_threat_intel_node(
    state: AnalysisState,
    service: ThreatIntelService | None = None,
) -> AnalysisState:
    """Enrich extracted IOCs using the passive ThreatIntelService.

    Enrichment failures never crash the workflow or overwrite prior triage or
    investigation results.
    """
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    routing_reason = _last_routing_reason(state, "threat_intelligence")
    attempt = dict(state.get("retry_counts") or {}).get("threat_intelligence_enrichment", 0) + 1
    history = list(state.get("execution_history") or [])
    summaries = dict(state.get("agent_summaries") or {})
    completed = list(state.get("completed_agents") or [])
    skipped = list(state.get("skipped_agents") or [])
    failed = list(state.get("failed_agents") or [])
    enrichment_errors = list(state.get("enrichment_errors") or [])

    if state.get("status") == "failed" or not isinstance(state.get("normalized_alert"), dict):
        return {
            "enrichment_results": None,
            "enrichment_errors": enrichment_errors,
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    raw_iocs = state.get("extracted_iocs") or []
    iocs = [IOC.model_validate(item) for item in raw_iocs]
    active_service = service or ThreatIntelService(settings=get_settings())

    try:
        ti_summary = active_service.enrich_iocs(iocs)
    except Exception as exc:
        error_msg = f"Threat intelligence enrichment failed: {type(exc).__name__}"
        enrichment_errors.append(error_msg)
        fallback = ThreatIntelligenceSummary(
            enabled=get_settings().threat_intel_enabled,
            provider=get_settings().threat_intel_provider,
            status="unavailable",
            total_iocs_considered=len(iocs),
            skipped_count=len(iocs),
            results=[],
            errors=[error_msg],
        )
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        failed = _append_unique(failed, "threat_intelligence_enrichment")
        history.append(
            _build_record(
                agent_name="threat_intelligence_enrichment",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=error_msg,
                attempt=attempt,
            )
        )
        return {
            "enrichment_results": fallback.model_dump(mode="python"),
            "current_stage": "threat_intelligence_enrichment",
            "enrichment_errors": enrichment_errors,
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    enrichment_errors.extend(ti_summary.errors)
    ended_at = datetime.now(timezone.utc)
    duration_ms = (time.perf_counter() - t0) * 1000.0

    if ti_summary.status == "unavailable" and ti_summary.failed_count > 0:
        record_status = "failed"
        failed = _append_unique(failed, "threat_intelligence_enrichment")
        error_text = "; ".join(ti_summary.errors) if ti_summary.errors else "Provider unavailable."
        summary_text = (
            f"Threat intelligence unavailable (failed: {ti_summary.failed_count}, "
            f"skipped: {ti_summary.skipped_count})."
        )
    elif ti_summary.status == "skipped":
        record_status = "skipped"
        skipped = _append_unique(skipped, "threat_intelligence_enrichment")
        error_text = None
        summary_text = f"Enrichment skipped ({ti_summary.skipped_count} indicator(s))."
    else:
        record_status = "completed"
        completed = _append_unique(completed, "threat_intelligence_enrichment")
        failed = _remove_value(failed, "threat_intelligence_enrichment")
        error_text = None
        summary_text = (
            f"Enriched {ti_summary.enriched_count} indicator(s) via {ti_summary.provider} "
            f"(skipped: {ti_summary.skipped_count}, failed: {ti_summary.failed_count})."
        )

    summaries["threat_intelligence_enrichment"] = summary_text
    history.append(
        _build_record(
            agent_name="threat_intelligence_enrichment",
            status=record_status,
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            routing_reason=routing_reason,
            summary=summary_text,
            error=error_text,
            attempt=attempt,
        )
    )

    return {
        "enrichment_results": ti_summary.model_dump(mode="python"),
        "current_stage": "threat_intelligence_enrichment",
        "enrichment_errors": enrichment_errors,
        "completed_agents": completed,
        "skipped_agents": skipped,
        "failed_agents": failed,
        "pending_agents": _compute_pending(completed, skipped, failed),
        "execution_history": history,
        "agent_summaries": summaries,
    }


def correlate_evidence_node(
    state: AnalysisState,
    *,
    threat_intel_enabled: bool | None = None,
    threat_intel_provider: str | None = None,
) -> AnalysisState:
    """Correlate, deduplicate, and classify evidence from completed stages."""
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    routing_reason = _last_routing_reason(state, "evidence_correlation")
    attempt = dict(state.get("retry_counts") or {}).get("evidence_correlation", 0) + 1
    history = list(state.get("execution_history") or [])
    summaries = dict(state.get("agent_summaries") or {})
    completed = list(state.get("completed_agents") or [])
    skipped = list(state.get("skipped_agents") or [])
    failed = list(state.get("failed_agents") or [])
    enrichment_results = state.get("enrichment_results")

    settings = get_settings()
    ti_enabled = threat_intel_enabled if threat_intel_enabled is not None else settings.threat_intel_enabled
    ti_provider = threat_intel_provider or settings.threat_intel_provider

    # Record skipped threat intelligence cleanly before correlation sees enrichment_results.
    if (
        enrichment_results is None
        and "threat_intelligence_enrichment" not in completed
        and "threat_intelligence_enrichment" not in failed
        and "threat_intelligence_enrichment" not in skipped
    ):
        raw_iocs = state.get("extracted_iocs") or []
        iocs = [IOC.model_validate(item) for item in raw_iocs]
        skip_reason = routing_reason or "External threat intelligence enrichment was skipped."
        skipped_summary = ThreatIntelligenceSummary(
            enabled=ti_enabled,
            provider=ti_provider,
            status="skipped",
            total_iocs_considered=len(iocs),
            skipped_count=len(iocs),
            results=[
                IOCEnrichment(
                    indicator=ioc.normalized_value,
                    indicator_type=ioc.type,
                    provider=ti_provider,
                    lookup_status=LookupStatus.SKIPPED,
                    error=skip_reason,
                )
                for ioc in iocs
            ],
            errors=[],
        )
        enrichment_results = skipped_summary.model_dump(mode="python")
        skipped = _append_unique(skipped, "threat_intelligence_enrichment")
        summaries["threat_intelligence_enrichment"] = skip_reason
        history.append(
            _build_record(
                agent_name="threat_intelligence_enrichment",
                status="skipped",
                started_at=started_at,
                ended_at=started_at,
                duration_ms=0.0,
                routing_reason=skip_reason,
                summary=skip_reason,
            )
        )

    try:
        correlated = correlate_evidence(
            triage_result=state.get("triage_result"),
            investigation_result=state.get("investigation_result"),
            extracted_iocs=state.get("extracted_iocs"),
            enrichment_results=enrichment_results,
        )
    except Exception as exc:
        message = f"Evidence correlation failed: {type(exc).__name__}"
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        failed = _append_unique(failed, "evidence_correlation")
        history.append(
            _build_record(
                agent_name="evidence_correlation",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=message,
                attempt=attempt,
            )
        )
        return {
            "correlated_evidence": [],
            "enrichment_results": enrichment_results,
            "current_stage": "evidence_correlation",
            "errors": _append_error(state, message),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    ended_at = datetime.now(timezone.utc)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    summary = f"Correlated {len(correlated)} deduplicated evidence item(s)."
    completed = _append_unique(completed, "evidence_correlation")
    failed = _remove_value(failed, "evidence_correlation")
    summaries["evidence_correlation"] = summary
    history.append(
        _build_record(
            agent_name="evidence_correlation",
            status="completed",
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            routing_reason=routing_reason,
            summary=summary,
            attempt=attempt,
        )
    )

    return {
        "correlated_evidence": [item.model_dump(mode="python") for item in correlated],
        "enrichment_results": enrichment_results,
        "current_stage": "evidence_correlation",
        "completed_agents": completed,
        "skipped_agents": skipped,
        "failed_agents": failed,
        "pending_agents": _compute_pending(completed, skipped, failed),
        "execution_history": history,
        "agent_summaries": summaries,
    }


def risk_assessment_node(state: AnalysisState) -> AnalysisState:
    """Compute a deterministic, explainable risk score and confidence assessment."""
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    routing_reason = _last_routing_reason(state, "risk_assessment")
    attempt = dict(state.get("retry_counts") or {}).get("risk_assessment", 0) + 1
    history = list(state.get("execution_history") or [])
    summaries = dict(state.get("agent_summaries") or {})
    completed = list(state.get("completed_agents") or [])
    skipped = list(state.get("skipped_agents") or [])
    failed = list(state.get("failed_agents") or [])

    try:
        correlated = [
            CorrelatedEvidence.model_validate(item)
            for item in (state.get("correlated_evidence") or [])
        ]
        assessment = assess_risk(
            triage_result=state.get("triage_result"),
            investigation_result=state.get("investigation_result"),
            extracted_iocs=state.get("extracted_iocs"),
            enrichment_results=state.get("enrichment_results"),
            correlated_evidence=correlated,
        )
    except Exception as exc:
        message = f"Risk assessment failed: {type(exc).__name__}"
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        failed = _append_unique(failed, "risk_assessment")
        history.append(
            _build_record(
                agent_name="risk_assessment",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=message,
                attempt=attempt,
            )
        )
        return {
            "risk_assessment": None,
            "risk_assessment_status": "failed",
            "current_stage": "risk_assessment",
            "errors": _append_error(state, message),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    ended_at = datetime.now(timezone.utc)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    summary = (
        f"Risk '{assessment.classification}' ({assessment.score}/100); "
        f"confidence '{assessment.confidence_level}' ({assessment.confidence})."
    )
    completed = _append_unique(completed, "risk_assessment")
    failed = _remove_value(failed, "risk_assessment")
    summaries["risk_assessment"] = summary
    history.append(
        _build_record(
            agent_name="risk_assessment",
            status="completed",
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            routing_reason=routing_reason,
            summary=summary,
            attempt=attempt,
        )
    )

    return {
        "risk_assessment": assessment.model_dump(mode="python"),
        "risk_assessment_status": "completed",
        "current_stage": "risk_assessment",
        "completed_agents": completed,
        "skipped_agents": skipped,
        "failed_agents": failed,
        "pending_agents": _compute_pending(completed, skipped, failed),
        "execution_history": history,
        "agent_summaries": summaries,
    }


def plan_response_node(state: AnalysisState) -> AnalysisState:
    """Generate prioritized defensive recommendations and pending approval records."""
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    routing_reason = _last_routing_reason(state, "response_planning")
    attempt = dict(state.get("retry_counts") or {}).get("response_planning", 0) + 1
    history = list(state.get("execution_history") or [])
    summaries = dict(state.get("agent_summaries") or {})
    completed = list(state.get("completed_agents") or [])
    skipped = list(state.get("skipped_agents") or [])
    failed = list(state.get("failed_agents") or [])

    raw_risk = state.get("risk_assessment")
    if not isinstance(raw_risk, dict):
        message = "Cannot plan response without a completed risk_assessment."
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        failed = _append_unique(failed, "response_planning")
        history.append(
            _build_record(
                agent_name="response_planning",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=message,
                attempt=attempt,
            )
        )
        return {
            "response_recommendations": [],
            "approval_records": [],
            "current_stage": "response_planning",
            "errors": _append_error(state, message),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    try:
        assessment = RiskAssessment.model_validate(raw_risk)
        correlated = [
            CorrelatedEvidence.model_validate(item)
            for item in (state.get("correlated_evidence") or [])
        ]
        recommendations, approvals = generate_response_plan(
            risk_assessment=assessment,
            correlated_evidence=correlated,
            triage_result=state.get("triage_result"),
            investigation_result=state.get("investigation_result"),
            enrichment_results=state.get("enrichment_results"),
        )
    except Exception as exc:
        message = f"Response planning failed: {type(exc).__name__}"
        ended_at = datetime.now(timezone.utc)
        duration_ms = (time.perf_counter() - t0) * 1000.0
        failed = _append_unique(failed, "response_planning")
        history.append(
            _build_record(
                agent_name="response_planning",
                status="failed",
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                routing_reason=routing_reason,
                summary=None,
                error=message,
                attempt=attempt,
            )
        )
        return {
            "response_recommendations": [],
            "approval_records": [],
            "current_stage": "response_planning",
            "errors": _append_error(state, message),
            "completed_agents": completed,
            "skipped_agents": skipped,
            "failed_agents": failed,
            "pending_agents": _compute_pending(completed, skipped, failed),
            "execution_history": history,
            "agent_summaries": summaries,
        }

    ended_at = datetime.now(timezone.utc)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    summary = (
        f"Generated {len(recommendations)} defensive recommendation(s) "
        f"({len(approvals)} requiring human approval; none executed)."
    )
    completed = _append_unique(completed, "response_planning")
    failed = _remove_value(failed, "response_planning")
    summaries["response_planning"] = summary
    history.append(
        _build_record(
            agent_name="response_planning",
            status="completed",
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            routing_reason=routing_reason,
            summary=summary,
            attempt=attempt,
        )
    )

    return {
        "response_recommendations": [r.model_dump(mode="python") for r in recommendations],
        "approval_records": [a.model_dump(mode="python") for a in approvals],
        "current_stage": "response_planning",
        "completed_agents": completed,
        "skipped_agents": skipped,
        "failed_agents": failed,
        "pending_agents": _compute_pending(completed, skipped, failed),
        "execution_history": history,
        "agent_summaries": summaries,
    }


def finalize_node(
    state: AnalysisState,
    *,
    threat_intel_enabled: bool | None = None,
    threat_intel_provider: str | None = None,
) -> AnalysisState:
    """Finalize the workflow, recording any skipped optional stage cleanly."""
    now = datetime.now(timezone.utc)
    completed = list(state.get("completed_agents") or [])
    skipped = list(state.get("skipped_agents") or [])
    failed = list(state.get("failed_agents") or [])
    history = list(state.get("execution_history") or [])
    summaries = dict(state.get("agent_summaries") or {})
    enrichment_results = state.get("enrichment_results")

    settings = get_settings()
    ti_enabled = threat_intel_enabled if threat_intel_enabled is not None else settings.threat_intel_enabled
    ti_provider = threat_intel_provider or settings.threat_intel_provider

    # If the supervisor intentionally skipped threat intelligence, populate a structured skipped summary.
    if (
        state.get("status") != "failed"
        and enrichment_results is None
        and "threat_intelligence_enrichment" not in completed
        and "threat_intelligence_enrichment" not in failed
    ):
        raw_iocs = state.get("extracted_iocs") or []
        iocs = [IOC.model_validate(item) for item in raw_iocs]
        skip_reason = _last_routing_reason(state, "finalize") or (
            "External threat intelligence enrichment was skipped."
        )
        skipped_summary = ThreatIntelligenceSummary(
            enabled=ti_enabled,
            provider=ti_provider,
            status="skipped",
            total_iocs_considered=len(iocs),
            skipped_count=len(iocs),
            results=[
                IOCEnrichment(
                    indicator=ioc.normalized_value,
                    indicator_type=ioc.type,
                    provider=ti_provider,
                    lookup_status=LookupStatus.SKIPPED,
                    error=skip_reason,
                )
                for ioc in iocs
            ],
            errors=[],
        )
        enrichment_results = skipped_summary.model_dump(mode="python")
        skipped = _append_unique(skipped, "threat_intelligence_enrichment")
        summaries["threat_intelligence_enrichment"] = skip_reason
        history.append(
            _build_record(
                agent_name="threat_intelligence_enrichment",
                status="skipped",
                started_at=now,
                ended_at=now,
                duration_ms=0.0,
                routing_reason=skip_reason,
                summary=skip_reason,
            )
        )

    # Determine overall workflow status without masking failures.
    core_failed = (
        state.get("status") == "failed"
        or "normalize_alert" in failed
        or "triage_agent" in failed
        or "investigation_agent" in failed
    )
    if core_failed:
        workflow_status = "failed"
    elif failed or (state.get("enrichment_errors") or []):
        workflow_status = "completed_with_errors"
    else:
        workflow_status = "completed"

    final_summary = f"Workflow finalized with status '{workflow_status}'."
    summaries["finalize"] = final_summary
    history.append(
        _build_record(
            agent_name="finalize",
            status="completed" if workflow_status != "failed" else "failed",
            started_at=now,
            ended_at=now,
            duration_ms=0.0,
            routing_reason=_last_routing_reason(state, "finalize"),
            summary=final_summary,
            error=state.get("error") if workflow_status == "failed" else None,
        )
    )

    return {
        "current_stage": "finalize",
        "next_node": None,
        "workflow_status": workflow_status,
        "triage_result": state.get("triage_result"),
        "investigation_result": state.get("investigation_result"),
        "findings": list(state.get("findings") or []),
        "extracted_iocs": list(state.get("extracted_iocs") or []),
        "enrichment_results": enrichment_results,
        "correlated_evidence": list(state.get("correlated_evidence") or []),
        "risk_assessment": state.get("risk_assessment"),
        "risk_assessment_status": state.get("risk_assessment_status") or ("completed" if state.get("risk_assessment") else "failed"),
        "response_recommendations": list(state.get("response_recommendations") or []),
        "approval_records": list(state.get("approval_records") or []),
        "completed_agents": completed,
        "skipped_agents": skipped,
        "failed_agents": failed,
        "pending_agents": [],
        "execution_history": history,
        "agent_summaries": summaries,
    }
