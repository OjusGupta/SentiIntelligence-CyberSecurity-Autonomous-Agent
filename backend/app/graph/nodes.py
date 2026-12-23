"""Deterministic graph node functions for alert analysis."""

import copy
import re
from typing import Any

from app.agents.investigation_agent import run_investigation
from app.agents.triage_agent import run_triage
from app.config import get_settings
from app.graph.state import AnalysisState
from app.schemas.alert import ALLOWED_SEVERITIES
from app.schemas.incident import TriageResult
from app.services.ioc_extractor import IOC, extract_iocs
from app.services.threat_intel.schemas import ThreatIntelligenceSummary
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


def _append_error(state: AnalysisState, message: str) -> list[str]:
    existing = list(state.get("errors") or [])
    existing.append(message)
    return existing


def normalize_alert(state: AnalysisState) -> AnalysisState:
    """Deterministically normalize an alert without mutating the original input.

    No LLM is used. The raw event and optional fields are preserved safely.
    """
    original = state.get("original_alert")
    if not isinstance(original, dict):
        message = "Missing or invalid 'original_alert' in workflow state."
        return {
            "normalized_alert": None,
            "status": "failed",
            "error": message,
            "errors": _append_error(state, message),
        }

    try:
        severity = _clean_text(str(original["severity"])).lower()
        if severity not in ALLOWED_SEVERITIES:
            message = f"Unsupported severity value: '{severity}'."
            return {
                "normalized_alert": None,
                "status": "failed",
                "error": message,
                "errors": _append_error(state, message),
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
        return {
            "normalized_alert": None,
            "status": "failed",
            "error": message,
            "errors": _append_error(state, message),
        }

    return {
        "normalized_alert": normalized,
        "status": "completed",
        "error": None,
        "errors": list(state.get("errors") or []),
    }


def triage_alert(state: AnalysisState) -> AnalysisState:
    """Run the deterministic Alert Triage Agent on normalized_alert."""
    if state.get("status") == "failed" or not isinstance(state.get("normalized_alert"), dict):
        return {
            "triage_result": None,
            "status": "failed",
            "error": state.get("error") or "Cannot triage alert without a valid normalized_alert.",
            "errors": list(state.get("errors") or []),
        }

    try:
        triage = run_triage(state["normalized_alert"])
    except Exception as exc:
        message = f"Alert triage failed: {exc}"
        return {
            "triage_result": None,
            "status": "failed",
            "error": message,
            "errors": _append_error(state, message),
        }

    return {
        "triage_result": triage.model_dump(mode="python"),
        "status": "completed",
        "error": None,
        "errors": list(state.get("errors") or []),
    }


def investigate_alert(state: AnalysisState) -> AnalysisState:
    """Run the deterministic Log Investigation Agent on normalized_alert and triage output."""
    if state.get("status") == "failed" or not isinstance(state.get("normalized_alert"), dict):
        return {
            "investigation_result": None,
            "findings": [],
            "status": "failed",
            "error": state.get("error") or "Cannot investigate alert without a valid normalized_alert.",
            "errors": list(state.get("errors") or []),
        }

    triage_obj: TriageResult | None = None
    raw_triage = state.get("triage_result")
    if isinstance(raw_triage, dict):
        try:
            triage_obj = TriageResult.model_validate(raw_triage)
        except Exception as exc:
            message = f"Invalid triage result passed to investigation agent: {exc}"
            return {
                "investigation_result": None,
                "findings": [],
                "status": "failed",
                "error": message,
                "errors": _append_error(state, message),
            }

    try:
        investigation = run_investigation(state["normalized_alert"], triage=triage_obj)
    except Exception as exc:
        message = f"Alert investigation failed: {exc}"
        return {
            "investigation_result": None,
            "findings": [],
            "status": "failed",
            "error": message,
            "errors": _append_error(state, message),
        }

    findings_dicts = [finding.model_dump(mode="python") for finding in investigation.findings]
    return {
        "investigation_result": investigation.model_dump(mode="python"),
        "findings": findings_dicts,
        "status": "completed",
        "error": None,
        "errors": list(state.get("errors") or []),
    }


def extract_iocs_node(state: AnalysisState) -> AnalysisState:
    """Extract and validate IOCs from normalized_alert and investigation evidence."""
    if state.get("status") == "failed" or not isinstance(state.get("normalized_alert"), dict):
        return {
            "extracted_iocs": [],
            "enrichment_errors": list(state.get("enrichment_errors") or []),
        }

    try:
        iocs = extract_iocs(
            alert=state["normalized_alert"],
            investigation=state.get("investigation_result"),
        )
    except Exception as exc:
        error_msg = f"IOC extraction failed: {type(exc).__name__}"
        enrichment_errors = list(state.get("enrichment_errors") or [])
        enrichment_errors.append(error_msg)
        return {
            "extracted_iocs": [],
            "enrichment_errors": enrichment_errors,
        }

    return {
        "extracted_iocs": [ioc.model_dump(mode="python") for ioc in iocs],
        "enrichment_errors": list(state.get("enrichment_errors") or []),
    }


def enrich_threat_intel_node(
    state: AnalysisState,
    service: ThreatIntelService | None = None,
) -> AnalysisState:
    """Enrich extracted IOCs using the passive ThreatIntelService.

    Enrichment failures never crash the workflow or overwrite prior triage or
    investigation results.
    """
    if state.get("status") == "failed" or not isinstance(state.get("normalized_alert"), dict):
        return {
            "enrichment_results": None,
            "enrichment_errors": list(state.get("enrichment_errors") or []),
        }

    raw_iocs = state.get("extracted_iocs") or []
    iocs = [IOC.model_validate(item) for item in raw_iocs]
    active_service = service or ThreatIntelService(settings=get_settings())

    try:
        summary = active_service.enrich_iocs(iocs)
    except Exception as exc:
        error_msg = f"Threat intelligence enrichment failed: {type(exc).__name__}"
        enrichment_errors = list(state.get("enrichment_errors") or [])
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
        return {
            "enrichment_results": fallback.model_dump(mode="python"),
            "enrichment_errors": enrichment_errors,
        }

    enrichment_errors = list(state.get("enrichment_errors") or [])
    enrichment_errors.extend(summary.errors)
    return {
        "enrichment_results": summary.model_dump(mode="python"),
        "enrichment_errors": enrichment_errors,
    }
