"""Supervisor-driven LangGraph workflow assembly for SentinelX alert analysis."""

from typing import Any

from langgraph.graph import END, START, StateGraph

from app.agents.supervisor_agent import (
    DEFAULT_MAX_RETRIES_PER_AGENT,
    DEFAULT_MAX_SUPERVISOR_STEPS,
)
from app.graph.edges import route_from_supervisor
from app.graph.nodes import (
    correlate_evidence_node,
    enrich_threat_intel_node,
    extract_iocs_node,
    finalize_node,
    investigate_alert,
    normalize_alert,
    plan_response_node,
    risk_assessment_node,
    supervisor_node,
    triage_alert,
)
from app.graph.state import AnalysisState
from app.services.threat_intel.service import ThreatIntelService


def build_analysis_workflow(
    threat_intel_service: ThreatIntelService | None = None,
    *,
    max_steps: int = DEFAULT_MAX_SUPERVISOR_STEPS,
    max_retries: int = DEFAULT_MAX_RETRIES_PER_AGENT,
) -> Any:
    """Build and compile the Phase 5 supervisor-driven LangGraph workflow.

    Flow:
    START -> normalize_alert -> supervisor
          -- triage               -> triage_agent                   -> supervisor
          -- investigation        -> investigation_agent            -> supervisor
          -- ioc_extraction       -> ioc_extraction                 -> supervisor
          -- threat_intelligence  -> threat_intelligence_enrichment -> supervisor
          -- evidence_correlation -> evidence_correlation           -> supervisor
          -- risk_assessment      -> risk_assessment                -> supervisor
          -- response_planning    -> response_planning              -> supervisor
          -- finalize             -> finalize                       -> END
    """
    ti_enabled: bool | None = None
    ti_provider: str | None = None
    if threat_intel_service is not None:
        settings = getattr(threat_intel_service, "_settings", None)
        if settings is not None:
            ti_enabled = bool(settings.threat_intel_enabled)
            ti_provider = str(settings.threat_intel_provider)

    def _supervisor(state: AnalysisState) -> AnalysisState:
        return supervisor_node(
            state,
            max_steps=max_steps,
            max_retries=max_retries,
            threat_intel_enabled=ti_enabled,
        )

    def _enrich(state: AnalysisState) -> AnalysisState:
        return enrich_threat_intel_node(state, service=threat_intel_service)

    def _correlate(state: AnalysisState) -> AnalysisState:
        return correlate_evidence_node(
            state,
            threat_intel_enabled=ti_enabled,
            threat_intel_provider=ti_provider,
        )

    def _finalize(state: AnalysisState) -> AnalysisState:
        return finalize_node(
            state,
            threat_intel_enabled=ti_enabled,
            threat_intel_provider=ti_provider,
        )

    graph = StateGraph(AnalysisState)
    graph.add_node("normalize_alert", normalize_alert)
    graph.add_node("supervisor", _supervisor)
    graph.add_node("triage_agent", triage_alert)
    graph.add_node("investigation_agent", investigate_alert)
    graph.add_node("ioc_extraction", extract_iocs_node)
    graph.add_node("threat_intelligence_enrichment", _enrich)
    graph.add_node("evidence_correlation", _correlate)
    graph.add_node("risk_assessment", risk_assessment_node)
    graph.add_node("response_planning", plan_response_node)
    graph.add_node("finalize", _finalize)

    graph.add_edge(START, "normalize_alert")
    graph.add_edge("normalize_alert", "supervisor")

    graph.add_conditional_edges(
        "supervisor",
        route_from_supervisor,
        {
            "triage": "triage_agent",
            "investigation": "investigation_agent",
            "ioc_extraction": "ioc_extraction",
            "threat_intelligence": "threat_intelligence_enrichment",
            "evidence_correlation": "evidence_correlation",
            "risk_assessment": "risk_assessment",
            "response_planning": "response_planning",
            "finalize": "finalize",
        },
    )

    graph.add_edge("triage_agent", "supervisor")
    graph.add_edge("investigation_agent", "supervisor")
    graph.add_edge("ioc_extraction", "supervisor")
    graph.add_edge("threat_intelligence_enrichment", "supervisor")
    graph.add_edge("evidence_correlation", "supervisor")
    graph.add_edge("risk_assessment", "supervisor")
    graph.add_edge("response_planning", "supervisor")
    graph.add_edge("finalize", END)

    return graph.compile()


analysis_workflow = build_analysis_workflow()
