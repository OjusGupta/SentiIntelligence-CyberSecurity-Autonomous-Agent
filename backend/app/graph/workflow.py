"""LangGraph workflow assembly for SentinelX alert analysis."""

from typing import Any

from langgraph.graph import END, START, StateGraph

from app.graph.nodes import (
    enrich_threat_intel_node,
    extract_iocs_node,
    investigate_alert,
    normalize_alert,
    triage_alert,
)
from app.graph.state import AnalysisState
from app.services.threat_intel.service import ThreatIntelService


def build_analysis_workflow(threat_intel_service: ThreatIntelService | None = None) -> Any:
    """Build and compile the Phase 3 alert analysis workflow.

    Flow:
    START -> normalize_alert -> triage_agent -> investigation_agent
          -> ioc_extraction -> threat_intelligence_enrichment -> END
    """

    def _enrich(state: AnalysisState) -> AnalysisState:
        return enrich_threat_intel_node(state, service=threat_intel_service)

    graph = StateGraph(AnalysisState)
    graph.add_node("normalize_alert", normalize_alert)
    graph.add_node("triage_agent", triage_alert)
    graph.add_node("investigation_agent", investigate_alert)
    graph.add_node("ioc_extraction", extract_iocs_node)
    graph.add_node("threat_intelligence_enrichment", _enrich)

    graph.add_edge(START, "normalize_alert")
    graph.add_edge("normalize_alert", "triage_agent")
    graph.add_edge("triage_agent", "investigation_agent")
    graph.add_edge("investigation_agent", "ioc_extraction")
    graph.add_edge("ioc_extraction", "threat_intelligence_enrichment")
    graph.add_edge("threat_intelligence_enrichment", END)
    return graph.compile()


analysis_workflow = build_analysis_workflow()
