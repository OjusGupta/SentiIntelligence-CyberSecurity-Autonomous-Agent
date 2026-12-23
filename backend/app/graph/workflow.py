"""LangGraph workflow assembly for SentinelX alert analysis."""

from typing import Any

from langgraph.graph import END, START, StateGraph

from app.graph.nodes import investigate_alert, normalize_alert, triage_alert
from app.graph.state import AnalysisState


def build_analysis_workflow() -> Any:
    """Build and compile the Phase 2 alert analysis workflow.

    Flow: START -> normalize_alert -> triage_agent -> investigation_agent -> END
    """
    graph = StateGraph(AnalysisState)
    graph.add_node("normalize_alert", normalize_alert)
    graph.add_node("triage_agent", triage_alert)
    graph.add_node("investigation_agent", investigate_alert)

    graph.add_edge(START, "normalize_alert")
    graph.add_edge("normalize_alert", "triage_agent")
    graph.add_edge("triage_agent", "investigation_agent")
    graph.add_edge("investigation_agent", END)
    return graph.compile()


analysis_workflow = build_analysis_workflow()
