"""LangGraph workflow assembly for SentinelX alert analysis."""

from typing import Any

from langgraph.graph import END, START, StateGraph

from app.graph.nodes import normalize_alert
from app.graph.state import AnalysisState


def build_analysis_workflow() -> Any:
    """Build and compile the minimal Phase 1 alert analysis workflow.

    Flow: START -> normalize_alert -> END
    """
    graph = StateGraph(AnalysisState)
    graph.add_node("normalize_alert", normalize_alert)
    graph.add_edge(START, "normalize_alert")
    graph.add_edge("normalize_alert", END)
    return graph.compile()


analysis_workflow = build_analysis_workflow()
