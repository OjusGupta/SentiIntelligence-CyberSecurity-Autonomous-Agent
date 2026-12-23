"""Conditional routing edge functions for the SentinelX LangGraph workflow."""

from app.graph.state import AnalysisState

_VALID_ROUTES: frozenset[str] = frozenset(
    {
        "triage",
        "investigation",
        "ioc_extraction",
        "threat_intelligence",
        "evidence_correlation",
        "risk_assessment",
        "response_planning",
        "finalize",
    }
)


def route_from_supervisor(state: AnalysisState) -> str:
    """Map the supervisor's structured ``next_node`` decision to a graph edge.

    Always defaults to ``"finalize"`` if the routing key is missing or unknown
    so the workflow cannot stall or enter an invalid branch.
    """
    next_node = state.get("next_node")
    if isinstance(next_node, str) and next_node in _VALID_ROUTES:
        return next_node
    return "finalize"
