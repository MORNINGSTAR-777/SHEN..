"""Transparent example risk score for Project 170."""
from dataclasses import dataclass


@dataclass(frozen=True)
class RiskResult:
    score: float
    level: str
    recommended_action: str


def calculate_risk(ml_confidence: float, event_severity: float, context_risk: float) -> RiskResult:
    values = (ml_confidence, event_severity, context_risk)
    if any(not 0 <= float(value) <= 100 for value in values):
        raise ValueError("All inputs must be between 0 and 100")
    score = 0.5 * ml_confidence + 0.3 * event_severity + 0.2 * context_risk
    score = round(score, 2)
    if score <= 30:
        return RiskResult(score, "low", "monitor")
    if score <= 70:
        return RiskResult(score, "medium", "recommend_restriction")
    return RiskResult(score, "high", "request_admin_approved_isolation")
