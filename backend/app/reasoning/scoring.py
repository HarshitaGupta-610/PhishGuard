"""Evidence-based risk scoring: combines ML, rule/predicate evidence and fuzzy inference.

Confidence is a *heuristic* (agreement between independent scorers x coverage of available sources x distance
from the decision thresholds). It is not a calibrated probability, and the UI says so.
"""
from __future__ import annotations

import math
import statistics

from .evidence import Evidence

W_ML, W_RULES, W_FUZZY = 0.35, 0.40, 0.25


def verdict_for(score: float, t_phish: float = 70, t_susp: float = 40) -> str:
    return "phishing" if score >= t_phish else "suspicious" if score >= t_susp else "legitimate"


def compute(evidence: list[Evidence], ml_prob: float | None, fuzzy_score: float | None, coverage: dict[str, bool],
            intel_malicious: bool, intel_suspicious: bool, thresholds: tuple[float, float] = (70, 40)) -> dict:
    t_phish, t_susp = thresholds
    raw_points = sum(e.points for e in evidence)
    rule_score = 100 * (1 - math.exp(-max(raw_points, 0) / 45))
    parts, weights = {"rules": rule_score}, {"rules": W_RULES}
    if ml_prob is not None:
        parts["ml"], weights["ml"] = ml_prob * 100, W_ML
    if fuzzy_score is not None:
        parts["fuzzy"], weights["fuzzy"] = fuzzy_score, W_FUZZY
    wsum = sum(weights.values())
    combined = sum(parts[k] * weights[k] for k in parts) / wsum

    adjustments = []
    if intel_malicious and combined < 92:
        adjustments.append({"reason": "Threat-intelligence provider flagged an indicator as malicious", "floor": 92})
        combined = 92.0
    elif intel_suspicious:
        adjustments.append({"reason": "Threat-intelligence provider flagged an indicator as suspicious", "add": 10})
        combined = min(100.0, combined + 10)
    score = round(max(0.0, min(100.0, combined)), 1)
    verdict = verdict_for(score, t_phish, t_susp)

    # --- heuristic confidence
    spread = statistics.pstdev(parts.values()) if len(parts) > 1 else 25.0
    agreement = max(0.0, 1 - spread / 45)
    cov = sum(coverage.values()) / max(1, len(coverage))
    margin = min(abs(score - t_phish), abs(score - t_susp)) / 30
    margin = min(1.0, margin if verdict != "legitimate" or score > 15 else 1.0)
    confidence = 100 * (0.40 * agreement + 0.30 * cov + 0.30 * margin)
    if intel_malicious:
        confidence = max(confidence, 90)
    confidence = round(max(5.0, min(99.0, confidence)), 1)

    return {
        "score": score, "verdict": verdict, "confidence": confidence,
        "components": {k: round(v, 1) for k, v in parts.items()},
        "weights": {k: round(weights[k] / wsum, 3) for k in weights},
        "raw_rule_points": round(raw_points, 1), "adjustments": adjustments,
        "confidence_factors": {"agreement": round(agreement, 2), "coverage": round(cov, 2), "margin": round(margin, 2)},
        "coverage": coverage, "thresholds": {"phishing": t_phish, "suspicious": t_susp},
    }
