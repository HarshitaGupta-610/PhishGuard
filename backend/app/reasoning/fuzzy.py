"""Fuzzy-logic layer for ambiguous indicators (Sugeno-style inference).

Crisp indicator strengths in [0,1] are fuzzified into low/medium/high, combined by min (AND) rules, and
defuzzified by a firing-strength weighted average of singleton outputs. Variables that were not measured
(e.g. no headers => no auth_failure) are simply absent, so rules that need them cannot fire.
"""
from __future__ import annotations


def _trap(x: float, a: float, b: float, c: float, d: float) -> float:
    if x < a or x > d:
        return 0.0
    if b <= x <= c:
        return 1.0
    return (x - a) / (b - a) if x < b else (d - x) / (d - c)


SETS = {
    "low": lambda x: _trap(x, -0.01, 0.0, 0.2, 0.5),
    "medium": lambda x: _trap(x, 0.2, 0.45, 0.55, 0.8),
    "high": lambda x: _trap(x, 0.5, 0.75, 1.0, 1.01),
}
OUT = {"low": 10, "medium": 50, "high": 78, "critical": 95}

# (name, [(variable, set), ...], output)
FUZZY_RULES = [
    ("F1 urgency high & domain similarity high", [("urgency", "high"), ("domain_similarity", "high")], "critical"),
    ("F2 ML high & authentication failure high", [("ml", "high"), ("auth_failure", "high")], "critical"),
    ("F3 ML high & urgency medium", [("ml", "high"), ("urgency", "medium")], "high"),
    ("F4 ML high & urgency high", [("ml", "high"), ("urgency", "high")], "critical"),
    ("F5 domain similarity high & link obfuscation medium", [("domain_similarity", "high"), ("link_obfuscation", "medium")], "high"),
    ("F6 sender mismatch high & authentication failure medium", [("sender_mismatch", "high"), ("auth_failure", "medium")], "high"),
    ("F7 ML medium & urgency medium", [("ml", "medium"), ("urgency", "medium")], "medium"),
    ("F8 link obfuscation high", [("link_obfuscation", "high")], "high"),
    ("F9 sender mismatch medium", [("sender_mismatch", "medium")], "medium"),
    ("F10 ML high", [("ml", "high")], "high"),
    ("F11 urgency high & sender mismatch medium", [("urgency", "high"), ("sender_mismatch", "medium")], "high"),
    ("F12 everything low", [("ml", "low"), ("urgency", "low"), ("domain_similarity", "low")], "low"),
    ("F13 authentication failure high", [("auth_failure", "high")], "high"),
]


def infer(inputs: dict[str, float | None]) -> dict:
    x = {k: max(0.0, min(1.0, float(v))) for k, v in inputs.items() if v is not None}
    fired, num, den = [], 0.0, 0.0
    for name, ants, out in FUZZY_RULES:
        if not all(var in x for var, _ in ants):
            continue
        strength = min(SETS[s](x[var]) for var, s in ants)
        if strength > 0.01:
            fired.append({"rule": name, "strength": round(strength, 3), "output": out})
            num += strength * OUT[out]
            den += strength
    score = num / den if den else 20.0   # nothing ambiguous fired => weakly low
    return {"score": round(score, 1), "inputs": {k: round(v, 3) for k, v in x.items()},
            "fired": sorted(fired, key=lambda f: -f["strength"]), "measured": sorted(x)}
