"""Predicate-logic layer: a tiny forward-chaining rule engine.

Base facts (e.g. urgent_language, link_text_mismatch) are derived from tool outputs. Horn-style rules combine
them into higher-level conclusions (e.g. credential_harvest_attempt) until a fixpoint. Each derived
conclusion keeps its proof (the facts that justified it) so the verdict stays explainable.
A leading '!' in a condition means negation-as-failure over the known facts.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    name: str
    conditions: tuple[str, ...]
    conclusion: str
    points: float
    severity: str
    text: str


RULES: tuple[Rule, ...] = (
    Rule("R1", ("urgent_language", "requests_credentials"), "credential_phishing_pattern", 16, "high",
         "Urgency combined with a request for credentials is the classic credential-phishing pattern"),
    Rule("R2", ("credential_phishing_pattern", "link_text_mismatch"), "credential_harvest_attempt", 22, "critical",
         "Credential request plus a link whose visible text hides its real destination"),
    Rule("R3", ("credential_phishing_pattern", "link_to_lookalike_domain"), "credential_harvest_attempt", 24, "critical",
         "Credential request plus a link to a domain imitating a known brand"),
    Rule("R4", ("sender_brand_mismatch", "auth_failed"), "spoofed_sender", 24, "critical",
         "Sender claims a brand it does not own and the message failed email authentication"),
    Rule("R5", ("reply_to_mismatch", "requests_payment"), "bec_pattern", 24, "critical",
         "Payment request with a Reply-To redirecting responses elsewhere (business email compromise pattern)"),
    Rule("R6", ("risky_attachment", "urgent_language"), "malware_delivery_pattern", 22, "critical",
         "Pressure to open a risky attachment type"),
    Rule("R7", ("generic_greeting", "threatens_account_loss"), "mass_phishing_template", 8, "medium",
         "Impersonal greeting plus account-loss threat suggests a mass-mailed template"),
    Rule("R8", ("has_credential_form", "link_to_lookalike_domain"), "credential_harvest_attempt", 22, "critical",
         "Embedded password form targeting a lookalike domain"),
    Rule("R9", ("auth_all_pass", "!link_to_lookalike_domain", "!intel_malicious", "!sender_brand_mismatch", "ml_low"),
         "consistent_legitimate", -22, "info",
         "Authentication passes, no impersonation or malicious link was found, and content looks benign"),
)


def forward_chain(base_facts: dict[str, str]) -> tuple[dict[str, str], list[dict]]:
    """base_facts: name -> human-readable justification. Returns (all facts, derived inferences)."""
    facts = dict(base_facts)
    derived: list[dict] = []
    fired: set[tuple[str, str]] = set()
    changed = True
    while changed:
        changed = False
        for r in RULES:
            if (r.name, r.conclusion) in fired:
                continue
            ok = all((c[1:] not in facts) if c.startswith("!") else (c in facts) for c in r.conditions)
            if ok:
                fired.add((r.name, r.conclusion))
                already = r.conclusion in facts
                facts.setdefault(r.conclusion, r.text)
                derived.append({"rule": r.name, "conclusion": r.conclusion, "points": r.points, "severity": r.severity,
                                "text": r.text, "because": [c for c in r.conditions if not c.startswith("!")],
                                "because_not": [c[1:] for c in r.conditions if c.startswith("!")],
                                "duplicate_conclusion": already})
                changed = True
    # several rules can derive the same conclusion: only the strongest one adds points
    best: dict[str, float] = {}
    for d in derived:
        best[d["conclusion"]] = max(best.get(d["conclusion"], -999), d["points"]) if d["points"] > 0 else d["points"]
    seen: set[str] = set()
    for d in derived:
        if d["points"] > 0 and d["conclusion"] in seen:
            d["points"] = 0
        elif d["points"] > 0 and d["points"] < best[d["conclusion"]]:
            d["points"] = 0
        else:
            seen.add(d["conclusion"])
    return facts, derived
