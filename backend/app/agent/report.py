"""Report generator: turns final investigation state into a structured, explainable report."""
from __future__ import annotations

from datetime import datetime, timezone

from ..intel import gemini, urlhaus, virustotal
from ..reasoning.evidence import SEVERITY_ORDER
from .state import InvestigationState

LABEL = {"phishing": "Phishing", "suspicious": "Suspicious", "legitimate": "Likely legitimate"}

ACTIONS = {
    "phishing": ["Do not click any link or open any attachment in this message.", "Report it to your security team / mail provider and delete it.",
                 "If anything was clicked or entered, change that password immediately and enable MFA; tell your IT team.",
                 "Block the sender domain and linked domains at your mail gateway / DNS filter."],
    "suspicious": ["Do not click links yet; verify the sender through a channel you already trust (known phone number, official app).",
                   "Type the website address yourself instead of using the email's links.", "Forward the message to your security team for a second opinion if in doubt."],
    "legitimate": ["No strong phishing indicators were found, but no automated check is perfect: still avoid entering credentials through email links.",
                   "If something feels off, verify via the official website or app."],
}


def _template_explanation(state: InvestigationState) -> str:
    r = state.risk
    top = sorted(state.evidence.values(), key=lambda e: (-SEVERITY_ORDER[e.severity], -abs(e.points)))
    top = [e for e in top if e.points > 0 or e.kind == "intel"]
    titles = list(dict.fromkeys(e.title.lower() for e in top))[:4]
    ml = r["components"].get("ml")
    parts = [f"PhishGuard scored this email {r['score']:.0f}/100 and classified it as {LABEL[r['verdict']].lower()}."]
    if titles:
        parts.append("The main findings were: " + "; ".join(titles) + ". Details for each are listed under Evidence.")
    else:
        parts.append("No concrete red flags were found by the rule checks.")
    if ml is not None:
        parts.append(f"The text classifier estimated a {ml:.0f}% phishing likelihood.")
    if not r["coverage"]["threat_intelligence"]:
        parts.append("External threat-intelligence reputation was unavailable, so links were judged on local analysis only.")
    return " ".join(parts)


def build_report(state: InvestigationState) -> dict:
    p, r, c = state.parsed, state.risk, state.content or {}
    evidence = sorted((e.to_dict() for e in state.evidence.values()), key=lambda e: (-SEVERITY_ORDER[e["severity"]], -abs(e["points"])))

    explanation, source = _template_explanation(state), "template"
    if gemini.configured() and state.prefs.get("share_with_gemini", True):
        summary = {"verdict": r["verdict"], "score": r["score"], "confidence": r["confidence"], "evidence": [
            {"title": e["title"], "detail": e["detail"], "severity": e["severity"]} for e in evidence[:12]],
            "inferences": [d["conclusion"] for d in state.inferences], "threat_intel_available": r["coverage"]["threat_intelligence"],
            "missing_information": [m.replace("[auto] ", "") for m in state.missing][:6]}
        text, status = gemini.explain(summary)
        if status == "ok" and text:
            explanation, source = text, "gemini"

    urls = [{**u, "analysis": state.hosts.get(u["host"]), "intel": state.url_intel.get(u["url"], []), "host_intel": state.domain_intel.get(u["host"], [])} for u in state.urls]
    domains = [{"domain": d, "roles": h.get("roles", []), "analysis": h, "intel": state.domain_intel.get(d, [])} for d, h in state.hosts.items()]

    # indicators + relations for the threat graph
    indicators, relations = [], []
    sender_dom = p["from"]["domain"]
    for d, h in state.hosts.items():
        sev = max((SEVERITY_ORDER[f["severity"]] for f in h["flags"]), default=0)
        indicators.append({"type": "domain", "value": d, "risk": sev, "roles": h.get("roles", [])})
    for u in state.urls:
        h = state.hosts.get(u["host"], {})
        mal = any(i["status"] == "ok" and i.get("malicious") for i in state.url_intel.get(u["url"], []))
        indicators.append({"type": "url", "value": u["url"], "risk": 4 if mal else (3 if u["mismatch"] else 1 if h.get("flags") else 0), "roles": []})
        relations.append({"source": u["url"], "target": u["host"], "kind": "hosted_on"})
    for role, rel in (("sender", "sent_from"), ("reply_to", "replies_to"), ("return_path", "returns_to")):
        addr = {"sender": p["from"], "reply_to": p.get("reply_to"), "return_path": p.get("return_path")}[role]
        if addr and addr["domain"]:
            relations.append({"source": "email", "target": addr["domain"], "kind": rel})
    for u in state.urls:
        relations.append({"source": "email", "target": u["url"], "kind": "links_to"})

    return {
        "version": 1, "generated_at": datetime.now(timezone.utc).isoformat(),
        "verdict": r["verdict"], "verdict_label": LABEL[r["verdict"]], "risk_score": r["score"], "confidence": r["confidence"],
        "confidence_note": "Heuristic confidence (agreement between scorers x data coverage x distance from thresholds), not a calibrated probability.",
        "explanation": {"text": explanation, "source": source}, "score_breakdown": r, "fuzzy": state.fuzzy, "inferences": state.inferences,
        "evidence": evidence,
        "email": {"subject": p["subject"], "from": p["from"], "reply_to": p.get("reply_to"), "return_path": p.get("return_path"), "to": p["to"],
                  "date": p["date"], "message_id": p["message_id"], "headers_available": p["headers_available"], "received_hops": len(p["received_chain"]),
                  "body_text": p["body_text"][:20000], "size_bytes": p["size_bytes"], "subject_offset": c.get("text_offset", 0)},
        "phrases": c.get("phrases", []), "ml": c.get("ml"), "urls": urls, "domains": domains,
        "authentication": state.auth, "sender": state.sender, "attachments": state.attachment_findings or state.attachments,
        "intel_status": {"virustotal": virustotal.configured(), "urlhaus": urlhaus.configured(), "gemini": gemini.configured(),
                         "external_lookups_enabled": state.prefs.get("use_external_intel", True)},
        "missing_information": [m.replace("[auto] ", "") for m in dict.fromkeys(state.missing)],
        "limitations": ["Links and attachments were never opened or executed.", "Attachments are assessed by name/type/hash only, not scanned for malware.",
                        "ML model is trained mostly on synthetic data; treat its probability as one signal among several."],
        "recommended_actions": ACTIONS[r["verdict"]], "gemini_notes": state.gemini_notes, "indicators": indicators, "relations": relations,
    }
