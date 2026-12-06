"""NLP / lexicon analysis of email content: suspicious phrase detection + ML score."""
from __future__ import annotations

import re

from ..ml.model import predict

# category -> (regex, points-per-category cap, severity)
LEXICON: dict[str, dict] = {
    "urgency": {"sev": "medium", "pts": 10, "patterns": [
        r"\bact now\b", r"\bimmediate(?:ly)?\b", r"\burgent(?:ly)?\b", r"\bwithin \d+ (?:hours?|hrs?|minutes?|days?)\b",
        r"\bfinal (?:notice|warning|reminder)\b", r"\bexpires? (?:today|soon|in)\b", r"\bas soon as possible\b",
        r"\bfailure to (?:respond|comply|verify)\b", r"\bbefore it'?s too late\b", r"\blast chance\b"]},
    "credential_request": {"sev": "high", "pts": 14, "patterns": [
        r"\b(?:verify|confirm|update|validate|re-?enter) (?:your )?(?:account|password|identity|credentials|information|details|login|card)\b",
        r"\blog ?in (?:now|here|to (?:confirm|verify|keep))\b", r"\bsign in (?:with|to (?:view|verify|confirm))\b",
        r"\benter your (?:password|pin|otp|seed phrase|card|ssn)\b", r"\bseed phrase\b", r"\bone[- ]time (?:password|code)\b.*\b(?:send|share|reply)\b",
        r"\bpassword (?:expires?|expiry|will expire)\b"]},
    "financial_request": {"sev": "high", "pts": 14, "patterns": [
        r"\bgift cards?\b", r"\bwire (?:transfer|the funds?)\b", r"\bbank (?:account )?details (?:have )?changed\b",
        r"\bupdate (?:your )?payment (?:details|method|information)\b", r"\bpending payment\b", r"\bdirect deposit\b",
        r"\bcustoms fee\b", r"\brefund of\b", r"\bsend (?:me )?the (?:codes?|payment)\b", r"\bbitcoin|crypto(?:currency)? wallet\b"]},
    "threat": {"sev": "medium", "pts": 10, "patterns": [
        r"\baccount (?:will be|has been|is) (?:suspended|locked|limited|closed|disabled|terminated|deactivated)\b",
        r"\bpermanent(?:ly)? (?:closure|closed|suspended|disabled)\b", r"\bunauthori[sz]ed (?:access|activity|transaction|charge)\b",
        r"\bunusual (?:activity|sign-?in|login)\b", r"\blegal action\b", r"\bwe (?:have )?detected\b"]},
    "reward_bait": {"sev": "medium", "pts": 10, "patterns": [
        r"\bcongratulations\b", r"\byou(?:'ve| have) (?:been selected|won)\b", r"\bclaim your (?:prize|reward|refund)\b",
        r"\bexclusive offer\b", r"\bwinner\b", r"\blottery\b"]},
    "generic_greeting": {"sev": "low", "pts": 5, "patterns": [
        r"^\s*(?:dear|hello|hi) (?:customer|user|member|client|account holder|valued \w+|sir/?madam)\b", r"\bdear (?:customer|user|account holder)\b"]},
    "secrecy_pressure": {"sev": "medium", "pts": 8, "patterns": [
        r"\bdiscreet(?:ly)?\b", r"\bdo not (?:call|tell|share)\b", r"\bcan'?t talk\b", r"\bare you available\b", r"\bquick favou?r\b",
        r"\bkeep this (?:confidential|between us)\b"]},
    "attachment_lure": {"sev": "medium", "pts": 6, "patterns": [
        r"\bopen the attach(?:ed|ment)\b", r"\bsee attached (?:invoice|document|file)\b", r"\benable (?:macros|content|editing)\b",
        r"\bvoicemail\b.*\b(?:listen|play)\b"]},
}
_COMPILED = {k: [re.compile(p, re.I | re.M) for p in v["patterns"]] for k, v in LEXICON.items()}


def find_suspicious_phrases(text: str) -> list[dict]:
    out, seen = [], set()
    for cat, pats in _COMPILED.items():
        for rx in pats:
            for m in rx.finditer(text or ""):
                key = (m.start(), m.end())
                if key in seen:
                    continue
                seen.add(key)
                out.append({"phrase": m.group(0).strip(), "category": cat, "severity": LEXICON[cat]["sev"],
                            "start": m.start(), "end": m.end()})
    return sorted(out, key=lambda p: p["start"])


def analyze_text(subject: str, body: str) -> dict:
    text = f"{subject}\n{body}".strip()
    phrases = find_suspicious_phrases(text)
    cats: dict[str, int] = {}
    for p in phrases:
        cats[p["category"]] = cats.get(p["category"], 0) + 1
    ml = predict(text) if len(text) > 3 else {"probability": None, "top_terms": [], "model": None}
    # urgency intensity in 0..1 for the fuzzy engine
    urgency = min(1.0, (cats.get("urgency", 0) + cats.get("threat", 0) * 0.7 + cats.get("secrecy_pressure", 0) * 0.5) / 4)
    return {"phrases": phrases, "category_counts": cats, "ml": ml, "urgency_intensity": round(urgency, 3),
            "word_count": len(text.split()), "text_offset": len(subject) + 1}
