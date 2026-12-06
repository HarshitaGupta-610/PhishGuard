"""Investigation tools. Each takes the shared InvestigationState, mutates it with findings/evidence and
returns a ToolResult. No tool ever opens a link, downloads a URL or executes an attachment."""
from __future__ import annotations

from ..analyzers import auth as auth_mod
from ..analyzers import content as content_mod
from ..analyzers import domain as domain_mod
from ..analyzers import email_parser, sender as sender_mod
from ..intel import urlhaus, virustotal
from ..intel.base import IntelResult
from ..reasoning import fuzzy, predicates, scoring
from ..reasoning.evidence import SEVERITY_ORDER, Evidence
from .state import InvestigationState, ToolResult

PROVIDERS = {"urlhaus": urlhaus, "virustotal": virustotal}


def intel_providers_available(state: InvestigationState) -> list[str]:
    if not state.prefs.get("use_external_intel", True):
        return []
    return [n for n, m in PROVIDERS.items() if m.configured()]


# --------------------------------------------------------------------------- parse_email
def parse_email(state: InvestigationState) -> ToolResult:
    state.parsed = p = email_parser.parse_raw_email(state.raw)
    state.attachments = p["attachments"]
    if not p["headers_available"]:
        state.missing.append("Email headers were not provided, so sender authentication (SPF/DKIM/DMARC) and sender identity cannot be assessed.")
    return ToolResult("completed",
        f"Parsed {'headers + ' if p['headers_available'] else 'body only: '}{len(p['body_text'])} chars of text, "
        f"{len(p['attachments'])} attachment(s), {len(p['html']['anchors'])} HTML link(s).",
        {"subject": p["subject"], "from": p["from"]["address"], "headers_available": p["headers_available"],
         "attachments": len(p["attachments"]), "received_hops": len(p["received_chain"])})


# --------------------------------------------------------------------------- analyze_content
def analyze_content(state: InvestigationState) -> ToolResult:
    p = state.parsed
    state.content = c = content_mod.analyze_text(p["subject"], p["body_text"])
    for cat, n in c["category_counts"].items():
        lex = content_mod.LEXICON[cat]
        examples = [x["phrase"] for x in c["phrases"] if x["category"] == cat][:4]
        state.add_evidence(Evidence(
            f"content:{cat}", "analyze_content", "content", f"{cat.replace('_', ' ').capitalize()} language ({n} phrase{'s' if n > 1 else ''})",
            "Matched: " + "; ".join(f"“{e}”" for e in examples), lex["sev"], round(lex["pts"] * min(1.0, 0.6 + 0.2 * n), 1),
            data={"phrases": examples}))
    forms = [f for f in p["html"]["forms"] if f["has_password"]]
    if forms:
        state.add_evidence(Evidence("content:password_form", "analyze_content", "content", "Embedded password form",
                                    "The HTML body contains a form that asks for a password.", "high", 20, data={"forms": forms}))
    if p["html"]["tracking_pixels"]:
        state.add_evidence(Evidence("content:tracking_pixel", "analyze_content", "content", "Tracking pixel(s)",
                                    f"{p['html']['tracking_pixels']} 1x1 image(s) used to confirm the mail was opened.", "low", 3))
    ml = c["ml"]
    return ToolResult("completed",
        f"{len(c['phrases'])} suspicious phrase(s) in {len(c['category_counts'])} categories; ML phishing probability "
        f"{ml['probability']:.0%}" if ml["probability"] is not None else "No text to classify.",
        {"ml_probability": ml["probability"], "model": ml["model"], "categories": c["category_counts"], "top_terms": ml["top_terms"][:5]})


# --------------------------------------------------------------------------- extract_urls
def extract_urls(state: InvestigationState) -> ToolResult:
    p = state.parsed
    state.urls = domain_mod.extract_urls_from(p["body_text"], p["html"]["anchors"], p["html"]["forms"])
    for u in state.urls:
        if u["mismatch"]:
            state.add_evidence(Evidence(f"url:mismatch:{u['host']}", "extract_urls", "url", "Link text does not match destination",
                                        u["mismatch_detail"], "high", 20, data={"url": u["url"]}))
    return ToolResult("completed" if state.urls else "completed",
        f"Found {len(state.urls)} unique URL(s) across {len({u['host'] for u in state.urls})} host(s); none were opened.",
        {"count": len(state.urls), "hosts": sorted({u["host"] for u in state.urls})[:15]})


# --------------------------------------------------------------------------- analyze_domain
def analyze_domain(state: InvestigationState, domain: str, role: str = "url", url: str | None = None) -> ToolResult:
    res = domain_mod.analyze_host(domain, url=url)
    roles = state.hosts.get(domain, {}).get("roles", [])
    res["roles"] = sorted(set(roles + [role]))
    state.hosts[domain] = res
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    for f in res["flags"]:
        label = {"sender": "Sender domain", "reply_to": "Reply-To domain", "return_path": "Return-Path domain"}.get(role, "Linked domain")
        state.add_evidence(Evidence(f"domain:{domain}:{f['code']}", "analyze_domain", "domain" if role == "url" else "sender",
                                    f"{label}: {f['code'].replace('_', ' ')}", f"{domain} — {f['description']}", f["severity"],
                                    f["points"] * (0.8 if role == "url" else 1.0), data={"domain": domain, "role": role}))
    top = max((f["severity"] for f in res["flags"]), key=lambda s: sev_rank[s], default=None)
    return ToolResult("completed", f"{domain}: {len(res['flags'])} flag(s)" + (f", highest severity {top}" if top else ", no structural red flags")
                      + (f"; lookalike of {res['lookalike']['brand']}" if res["lookalike"] else ""),
                      {"domain": domain, "flags": [f["code"] for f in res["flags"]], "lookalike": res["lookalike"] or None})


# --------------------------------------------------------------------------- reputation (url / domain)
def _record_intel(state: InvestigationState, store: dict, key: str, results: list[IntelResult], label: str) -> str:
    store[key] = [r.to_dict() for r in results]
    parts = []
    for r in results:
        parts.append(f"{r.provider}: {r.detail or r.status}")
        if r.status == "ok" and r.malicious:
            state.add_evidence(Evidence(f"intel:{r.provider}:{key}", "check_url_reputation", "intel",
                                        f"{r.provider.capitalize()} reports {label} as malicious", f"{key} — {r.detail}",
                                        "critical", 0, kind="intel", data={"provider": r.provider, "indicator": key}))
        elif r.status == "ok" and r.suspicious:
            state.add_evidence(Evidence(f"intel:{r.provider}:{key}", "check_url_reputation", "intel",
                                        f"{r.provider.capitalize()} reports {label} as suspicious", f"{key} — {r.detail}",
                                        "high", 0, kind="intel", data={"provider": r.provider, "indicator": key}))
    return " | ".join(parts)


def check_url_reputation(state: InvestigationState, url: str) -> ToolResult:
    provs = intel_providers_available(state)
    if not provs:
        why = "external lookups disabled in settings" if not state.prefs.get("use_external_intel", True) else "no threat-intel API key configured"
        return ToolResult("unavailable", f"Reputation not checked: {why}.", {"url": url})
    results = [PROVIDERS[n].lookup(url, "url") for n in provs]
    summary = _record_intel(state, state.url_intel, url, results, "this URL")
    return ToolResult("completed" if any(r.status in ("ok", "not_found") for r in results) else "unavailable", summary, {"url": url})


def check_domain_reputation(state: InvestigationState, domain: str) -> ToolResult:
    provs = intel_providers_available(state)
    if not provs:
        return ToolResult("unavailable", "Reputation not checked: no threat-intel provider available.", {"domain": domain})
    results = [PROVIDERS[n].lookup(domain, "domain") for n in provs]
    summary = _record_intel(state, state.domain_intel, domain, results, "this domain")
    for r in results:  # VT exposes domain creation date: real domain-age signal when available
        ts = (r.data or {}).get("creation_date")
        if r.provider == "virustotal" and ts and domain in state.hosts:
            import time
            age_days = int((time.time() - int(ts)) / 86400)
            state.hosts[domain]["domain_age"] = {"checked": True, "days": age_days, "source": "virustotal"}
            if age_days < 30:
                state.add_evidence(Evidence(f"domain:{domain}:young", "check_domain_reputation", "domain", "Newly registered domain",
                                            f"{domain} was registered {age_days} day(s) ago (VirusTotal).", "high", 18))
    return ToolResult("completed" if any(r.status in ("ok", "not_found") for r in results) else "unavailable", summary, {"domain": domain})


# --------------------------------------------------------------------------- check_email_authentication
def check_email_authentication(state: InvestigationState) -> ToolResult:
    state.auth = a = auth_mod.inspect_authentication(state.parsed)
    if not a["available"]:
        state.missing.append("SPF/DKIM/DMARC results were not found in the headers; authentication could not be verified.")
        return ToolResult("unavailable", a.get("reason", "No authentication results available."), {})
    pts = {("spf", "fail"): 14, ("spf", "softfail"): 8, ("dkim", "fail"): 14, ("dmarc", "fail"): 20}
    for f in a["findings"]:
        if not f["good"]:
            state.add_evidence(Evidence(f"auth:{f['mechanism']}", "check_email_authentication", "authentication",
                                        f"{f['mechanism'].upper()} {f['result']}", f"The receiving server recorded {f['mechanism'].upper()}={f['result']}.",
                                        "high" if f["mechanism"] != "spf" or f["result"] == "fail" else "medium", pts.get((f["mechanism"], f["result"]), 10)))
    al = a["alignment"]
    if al.get("dkim_aligned") is False:
        state.add_evidence(Evidence("auth:dkim_misaligned", "check_email_authentication", "authentication", "DKIM domain not aligned with From",
                                    f"Signed by {', '.join(a['dkim_domains'])} but the From domain differs.", "medium", 8))
    if a.get("all_pass") and al.get("dkim_aligned") is not False:
        state.add_evidence(Evidence("auth:all_pass", "check_email_authentication", "authentication", "SPF/DKIM/DMARC all pass",
                                    "Authentication checks recorded by the receiving server passed.", "info", -10, kind="positive"))
    return ToolResult("completed", "SPF=%s DKIM=%s DMARC=%s%s" % (a["spf"] or "n/a", a["dkim"] or "n/a", a["dmarc"] or "n/a",
                      "; aligned" if al.get("dkim_aligned") else ""), {"spf": a["spf"], "dkim": a["dkim"], "dmarc": a["dmarc"], "alignment": al})


# --------------------------------------------------------------------------- analyze_sender
def analyze_sender(state: InvestigationState) -> ToolResult:
    state.sender = s = sender_mod.analyze_sender_identity(state.parsed)
    for f in s["findings"]:
        state.add_evidence(Evidence(f"sender:{f['code']}", "analyze_sender", "sender", f["code"].replace("_", " ").capitalize(),
                                    f["description"], f["severity"], f["points"]))
    return ToolResult("completed", f"{len(s['findings'])} identity inconsistency(ies) for {s['address'] or 'unknown sender'}.",
                      {"findings": [f["code"] for f in s["findings"]]})


# --------------------------------------------------------------------------- analyze_attachments
def analyze_attachments(state: InvestigationState) -> ToolResult:
    out = []
    for a in state.attachments:
        name = a["filename"].lower()
        parts = name.split(".")
        issues = []
        if a["extension"] in email_parser.DANGEROUS_EXT:
            issues.append(("risky_type", f"'{a['filename']}' is a high-risk file type (.{a['extension']})", 20, "high"))
        if len(parts) >= 3 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"} and a["extension"] in email_parser.DANGEROUS_EXT:
            issues.append(("double_extension", f"'{a['filename']}' hides an executable type behind a document extension", 25, "critical"))
        if a["extension"] in email_parser.ARCHIVE_EXT:
            issues.append(("archive", f"'{a['filename']}' is an archive that can hide executable content", 8, "medium"))
        for code, desc, pts, sev in issues:
            state.add_evidence(Evidence(f"attachment:{a['sha256'][:12]}:{code}", "analyze_attachments", "attachment", code.replace("_", " ").capitalize(), desc, sev, pts))
        out.append({**a, "issues": [i[0] for i in issues]})
    state.attachment_findings = out
    risky = [a for a in out if a["issues"]]
    return ToolResult("completed", f"{len(out)} attachment(s) inspected by name/type/hash only (never opened); {len(risky)} risky.",
                      {"attachments": [{"filename": a["filename"], "issues": a["issues"]} for a in out]})


# --------------------------------------------------------------------------- calculate_risk
def _facts(state: InvestigationState) -> dict[str, str]:
    f: dict[str, str] = {}
    cats = (state.content or {}).get("category_counts", {})
    ev = state.evidence
    if cats.get("urgency"): f["urgent_language"] = "urgency phrases found"
    if cats.get("credential_request"): f["requests_credentials"] = "credential/verification request found"
    if cats.get("financial_request"): f["requests_payment"] = "payment/financial request found"
    if cats.get("threat"): f["threatens_account_loss"] = "account-loss/threat wording found"
    if cats.get("generic_greeting"): f["generic_greeting"] = "impersonal greeting"
    if any(k.startswith("url:mismatch") for k in ev): f["link_text_mismatch"] = "link text hides destination"
    lookalike_hosts = {k.split(":")[1] for k in ev if k.startswith("domain:") and ":lookalike_" in k}
    if any("url" in state.hosts.get(h, {}).get("roles", []) for h in lookalike_hosts):
        f["link_to_lookalike_domain"] = "a linked domain imitates a known brand"
    if any(k.startswith("sender:display_name") for k in ev) or any("sender" in state.hosts.get(h, {}).get("roles", []) for h in lookalike_hosts):
        f["sender_brand_mismatch"] = "the sender identity imitates a brand"
    if "sender:reply_to_mismatch" in ev: f["reply_to_mismatch"] = "Reply-To differs from From"
    if state.auth and state.auth.get("any_fail"): f["auth_failed"] = "SPF/DKIM/DMARC failure"
    if state.auth and state.auth.get("all_pass"): f["auth_all_pass"] = "SPF/DKIM/DMARC pass"
    if "content:password_form" in ev: f["has_credential_form"] = "HTML password form"
    if any(k.startswith("attachment:") and e.severity in ("high", "critical") for k, e in ev.items()): f["risky_attachment"] = "risky attachment"
    if any(e.kind == "intel" and e.severity == "critical" for e in ev.values()): f["intel_malicious"] = "provider flagged malicious"
    mlp = ((state.content or {}).get("ml") or {}).get("probability")
    if mlp is not None and mlp >= 0.75: f["ml_high"] = f"ML probability {mlp:.0%}"
    if mlp is not None and mlp <= 0.25: f["ml_low"] = f"ML probability {mlp:.0%}"
    return f


def _fuzzy_inputs(state: InvestigationState) -> dict:
    c = state.content or {}
    ml = (c.get("ml") or {}).get("probability")
    sims = [h["lookalike"]["score"] for h in state.hosts.values() if h.get("lookalike")]
    obf = [0.9 if u["mismatch"] else 0.0 for u in state.urls]
    for u in state.urls:
        h = state.hosts.get(u["host"], {})
        codes = {f["code"] for f in h.get("flags", [])}
        obf.append(0.8 if "ip_host" in codes else 0.9 if codes & {"punycode", "userinfo_in_url"} else 0.5 if "url_shortener" in codes else min(0.6, h.get("heuristic_score", 0) / 60))
    auth = None
    if state.auth and state.auth.get("available"):
        a = state.auth
        auth = 0.0 if a.get("all_pass") else min(1.0, (0.6 if a["spf"] in ("fail", "softfail") else 0) + (0.5 if a["dkim"] == "fail" else 0) + (0.8 if a["dmarc"] == "fail" else 0))
    sender_pts = sum(f["points"] for f in (state.sender or {}).get("findings", []))
    return {"urgency": c.get("urgency_intensity") if c else None, "ml": ml, "domain_similarity": max(sims, default=0.0),
            "link_obfuscation": max(obf, default=0.0), "auth_failure": auth, "sender_mismatch": min(1.0, sender_pts / 50) if state.sender else None}


def calculate_risk(state: InvestigationState) -> ToolResult:
    state.remove_evidence("inference")
    facts, derived = predicates.forward_chain(_facts(state))
    state.inferences = derived
    for d in derived:
        if d["points"]:
            state.add_evidence(Evidence(f"inference:{d['conclusion']}:{d['rule']}", "calculate_risk", "inference",
                                        d["conclusion"].replace("_", " ").capitalize(), d["text"] + f" (rule {d['rule']}: {', '.join(d['because'])})",
                                        d["severity"], d["points"], kind="inference" if d["points"] > 0 else "positive"))
    state.fuzzy = fz = fuzzy.infer(_fuzzy_inputs(state))
    ml = ((state.content or {}).get("ml") or {}).get("probability")
    ev = list(state.evidence.values())
    any_ok = lambda store: any(r["status"] in ("ok", "not_found") for rs in store.values() for r in rs)
    coverage = {
        "ml_content_model": ml is not None,
        "email_authentication": bool(state.auth and state.auth.get("available")),
        "domain_analysis": bool(state.hosts) or not state.urls,
        "threat_intelligence": any_ok(state.url_intel) or any_ok(state.domain_intel),
    }
    intel_m = any(e.kind == "intel" and e.severity == "critical" for e in ev)
    intel_s = any(e.kind == "intel" and e.severity == "high" for e in ev)
    state.risk = r = scoring.compute(ev, ml, fz["score"], coverage, intel_m, intel_s,
                                     (state.prefs["threshold_phishing"], state.prefs["threshold_suspicious"]))
    # missing-information bookkeeping (de-duplicated, recomputed each time)
    state.missing = [m for m in state.missing if not m.startswith("[auto]")]
    if not coverage["threat_intelligence"]:
        why = "disabled in settings" if not state.prefs.get("use_external_intel", True) else "no VirusTotal/URLhaus key configured or lookups failed"
        state.missing.append(f"[auto] External threat-intelligence reputation unavailable ({why}); URLs/domains were judged on local analysis only.")
    unchecked = [u["url"] for u in state.urls if u["url"] not in state.url_intel]
    if unchecked and any_ok(state.url_intel):
        state.missing.append(f"[auto] {len(unchecked)} URL(s) were not reputation-checked (lookup limit).")
    state.missing.append("[auto] Domain age/WHOIS is only available when VirusTotal returns it; otherwise it was not checked.")
    return ToolResult("completed", f"Risk {r['score']}/100 → {r['verdict']} (confidence {r['confidence']}%). Rules={r['components'].get('rules')}, "
                      f"ML={r['components'].get('ml', 'n/a')}, fuzzy={r['components'].get('fuzzy')}.", {"score": r["score"], "verdict": r["verdict"], "confidence": r["confidence"]})


TOOLS = {f.__name__: f for f in (parse_email, analyze_content, extract_urls, analyze_domain, check_url_reputation, check_domain_reputation,
                                  check_email_authentication, analyze_sender, analyze_attachments, calculate_risk)}
