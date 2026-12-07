"""Stand-alone URL/domain investigation (Threat Intelligence page) using the same tools as the email agent."""
from __future__ import annotations

import re
from urllib.parse import urlparse

from ..analyzers import domain as dm
from ..database import SessionLocal
from ..reasoning import fuzzy, scoring
from . import tools
from .orchestrator import load_prefs
from ..intel.base import unavailable
from .state import InvestigationState

_HOST = re.compile(r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z0-9\-]{2,63}$|^(?:\d{1,3}\.){3}\d{1,3}$")


def parse_indicator(raw: str) -> tuple[str, str, str]:
    """-> (kind, indicator, host). Raises ValueError for garbage input."""
    raw = (raw or "").strip()
    if not raw or len(raw) > 2048 or re.search(r"\s", raw):
        raise ValueError("Enter a single URL or domain name.")
    if "://" in raw or "/" in raw or "?" in raw:
        url = dm.normalize_url(raw if "://" in raw else "http://" + raw)
        if not url:
            raise ValueError("Only http(s) URLs are supported.")
        host = urlparse(url).hostname.lower()
        if not _HOST.match(host):
            raise ValueError("Could not read a valid host from that URL.")
        return "url", url, host
    host = raw.lower().strip(".")
    if not _HOST.match(host):
        raise ValueError("That does not look like a valid domain name.")
    return "domain", host, host


def lookup_indicator(raw: str, user_id: str | None = None) -> dict:
    kind, indicator, host = parse_indicator(raw)
    with SessionLocal() as db:
        prefs = load_prefs(db, user_id)
    st = InvestigationState("lookup", b"", prefs=prefs)
    steps = []

    def run(name, **kw):
        r = tools.TOOLS[name](st, **kw)
        steps.append({"tool": name, "status": r.status, "summary": r.summary})
        return r

    run("analyze_domain", domain=host, role="url", url=indicator if kind == "url" else None)
    if kind == "url":
        run("check_url_reputation", url=indicator)
    run("check_domain_reputation", domain=host)

    ev = list(st.evidence.values())
    h = st.hosts[host]
    codes = {f["code"] for f in h["flags"]}
    obf = 0.8 if "ip_host" in codes else 0.9 if codes & {"punycode", "userinfo_in_url"} else 0.5 if "url_shortener" in codes else min(0.6, h["heuristic_score"] / 60)
    fz = fuzzy.infer({"domain_similarity": h["lookalike"]["score"] if h["lookalike"] else 0.0, "link_obfuscation": obf})
    any_ok = lambda store: any(r["status"] in ("ok", "not_found") for rs in store.values() for r in rs)
    cov = {"domain_analysis": True, "threat_intelligence": any_ok(st.url_intel) or any_ok(st.domain_intel)}
    risk = scoring.compute(ev, None, fz["score"], cov, any(e.kind == "intel" and e.severity == "critical" for e in ev),
                           any(e.kind == "intel" and e.severity == "high" for e in ev), (prefs["threshold_phishing"], prefs["threshold_suspicious"]))
    # relations for a local graph
    nodes = [{"id": f"domain:{host}", "type": "domain", "label": host, "risk": max((tools.SEVERITY_ORDER[f["severity"]] for f in h["flags"]), default=0)}]
    edges = []
    if kind == "url":
        nodes.append({"id": f"url:{indicator}", "type": "url", "label": indicator[:60], "risk": risk["score"] // 25})
        edges.append({"source": f"url:{indicator}", "target": f"domain:{host}", "kind": "hosted_on"})
    if h["lookalike"]:
        legit = h["lookalike"]["legit_domain"]
        nodes.append({"id": f"brand:{legit}", "type": "brand", "label": legit, "risk": 0})
        edges.append({"source": f"domain:{host}", "target": f"brand:{legit}", "kind": "imitates"})
    url_intel, domain_intel = st.url_intel.get(indicator, []), st.domain_intel.get(host, [])
    if not tools.intel_providers_available(st):  # make the absence explicit per provider (never silently empty)
        why = "external lookups are disabled in Settings" if not prefs.get("use_external_intel", True) else None
        for name, mod in tools.PROVIDERS.items():
            reason = why or ("VIRUSTOTAL_API_KEY is not configured" if name == "virustotal" else "URLHAUS_API_KEY is not configured")
            (url_intel if kind == "url" else domain_intel).append(unavailable(name, indicator, kind, reason).to_dict())
    return {"indicator": indicator, "kind": kind, "host": host, "analysis": h, "url_intel": url_intel,
            "domain_intel": domain_intel, "evidence": [e.to_dict() for e in ev], "fuzzy": fz,
            "risk": {"score": risk["score"], "verdict": risk["verdict"], "confidence": risk["confidence"], "coverage": cov},
            "providers_available": tools.intel_providers_available(st), "steps": steps, "graph": {"nodes": nodes, "edges": edges}}
