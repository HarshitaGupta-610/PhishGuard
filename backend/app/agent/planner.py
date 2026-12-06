"""Investigation planner: a state machine that decides the next batch of tool calls from what is known and
what is missing. After scoring it runs a *review*: if the verdict is ambiguous or coverage is thin it plans
additional investigation (and may consult Gemini for suggestions restricted to a tool whitelist)."""
from __future__ import annotations

from dataclasses import dataclass, field

from ..intel import gemini
from .state import InvestigationState
from .tools import intel_providers_available

MAX_REVIEW_ROUNDS = 2
MAX_HOSTS = 12


@dataclass
class Action:
    tool: str
    args: dict = field(default_factory=dict)
    title: str = ""

    @property
    def key(self) -> str:
        return f"{self.tool}:{self.args.get('url') or self.args.get('domain') or ''}:{self.args.get('role', '')}"


@dataclass
class Plan:
    stage: str
    reasoning: str
    actions: list[Action]
    notes: list[str] = field(default_factory=list)


def _prior_suspicion(state: InvestigationState, u: dict) -> float:
    h = state.hosts.get(u["host"], {})
    return h.get("heuristic_score", 0) + (30 if u["mismatch"] else 0)


class Planner:
    def __init__(self, state: InvestigationState):
        self.state = state
        self.stage = "parse"
        self.review_rounds = 0

    # ---- helpers
    def _todo(self, actions: list[Action]) -> list[Action]:
        return [a for a in actions if a.key not in self.state.done]

    def _url_lookups(self, limit: int) -> list[Action]:
        s = self.state
        ranked = sorted(s.urls, key=lambda u: -_prior_suspicion(s, u))
        picked = [u for u in ranked if u["url"] not in s.url_intel][:limit]
        return [Action("check_url_reputation", {"url": u["url"]}, f"Check reputation of {u['host']}") for u in picked]

    # ---- main entry
    def next_plan(self) -> Plan | None:
        s = self.state
        if self.stage == "parse":
            self.stage = "triage"
            return Plan("parse", "A new email arrived. First I need its structure: headers, body, links and attachments.",
                        [Action("parse_email", {}, "Parse email structure")])

        if self.stage == "triage":
            self.stage = "domains"
            p = s.parsed
            acts, why = [], []
            if p["body_text"] or p["subject"]:
                acts.append(Action("analyze_content", {}, "Analyse language and run ML classifier")); why.append("there is text to classify")
            acts.append(Action("extract_urls", {}, "Extract and inspect links")); why.append("links must be listed before they can be assessed")
            if p["headers_available"]:
                acts.append(Action("check_email_authentication", {}, "Inspect SPF / DKIM / DMARC"))
                if p["from"]["address"]:
                    acts.append(Action("analyze_sender", {}, "Compare sender identity signals"))
                why.append("headers are present so authentication and sender identity can be checked")
            else:
                why.append("no headers were supplied, so authentication and sender checks are skipped and logged as missing information")
            if s.attachments:
                acts.append(Action("analyze_attachments", {}, "Inspect attachment names and types (never opened)")); why.append(f"{len(s.attachments)} attachment(s) present")
            return Plan("triage", "Parsed OK: " + "; ".join(why) + ".", acts)

        if self.stage == "domains":
            self.stage = "reputation"
            p, acts = s.parsed, []
            for role, addr in (("sender", p["from"]), ("reply_to", p.get("reply_to")), ("return_path", p.get("return_path"))):
                if addr and addr["domain"]:
                    acts.append(Action("analyze_domain", {"domain": addr["domain"], "role": role}, f"Analyse {role.replace('_', '-')} domain {addr['domain']}"))
            hosts_seen = set()
            for u in sorted(s.urls, key=lambda u: -u["mismatch"]):
                if u["host"] not in hosts_seen and len(hosts_seen) < MAX_HOSTS:
                    hosts_seen.add(u["host"])
                    acts.append(Action("analyze_domain", {"domain": u["host"], "role": "url", "url": u["url"]}, f"Analyse linked domain {u['host']}"))
            if not acts:
                return Plan("domains", "No sender domain or links to analyse; moving on to scoring.", [])
            return Plan("domains", f"{len(acts)} domain(s) to examine for lookalikes, risky structure and impersonation.", acts)

        if self.stage == "reputation":
            self.stage = "score"
            if not s.urls:
                return Plan("reputation", "There are no URLs, so URL reputation lookups are not needed.", [])
            provs = intel_providers_available(s)
            if not provs:
                reason = "external lookups are disabled in Settings" if not s.prefs.get("use_external_intel", True) else \
                    "neither VIRUSTOTAL_API_KEY nor URLHAUS_API_KEY is configured"
                return Plan("reputation", f"I would normally check link reputation, but {reason}. I'll record a single 'unavailable' result instead of guessing.",
                            [Action("check_url_reputation", {"url": s.urls[0]["url"]}, "Check URL reputation (providers unavailable)")])
            acts = self._url_lookups(int(s.prefs["max_url_lookups"]))
            return Plan("reputation", f"Querying {', '.join(provs)} for the {len(acts)} most suspicious of {len(s.urls)} URL(s) first (read-only lookups; nothing is submitted or visited).", acts)

        if self.stage == "score":
            self.stage = "review"
            return Plan("score", "Enough evidence collected. Combining ML probability, rule/predicate inference and fuzzy logic into a risk score.",
                        [Action("calculate_risk", {}, "Calculate evidence-based risk")])

        if self.stage == "review":
            if self.review_rounds >= MAX_REVIEW_ROUNDS:
                self.stage = "report"
                return self.next_plan()
            extra, reasoning = self._review()
            self.review_rounds += 1
            if not extra:
                self.stage = "report"
                s.gemini_notes.append(reasoning)
                return Plan("review", reasoning + " No further investigation needed.", [])
            self.stage = "rescore"
            return Plan("review", reasoning, extra)

        if self.stage == "rescore":
            self.stage = "review"
            return Plan("rescore", "New evidence arrived; re-calculating the risk before deciding.", [Action("calculate_risk", {}, "Re-calculate risk with new evidence")])

        if self.stage == "report":
            self.stage = "done"
            return Plan("report", "Writing the explainable report.", [])
        return None

    # ---- review: identify what's missing / ambiguous and plan additional work
    def _review(self) -> tuple[list[Action], str]:
        s, r = self.state, self.state.risk
        score, cov = r["score"], r["coverage"]
        extra: list[Action] = []
        reasons = []
        ambiguous = 30 <= score < 70
        if ambiguous:
            reasons.append(f"score {score} is in the ambiguous band (30-70)")
        if not cov["email_authentication"] and s.parsed["headers_available"]:
            reasons.append("authentication results are missing from the headers")

        provs = intel_providers_available(s)
        if provs and (ambiguous or r["confidence"] < 60):
            more = self._url_lookups(int(s.prefs["max_url_lookups"]))
            extra += more
            if more:
                reasons.append(f"{len(more)} URL(s) have not been reputation-checked yet")
            doms = [d for d in [s.parsed["from"]["domain"]] if d and d not in s.domain_intel]
            doms += [u["host"] for u in sorted(s.urls, key=lambda u: -_prior_suspicion(s, u))[:2] if u["host"] not in s.domain_intel]
            for d in dict.fromkeys(doms):
                extra.append(Action("check_domain_reputation", {"domain": d}, f"Check domain reputation of {d}"))
            if doms:
                reasons.append("domain-level reputation has not been checked")
        # Optional Gemini consult (suggestions restricted to a whitelist; it can't invent evidence)
        if (ambiguous or r["confidence"] < 60) and provs and gemini.configured() and s.prefs.get("share_with_gemini", True):
            summary = {"score": score, "verdict": r["verdict"], "confidence": r["confidence"],
                       "sender_domain": s.parsed["from"]["domain"], "link_hosts": [u["host"] for u in s.urls][:10],
                       "evidence_titles": [e.title for e in s.evidence.values()][:15], "missing": s.missing[:6]}
            tools, why, status = gemini.suggest_extra_tools(summary, ["check_url_reputation", "check_domain_reputation"])
            s.gemini_notes.append(f"Gemini planning consult: {status}" + (f" — {why}" if why else ""))
            if tools and "check_domain_reputation" in tools:
                for u in s.urls[:3]:
                    extra.append(Action("check_domain_reputation", {"domain": u["host"]}, f"Check domain reputation of {u['host']} (Gemini suggestion)"))
        extra = [a for a in self._todo(extra)]
        seen, uniq = set(), []
        for a in extra:
            if a.key not in seen:
                seen.add(a.key); uniq.append(a)
        if uniq:
            return uniq, "Review: " + "; ".join(reasons) + f". Planning {len(uniq)} additional lookup(s)."
        if reasons and not provs:
            return [], "Review: " + "; ".join(reasons) + ", but no intelligence provider is available, so this uncertainty is recorded in the report instead."
        return [], f"Review: score {score} with {r['confidence']}% confidence is decisive enough."
