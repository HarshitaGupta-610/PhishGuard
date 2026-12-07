"""Agent orchestrator: plan -> execute tools -> collect evidence -> review -> decide -> report.
Every step is persisted as it happens so the frontend can stream the real investigation trace."""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from sqlalchemy import select

from ..config import get_settings
from ..database import SessionLocal
from ..models import AgentStep, Investigation, UserPreference
from . import report as report_mod
from .planner import Planner
from .state import DEFAULT_PREFS, InvestigationState, ToolResult
from .tools import TOOLS

log = logging.getLogger("phishguard.agent")


def load_prefs(db, user_id: str | None = None) -> dict:
    """The user's saved preferences on top of the defaults. Without a user (e.g. legacy rows) the defaults apply."""
    prefs = dict(DEFAULT_PREFS)
    if user_id is not None:
        for row in db.execute(select(UserPreference).where(UserPreference.user_id == user_id)).scalars():
            if row.key in prefs:
                prefs[row.key] = row.value
    return prefs


class StepLog:
    """Writes agent steps to the DB immediately (status 'running' -> final)."""

    def __init__(self, db, inv_id: str, delay: float):
        self.db, self.inv_id, self.delay, self.seq = db, inv_id, delay, 0

    def begin(self, phase: str, title: str, tool: str | None = None, detail: str = "", status: str = "running") -> AgentStep:
        self.seq += 1
        step = AgentStep(investigation_id=self.inv_id, seq=self.seq, phase=phase, tool=tool, title=title[:300], detail=detail, status=status)
        self.db.add(step)
        self.db.commit()
        if self.delay:
            time.sleep(self.delay)
        return step

    def finish(self, step: AgentStep, status: str, detail: str, data: dict | None = None) -> None:
        now = datetime.now(timezone.utc)
        step.status, step.detail, step.data, step.finished_at = status, detail, data or {}, now
        started = step.started_at if step.started_at.tzinfo else step.started_at.replace(tzinfo=timezone.utc)
        step.duration_ms = int((now - started).total_seconds() * 1000)
        self.db.commit()

    def instant(self, phase: str, title: str, detail: str, status: str = "completed", data: dict | None = None) -> None:
        s = self.begin(phase, title, detail=detail, status="running")
        self.finish(s, status, detail, data)


def run_investigation(investigation_id: str, delay: float | None = None) -> None:
    """Entry point executed in a background thread. `delay` overrides the cosmetic per-step pacing."""
    settings = get_settings()
    with SessionLocal() as db:
        inv = db.get(Investigation, investigation_id)
        if inv is None:
            return
        inv.status = "running"
        db.commit()
        slog = StepLog(db, investigation_id, settings.agent_step_delay if delay is None else delay)
        try:
            state = InvestigationState(investigation_id, inv.raw_email.encode("utf-8", "replace"), prefs=load_prefs(db, inv.user_id))
            planner = Planner(state)
            slog.instant("plan", "Investigation started", f"Received {len(state.raw)} bytes. Prefs: external intel "
                         f"{'on' if state.prefs['use_external_intel'] else 'off'}, Gemini {'on' if state.prefs['share_with_gemini'] else 'off'}.")
            while (plan := planner.next_plan()) is not None:
                if plan.stage in ("review", "score", "rescore", "report", "parse", "triage", "domains", "reputation"):
                    slog.instant("reason" if plan.stage == "review" else "plan", _stage_title(plan.stage), plan.reasoning,
                                 data={"actions": [a.tool for a in plan.actions]})
                for act in plan.actions:
                    if act.key in state.done and act.tool != "calculate_risk":
                        continue
                    state.done.add(act.key)
                    step = slog.begin("tool", act.title or act.tool, tool=act.tool, detail="Running…")
                    try:
                        res: ToolResult = TOOLS[act.tool](state, **act.args)
                    except Exception as e:  # a failing tool must not kill the investigation
                        log.exception("tool %s failed", act.tool)
                        res = ToolResult("failed", f"{type(e).__name__}: {e}")
                    slog.finish(step, res.status, res.summary, res.data)
                    if act.tool == "parse_email" and res.status == "failed":
                        raise RuntimeError("Email could not be parsed: " + res.summary)
                    if act.tool == "parse_email":
                        inv.subject, inv.sender, inv.sender_domain = state.parsed["subject"][:2000], state.parsed["from"]["address"][:320], state.parsed["from"]["domain"][:255]
                        db.commit()
            if state.risk is None:
                raise RuntimeError("Risk could not be calculated")
            r = state.risk
            slog.instant("decide", f"Verdict: {report_mod.LABEL[r['verdict']]}",
                         f"Risk {r['score']}/100, confidence {r['confidence']}%. {len(state.evidence)} evidence item(s), "
                         f"{len(state.inferences)} logical inference(s), {len(state.missing)} open question(s).", data={"verdict": r["verdict"]})
            rs = slog.begin("tool", "Generate explainable report", tool="generate_report", detail="Running…")
            report = report_mod.build_report(state)
            slog.finish(rs, "completed", f"Report ready (explanation by {report['explanation']['source']}).", {"explanation_source": report["explanation"]["source"]})
            inv.report, inv.verdict, inv.risk_score, inv.confidence, inv.status = report, report["verdict"], report["risk_score"], report["confidence"], "completed"
            db.commit()
        except Exception as e:
            log.exception("investigation %s failed", investigation_id)
            db.rollback()
            inv = db.get(Investigation, investigation_id)
            inv.status, inv.error = "failed", f"{type(e).__name__}: {e}"[:1000]
            db.commit()
            slog.instant("decide", "Investigation failed", inv.error, status="failed")


def _stage_title(stage: str) -> str:
    return {"parse": "Plan: understand the email", "triage": "Plan: choose investigation steps", "domains": "Plan: examine domains",
            "reputation": "Plan: check reputation", "score": "Plan: score the evidence", "review": "Review: what is missing or ambiguous?",
            "rescore": "Plan: re-score", "report": "Plan: report"}[stage]
