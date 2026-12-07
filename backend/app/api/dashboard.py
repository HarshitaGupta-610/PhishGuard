"""Dashboard analytics computed from stored investigations."""
from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..auth import current_user
from ..database import get_db
from ..ml.model import get_metrics
from ..models import Investigation, User
from ..schemas import InvestigationSummary

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/stats")
def stats(days: int = 14, db: Session = Depends(get_db), user: User = Depends(current_user)):
    mine = Investigation.user_id == user.id  # every number on the dashboard is computed from this user's rows only
    done = (Investigation.status == "completed") & mine
    total = db.scalar(select(func.count()).select_from(Investigation).where(mine)) or 0
    running = db.scalar(select(func.count()).select_from(Investigation).where(mine, Investigation.status.in_(("queued", "running")))) or 0
    by_verdict = {v: c for v, c in db.execute(select(Investigation.verdict, func.count()).where(done).group_by(Investigation.verdict))}
    avg = db.scalar(select(func.avg(Investigation.risk_score)).where(done))
    rows = db.execute(select(Investigation.created_at, Investigation.verdict, Investigation.risk_score, Investigation.sender_domain, Investigation.report).where(done)).all()

    today = datetime.now(timezone.utc).date()
    trend = {(today - timedelta(days=i)).isoformat(): {"phishing": 0, "suspicious": 0, "legitimate": 0} for i in range(days - 1, -1, -1)}
    bins = [0] * 5
    domains, cats, titles = Counter(), Counter(), Counter()
    for created, verdict, risk, sdom, report in rows:
        d = created.date().isoformat()
        if d in trend and verdict:
            trend[d][verdict] += 1
        if risk is not None:
            bins[min(4, int(risk // 20))] += 1
        if verdict in ("phishing", "suspicious") and sdom:
            domains[sdom] += 1
        for e in (report or {}).get("evidence", []):
            if e["points"] > 0 or e["kind"] == "intel":
                cats[e["category"]] += 1
                titles[e["title"].split(" (")[0]] += 1
    recent = db.scalars(select(Investigation).where(mine).order_by(Investigation.created_at.desc()).limit(8))
    m = get_metrics() or {}
    return {
        "total": total, "running": running, "completed": sum(by_verdict.values()),
        "verdicts": {k: by_verdict.get(k, 0) for k in ("phishing", "suspicious", "legitimate")},
        "avg_risk": round(avg, 1) if avg is not None else None,
        "trend": [{"date": d, **v} for d, v in trend.items()],
        "risk_distribution": [{"range": f"{i * 20}-{i * 20 + 20}", "count": c} for i, c in enumerate(bins)],
        "top_sender_domains": [{"domain": d, "count": c} for d, c in domains.most_common(6)],
        "evidence_categories": [{"category": k, "count": v} for k, v in cats.most_common(8)],
        "top_indicators": [{"title": k, "count": v} for k, v in titles.most_common(6)],
        "recent": [InvestigationSummary.model_validate(i) for i in recent],
        "model": {k: m.get(k) for k in ("model", "precision", "recall", "f1", "roc_auc", "trained_at")} if m else None,
    }
