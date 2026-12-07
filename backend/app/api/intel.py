"""Threat-intelligence endpoints: single indicator investigation, recent lookups, relationship graph."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..agent.lookup import lookup_indicator
from ..auth import current_user
from ..database import get_db
from ..models import IndicatorLookup, Investigation, User
from ..schemas import IndicatorRequest

router = APIRouter(prefix="/api/threat-intel", tags=["threat-intel"])


@router.post("/lookup")
def lookup(body: IndicatorRequest, db: Session = Depends(get_db), user: User = Depends(current_user)):
    try:
        res = lookup_indicator(body.indicator, user_id=user.id)
    except ValueError as e:
        raise HTTPException(422, str(e))
    db.add(IndicatorLookup(user_id=user.id, indicator=res["indicator"], kind=res["kind"], risk_score=res["risk"]["score"], verdict=res["risk"]["verdict"], result=res))
    db.commit()
    return res


@router.get("/lookups")
def recent_lookups(limit: int = Query(10, ge=1, le=50), db: Session = Depends(get_db), user: User = Depends(current_user)):
    rows = db.scalars(select(IndicatorLookup).where(IndicatorLookup.user_id == user.id).order_by(IndicatorLookup.created_at.desc()).limit(limit))
    return [{"id": r.id, "indicator": r.indicator, "kind": r.kind, "risk_score": r.risk_score, "verdict": r.verdict, "created_at": r.created_at} for r in rows]


@router.get("/lookups/{lookup_id}")
def get_lookup(lookup_id: int, db: Session = Depends(get_db), user: User = Depends(current_user)):
    row = db.get(IndicatorLookup, lookup_id)
    if not row or row.user_id != user.id:
        raise HTTPException(404, "Lookup not found")
    return row.result


@router.get("/graph")
def graph(limit: int = Query(40, ge=1, le=200), include_urls: bool = False, min_risk: float = 0, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Relationship graph across recent investigations: emails -> sender/reply-to/link domains.
    Domains shared by several emails become hubs, which is how campaigns show up."""
    invs = db.scalars(select(Investigation).where(Investigation.user_id == user.id, Investigation.status == "completed", Investigation.risk_score >= min_risk)
                      .order_by(Investigation.created_at.desc()).limit(limit)).all()
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    for inv in invs:
        r = inv.report or {}
        eid = f"email:{inv.id}"
        nodes[eid] = {"id": eid, "type": "email", "label": (inv.subject or "(no subject)")[:48], "risk": {"phishing": 4, "suspicious": 2, "legitimate": 0}.get(inv.verdict, 0),
                      "verdict": inv.verdict, "score": inv.risk_score, "investigation_id": inv.id, "count": 1}
        ind = {(i["type"], i["value"]): i for i in r.get("indicators", [])}
        for rel in r.get("relations", []):
            s, t = rel["source"], rel["target"]
            if rel["kind"] in ("hosted_on", "links_to") and not include_urls:
                if rel["kind"] == "links_to":
                    host = next((x["host"] for x in r.get("urls", []) if x["url"] == t), None)
                    if host:
                        s, t = eid, host
                    else:
                        continue
                else:
                    continue
            elif s == "email":
                s = eid
            for node_val, typ in ((s, None), (t, None)):
                if node_val == eid:
                    continue
                nt = "url" if node_val.startswith("http") else "domain"
                if nt == "url" and not include_urls:
                    continue
                n = nodes.setdefault(f"{nt}:{node_val}", {"id": f"{nt}:{node_val}", "type": nt, "label": node_val[:48], "risk": 0, "count": 0})
                n["risk"] = max(n["risk"], ind.get((nt, node_val), {}).get("risk", 0))
                n["count"] += 1
            sid = s if s == eid else f"{'url' if s.startswith('http') else 'domain'}:{s}"
            tid = f"{'url' if t.startswith('http') else 'domain'}:{t}"
            if sid in nodes and tid in nodes:
                edges.append({"source": sid, "target": tid, "kind": rel["kind"]})
    seen, uniq = set(), []
    for e in edges:
        k = (e["source"], e["target"], e["kind"])
        if k not in seen:
            seen.add(k); uniq.append(e)
    shared = sum(1 for n in nodes.values() if n["type"] == "domain" and n["count"] > 1)
    return {"nodes": list(nodes.values()), "edges": uniq, "stats": {"emails": len(invs), "domains": sum(n["type"] == "domain" for n in nodes.values()), "shared_domains": shared}}
