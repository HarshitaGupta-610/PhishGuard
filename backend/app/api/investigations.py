"""Investigation endpoints: create (paste/upload), list, detail, live SSE stream, report export, delete."""
import asyncio
import json
from pathlib import Path

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, Query, UploadFile
from fastapi.responses import PlainTextResponse, Response, StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..agent.orchestrator import run_investigation
from ..auth import current_user
from ..config import BASE_DIR, get_settings
from ..database import SessionLocal, get_db
from ..models import Investigation, User
from ..schemas import InvestigationCreate, InvestigationDetail, InvestigationSummary, StepOut

router = APIRouter(prefix="/api", tags=["investigations"])
SAMPLES = BASE_DIR / "data" / "samples"
SAMPLE_BLURBS = {
    "01_paypal_credential_phish": "Credential phishing with a lookalike domain and failed authentication",
    "02_ceo_bec_payment": "CEO impersonation asking for a payment redirect (no links)",
    "03_dhl_attachment_lure": "Parcel lure with a double-extension attachment",
    "04_legit_newsletter": "Legitimate authenticated newsletter",
    "05_legit_security_notice": "Legitimate security alert that uses scary words",
    "06_ambiguous_shared_doc": "Ambiguous shared-document message from an unknown domain",
    "07_hdfc_bank_paste": "Bank KYC phishing pasted without headers",
    "08_legit_internal_urgent": "Legitimate internal mail that says 'urgent'",
}


def _create(db: Session, bg: BackgroundTasks, user: User, raw: str, source: str, filename: str | None) -> dict:
    inv = Investigation(user_id=user.id, raw_email=raw, source=source, filename=filename, status="queued")
    db.add(inv)
    db.commit()
    bg.add_task(run_investigation, inv.id)
    return {"id": inv.id, "status": inv.status}


@router.post("/investigations", status_code=202)
def create_investigation(body: InvestigationCreate, bg: BackgroundTasks, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return _create(db, bg, user, body.raw_email, "paste", body.filename)


@router.post("/investigations/upload", status_code=202)
async def upload_investigation(bg: BackgroundTasks, file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    name = file.filename or "upload.eml"
    if Path(name).suffix.lower() not in (".eml", ".txt"):
        raise HTTPException(415, "Only .eml (or plain .txt) files are supported. Export the message as .eml from your mail client.")
    limit = get_settings().max_upload_mb * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File is larger than {get_settings().max_upload_mb} MB")
    if not data.strip():
        raise HTTPException(422, "The uploaded file is empty")
    return _create(db, bg, user, data.decode("utf-8", "replace").replace("\x00", ""), "upload", name[:255])  # parsed only, never executed


@router.get("/investigations")
def list_investigations(q: str | None = None, verdict: str | None = None, status: str | None = None, min_risk: float | None = None,
                        max_risk: float | None = None, sort: str = Query("created_at", pattern="^(created_at|risk_score)$"),
                        order: str = Query("desc", pattern="^(asc|desc)$"), limit: int = Query(25, ge=1, le=200), offset: int = Query(0, ge=0),
                        db: Session = Depends(get_db), user: User = Depends(current_user)):
    stmt = select(Investigation).where(Investigation.user_id == user.id)
    if q:
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(Investigation.subject.ilike(like), Investigation.sender.ilike(like), Investigation.sender_domain.ilike(like),
                              Investigation.filename.ilike(like), Investigation.id.ilike(like)))
    if verdict:
        stmt = stmt.where(Investigation.verdict == verdict)
    if status:
        stmt = stmt.where(Investigation.status == status)
    if min_risk is not None:
        stmt = stmt.where(Investigation.risk_score >= min_risk)
    if max_risk is not None:
        stmt = stmt.where(Investigation.risk_score <= max_risk)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    col = getattr(Investigation, sort)
    stmt = stmt.order_by(col.desc() if order == "desc" else col.asc()).limit(limit).offset(offset)
    items = [InvestigationSummary.model_validate(i) for i in db.scalars(stmt)]
    return {"total": total, "items": items}


def _get(db: Session, inv_id: str, user: User) -> Investigation:
    """Someone else's investigation is reported as 'not found', exactly like an id that does not exist."""
    inv = db.get(Investigation, inv_id)
    if not inv or inv.user_id != user.id:
        raise HTTPException(404, "Investigation not found")
    return inv


@router.get("/investigations/{inv_id}", response_model=InvestigationDetail)
def get_investigation(inv_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    return _get(db, inv_id, user)


@router.delete("/investigations/{inv_id}", status_code=204)
def delete_investigation(inv_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    db.delete(_get(db, inv_id, user))
    db.commit()
    return Response(status_code=204)


@router.get("/investigations/{inv_id}/events")
async def stream_events(inv_id: str, db: Session = Depends(get_db), user: User = Depends(current_user)):
    """Server-Sent Events: pushes the real, persisted agent steps as the investigation runs."""
    _get(db, inv_id, user)  # ownership is checked once, before the stream opens

    async def gen():
        last, waited = None, 0.0
        while waited < 300:
            with SessionLocal() as db:
                inv = db.get(Investigation, inv_id)
                if inv is None:
                    break
                payload = {"status": inv.status, "subject": inv.subject, "sender": inv.sender, "verdict": inv.verdict, "risk_score": inv.risk_score, "confidence": inv.confidence, "error": inv.error,
                           "steps": [StepOut.model_validate(s).model_dump() for s in inv.steps]}
                done = inv.status in ("completed", "failed")
            blob = json.dumps(payload, default=str)
            if blob != last:
                last = blob
                yield f"data: {blob}\n\n"
            if done:
                yield "event: end\ndata: {}\n\n"
                break
            await asyncio.sleep(0.25)
            waited += 0.25

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


def _markdown(inv: Investigation) -> str:
    r = inv.report or {}
    e = r.get("email", {})
    out = [f"# PhishGuard report — {r.get('verdict_label', inv.verdict)}", "",
           f"- **Risk score:** {r.get('risk_score')}/100  \n- **Confidence (heuristic):** {r.get('confidence')}%",
           f"- **Subject:** {e.get('subject')}", f"- **From:** {e.get('from', {}).get('raw')}", f"- **Investigation ID:** {inv.id}", "",
           "## Explanation", r.get("explanation", {}).get("text", ""), "", "## Evidence"]
    out += [f"- [{x['severity']}] **{x['title']}** ({x['points']:+g}) — {x['detail']}" for x in r.get("evidence", [])]
    out += ["", "## Missing information"] + [f"- {m}" for m in r.get("missing_information", [])]
    out += ["", "## Recommended actions"] + [f"- {a}" for a in r.get("recommended_actions", [])]
    out += ["", "## Limitations"] + [f"- {a}" for a in r.get("limitations", [])]
    return "\n".join(out) + "\n"


@router.get("/investigations/{inv_id}/report")
def download_report(inv_id: str, format: str = Query("json", pattern="^(json|md)$"), db: Session = Depends(get_db), user: User = Depends(current_user)):
    inv = _get(db, inv_id, user)
    if not inv.report:
        raise HTTPException(409, "The report is not ready yet")
    if format == "md":
        return PlainTextResponse(_markdown(inv), headers={"Content-Disposition": f'attachment; filename="phishguard-{inv_id[:8]}.md"'})
    return Response(json.dumps(inv.report, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="phishguard-{inv_id[:8]}.json"'})


@router.get("/samples")
def list_samples(_: User = Depends(current_user)):
    items = []
    for f in sorted(SAMPLES.glob("*")):
        items.append({"name": f.stem, "file": f.name, "description": SAMPLE_BLURBS.get(f.stem, f.stem)})
    return items


@router.get("/samples/{name}")
def get_sample(name: str, _: User = Depends(current_user)):
    f = next((p for p in SAMPLES.glob("*") if p.stem == name), None)
    if not f:
        raise HTTPException(404, "Sample not found")
    return {"name": name, "raw_email": f.read_text(encoding="utf-8", errors="replace")}
