"""Settings: integration status/tests, per-user preferences, ML model metrics and (opt-in) retraining."""
import threading
import time

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..agent.orchestrator import load_prefs
from ..auth import current_user
from ..config import get_settings
from ..database import get_db
from ..intel import gemini, urlhaus, virustotal
from ..ml.model import get_metrics, train_model
from ..models import User, UserPreference
from ..schemas import Preferences

# /api/health stays public so hosting platforms can probe it; everything else needs a signed-in user.
public = APIRouter(prefix="/api", tags=["settings"])
router = APIRouter(prefix="/api", tags=["settings"], dependencies=[Depends(current_user)])

_retrain_lock = threading.Lock()
_last_test: dict[tuple[str, str], float] = {}  # (user id, provider) -> time of the last connection test
TEST_COOLDOWN_SECONDS = 10


@public.get("/health")
def health():
    return {"status": "ok", "app": "PhishGuard"}


@router.get("/settings")
def settings_status():
    s = get_settings()
    return {"integrations": [
        {"id": "virustotal", "name": "VirusTotal", "configured": virustotal.configured(), "env": "VIRUSTOTAL_API_KEY",
         "purpose": "URL and domain reputation (read-only lookups)", "get_key": "https://www.virustotal.com/gui/join-us"},
        {"id": "urlhaus", "name": "URLhaus (abuse.ch)", "configured": urlhaus.configured(), "env": "URLHAUS_API_KEY",
         "purpose": "Known malware-distribution URLs and hosts", "get_key": "https://auth.abuse.ch/"},
        {"id": "gemini", "name": "Gemini", "configured": gemini.configured(), "env": "GEMINI_API_KEY", "model": s.gemini_model,
         "purpose": "Planning suggestions and plain-language explanations", "get_key": "https://aistudio.google.com/apikey"}],
        "database": "postgresql" if not s.database_url.startswith("sqlite") else "sqlite", "max_upload_mb": s.max_upload_mb,
        "retrain_enabled": s.allow_model_retrain}


@router.post("/settings/test/{provider}")
def test_provider(provider: str, user: User = Depends(current_user)):
    if provider not in ("gemini", "virustotal", "urlhaus"):
        raise HTTPException(404, "Unknown provider")
    now = time.monotonic()
    if now - _last_test.get((user.id, provider), -1e9) < TEST_COOLDOWN_SECONDS:  # the keys (and their quota) are shared by every user
        raise HTTPException(429, "Please wait a few seconds before testing again.")
    _last_test[(user.id, provider)] = now
    if provider == "gemini":
        ok, msg = gemini.ping()
    elif provider == "virustotal":
        if not virustotal.configured():
            ok, msg = False, "VIRUSTOTAL_API_KEY is not configured"
        else:
            r = virustotal.lookup("example.com", "domain")
            ok, msg = r.status in ("ok", "not_found"), (r.detail or r.status)
    else:
        if not urlhaus.configured():
            ok, msg = False, "URLHAUS_API_KEY is not configured"
        else:
            r = urlhaus.lookup("example.com", "domain")
            ok, msg = r.status in ("ok", "not_found"), (r.detail or r.status)
    return {"provider": provider, "ok": ok, "message": msg}


@router.get("/settings/preferences")
def get_preferences(db: Session = Depends(get_db), user: User = Depends(current_user)):
    return load_prefs(db, user.id)


@router.put("/settings/preferences")
def put_preferences(body: Preferences, db: Session = Depends(get_db), user: User = Depends(current_user)):
    for k, v in body.model_dump().items():
        row = db.get(UserPreference, (user.id, k))
        if row:
            row.value = v
        else:
            db.add(UserPreference(user_id=user.id, key=k, value=v))
    db.commit()
    return load_prefs(db, user.id)


@router.get("/model/metrics")
def model_metrics():
    return get_metrics()


@router.post("/model/retrain")
def retrain():
    """Replaces the model every user shares, so it is disabled unless ALLOW_MODEL_RETRAIN=true."""
    if not get_settings().allow_model_retrain:
        raise HTTPException(403, "Retraining is turned off on this server.")
    if not _retrain_lock.acquire(blocking=False):
        raise HTTPException(409, "The model is already being retrained. Please wait a moment.")
    try:
        return train_model(save=True)
    finally:
        _retrain_lock.release()
