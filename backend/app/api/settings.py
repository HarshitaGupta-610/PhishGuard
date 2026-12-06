"""Settings: integration status/tests, preferences, ML model metrics and retraining."""
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..agent.state import DEFAULT_PREFS
from ..config import get_settings
from ..database import get_db
from ..intel import gemini, urlhaus, virustotal
from ..ml.model import get_metrics, train_model
from ..models import Preference
from ..schemas import Preferences
from ..agent.orchestrator import load_prefs

router = APIRouter(prefix="/api", tags=["settings"])


@router.get("/health")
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
        "database": "postgresql" if not s.database_url.startswith("sqlite") else "sqlite", "max_upload_mb": s.max_upload_mb}


@router.post("/settings/test/{provider}")
def test_provider(provider: str):
    if provider == "gemini":
        ok, msg = gemini.ping()
    elif provider == "virustotal":
        if not virustotal.configured():
            ok, msg = False, "VIRUSTOTAL_API_KEY is not configured"
        else:
            r = virustotal.lookup("example.com", "domain")
            ok, msg = r.status in ("ok", "not_found"), (r.detail or r.status)
    elif provider == "urlhaus":
        if not urlhaus.configured():
            ok, msg = False, "URLHAUS_API_KEY is not configured"
        else:
            r = urlhaus.lookup("example.com", "domain")
            ok, msg = r.status in ("ok", "not_found"), (r.detail or r.status)
    else:
        raise HTTPException(404, "Unknown provider")
    return {"provider": provider, "ok": ok, "message": msg}


@router.get("/settings/preferences")
def get_preferences(db: Session = Depends(get_db)):
    return load_prefs(db)


@router.put("/settings/preferences")
def put_preferences(body: Preferences, db: Session = Depends(get_db)):
    for k, v in body.model_dump().items():
        row = db.get(Preference, k)
        if row:
            row.value = v
        else:
            db.add(Preference(key=k, value=v))
    db.commit()
    return load_prefs(db)


@router.get("/model/metrics")
def model_metrics():
    return get_metrics()


@router.post("/model/retrain")
def retrain():
    return train_model(save=True)
