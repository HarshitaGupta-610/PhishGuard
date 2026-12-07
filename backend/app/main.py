"""PhishGuard FastAPI application."""
import base64
import inspect
import logging
import secrets
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from sqlalchemy import update

from .api import auth as auth_api, dashboard, intel, investigations, settings as settings_api
from .config import BASE_DIR, get_settings
from .database import SessionLocal, init_db
from .ml.model import get_metrics
from .models import Investigation

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("phishguard")
cfg = get_settings()
DIST = BASE_DIR.parent / "frontend" / "dist"


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    with SessionLocal() as db:  # background work does not survive a restart; say so instead of showing "running" forever
        db.execute(update(Investigation).where(Investigation.status.in_(("queued", "running"))).values(
            status="failed", error="The server restarted before this investigation finished. Please start it again."))
        db.commit()
    get_metrics()  # trains the model on first start if no artifact exists
    if cfg.seed_on_startup:
        from .seed import seed_if_empty
        threading.Thread(target=lambda: log.info("seeded %s sample investigations", seed_if_empty()), daemon=True).start()
    yield


_extra = {}
if "telemetry" in inspect.signature(FastAPI.__init__).parameters:  # newer FastAPI ships native OpenTelemetry hooks; PhishGuard doesn't use them
    _extra["telemetry"] = {"tracing": False, "metrics": False, "logs": False}
app = FastAPI(title="PhishGuard API", version="1.0.0", lifespan=lifespan,
              description="Autonomous phishing investigation agent. Interactive docs at /docs (Swagger) and /redoc.", **_extra)
app.add_middleware(CORSMiddleware, allow_origins=cfg.cors_list, allow_methods=["*"], allow_headers=["*"])
for r in (auth_api.router, investigations.router, dashboard.router, intel.router, settings_api.public, settings_api.router):
    app.include_router(r)


class BasicAuthMiddleware:
    """Optional extra HTTP Basic auth in front of the whole app (UI + API + SSE), on top of the per-user sign-in. Enabled when BOTH env vars are set.
    /api/health stays open for platform health checks. Always use HTTPS when this is enabled.
    Implemented as a pure ASGI middleware (not BaseHTTPMiddleware) so Server-Sent Events stream untouched."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket") or not (cfg.basic_auth_user and cfg.basic_auth_password) or scope.get("path") == "/api/health":
            return await self.app(scope, receive, send)
        header = dict(scope["headers"]).get(b"authorization", b"").decode("latin-1")
        ok = False
        if header.lower().startswith("basic "):
            try:
                user, _, pw = base64.b64decode(header[6:]).decode("utf-8").partition(":")
                ok = secrets.compare_digest(user, cfg.basic_auth_user) & secrets.compare_digest(pw, cfg.basic_auth_password)
            except Exception:
                ok = False
        if ok:
            return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})
        resp = JSONResponse({"detail": "Authentication required"}, status_code=401, headers={"WWW-Authenticate": 'Basic realm="PhishGuard"'})
        await resp(scope, receive, send)


app.add_middleware(BasicAuthMiddleware)


@app.exception_handler(RequestValidationError)
async def validation_handler(_: Request, exc: RequestValidationError):
    msgs = "; ".join(f"{'.'.join(str(p) for p in e['loc'][1:])}: {e['msg']}" for e in exc.errors())
    return JSONResponse(status_code=422, content={"detail": msgs or "Invalid request"})


if cfg.serve_frontend and DIST.exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        if path.startswith("api/"):
            return JSONResponse({"detail": "Not found"}, status_code=404)
        f = (DIST / path).resolve()
        if path and f.is_file() and DIST.resolve() in f.parents:
            return FileResponse(f)
        return FileResponse(DIST / "index.html")
