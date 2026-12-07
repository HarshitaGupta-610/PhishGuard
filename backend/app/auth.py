"""Authentication helpers: HttpOnly session cookie, the `current_user` dependency used by every data route,
and the one-time hand-over of data that existed before accounts were introduced."""
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from .config import get_settings
from .database import get_db
from .models import AuthSession, IndicatorLookup, Investigation, Preference, User, UserPreference
from .security import hash_token, new_token

COOKIE = "phishguard_session"
SIGN_IN_REQUIRED = "Please sign in to continue."


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)  # SQLite returns naive datetimes (always UTC here)


def _cookie_secure(request: Request) -> bool:
    cfg = get_settings()
    if cfg.cookie_secure is not None:
        return cfg.cookie_secure
    proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or proto == "https"


def start_session(db: Session, user: User, request: Request, response: Response) -> None:
    cfg = get_settings()
    now = datetime.now(timezone.utc)
    token = new_token()
    db.add(AuthSession(id=hash_token(token), user_id=user.id, expires_at=now + timedelta(days=cfg.session_days)))
    db.execute(delete(AuthSession).where(AuthSession.user_id == user.id, AuthSession.expires_at < now))  # tidy up old ones
    db.commit()
    response.set_cookie(COOKIE, token, max_age=cfg.session_days * 86400, httponly=True, samesite="lax",
                        secure=_cookie_secure(request), path="/")


def end_session(db: Session, request: Request) -> None:
    token = request.cookies.get(COOKIE)
    if token:
        db.execute(delete(AuthSession).where(AuthSession.id == hash_token(token)))
        db.commit()


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    """Dependency: the signed-in user, or 401. Every route that touches user data depends on this."""
    token = request.cookies.get(COOKIE)
    if token:
        row = db.get(AuthSession, hash_token(token))
        if row is not None:
            if _aware(row.expires_at) > datetime.now(timezone.utc):
                user = db.get(User, row.user_id)
                if user is not None:
                    return user
            else:
                db.delete(row)
                db.commit()
    raise HTTPException(401, SIGN_IN_REQUIRED)


def claim_legacy_data(db: Session, user: User) -> None:
    """Rows created before accounts existed have no owner. They go to LEGACY_DATA_OWNER if that is set, otherwise to the
    very first account. Nothing is copied or deleted: ownerless rows are simply assigned, so existing history survives."""
    owner = get_settings().legacy_data_owner.strip().lower()
    if owner:
        if user.username_key != owner:
            return
    elif db.scalar(select(func.count()).select_from(User)) != 1:
        return
    for model in (Investigation, IndicatorLookup):
        db.execute(update(model).where(model.user_id.is_(None)).values(user_id=user.id))
    have = set(db.scalars(select(UserPreference.key).where(UserPreference.user_id == user.id)))
    for p in db.scalars(select(Preference)):
        if p.key not in have:
            db.add(UserPreference(user_id=user.id, key=p.key, value=p.value))
