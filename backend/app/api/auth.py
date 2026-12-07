"""Account endpoints: create an account, sign in, sign out, who am I."""
import re
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..auth import COOKIE, claim_legacy_data, current_user, end_session, start_session
from ..database import get_db
from ..models import User
from ..schemas import AuthRequest, UserOut
from ..security import DUMMY_HASH, Throttle, hash_password, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])

USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$")
COMMON_PASSWORDS = {"password", "password1", "password123", "12345678", "123456789", "1234567890", "qwertyui", "qwerty123",
                    "iloveyou", "11111111", "abc12345", "letmein1", "welcome1", "admin123", "phishguard"}

_failed_logins = Throttle(limit=8, window_seconds=600)   # per username: slows down password guessing
_signups = Throttle(limit=30, window_seconds=3600)       # per network address: slows down mass account creation


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    return forwarded or (request.client.host if request.client else "unknown")


@router.post("/register", status_code=201, response_model=UserOut)
def register(body: AuthRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    username, password = body.username.strip(), body.password
    if not USERNAME.match(username):
        raise HTTPException(422, "Choose a username of 3 to 32 characters, using letters, numbers, dots, dashes or underscores.")
    if len(password) < 8:
        raise HTTPException(422, "Your password needs at least 8 characters.")
    if len(password) > 128:
        raise HTTPException(422, "Your password can be at most 128 characters.")
    if password.lower() in COMMON_PASSWORDS or password.lower() == username.lower():
        raise HTTPException(422, "That password is too easy to guess. Please choose a different one.")
    ip = _client_ip(request)
    if _signups.blocked(ip):
        raise HTTPException(429, "Too many accounts were created from this network recently. Please try again later.")
    key = username.lower()
    taken = HTTPException(409, "That username is already taken. Please choose another one.")
    if db.scalar(select(User.id).where(User.username_key == key)):
        raise taken
    user = User(username=username, username_key=key, password_hash=hash_password(password), last_login_at=datetime.now(timezone.utc))
    db.add(user)
    try:
        db.flush()
        claim_legacy_data(db, user)
        db.commit()
    except IntegrityError:  # two people picked the same name at the same moment
        db.rollback()
        raise taken
    _signups.add(ip)
    start_session(db, user, request, response)
    return user


@router.post("/login", response_model=UserOut)
def login(body: AuthRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    key = body.username.strip().lower()
    if _failed_logins.blocked(key):
        raise HTTPException(429, "Too many failed sign-in attempts. Please wait a few minutes and try again.")
    user = db.scalar(select(User).where(User.username_key == key)) if key else None
    ok = verify_password(body.password, user.password_hash if user else DUMMY_HASH)  # same work whether or not the user exists
    if user is None or not ok:
        _failed_logins.add(key)
        raise HTTPException(401, "Incorrect username or password.")
    _failed_logins.reset(key)
    user.last_login_at = datetime.now(timezone.utc)
    start_session(db, user, request, response)  # commits
    return user


@router.post("/logout", status_code=204)
def logout(request: Request, db: Session = Depends(get_db)):
    end_session(db, request)
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, path="/")
    return response


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user)):
    return user
