"""Accounts, sessions and, most importantly, complete separation of data between users."""
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, inspect, select, text, update

from tests.conftest import PASSWORD, sample, sign_up


def _investigate(c, name="01_paypal"):
    r = c.post("/api/investigations", json={"raw_email": sample(name)})
    assert r.status_code == 202, r.text
    iid = r.json()["id"]
    for _ in range(50):  # the background task finishes inside the request under TestClient; poll defensively
        d = c.get(f"/api/investigations/{iid}").json()
        if d["status"] in ("completed", "failed"):
            assert d["status"] == "completed", d.get("error")
            return iid
        time.sleep(0.1)
    raise AssertionError("investigation did not finish")


# ---------------------------------------------------------------- registration and sign-in
def test_registration_rules_are_enforced_with_plain_messages(make_client):
    c = make_client()
    reg = lambda u, p: c.post("/api/auth/register", json={"username": u, "password": p})
    assert reg("ab", PASSWORD).status_code == 422                      # too short
    assert reg("has space", PASSWORD).status_code == 422               # characters
    assert reg("validname", "short").status_code == 422                # password too short
    assert reg("validname", "password").status_code == 422             # far too common
    assert reg("validname", "validname").status_code == 422            # same as username
    assert reg("validname", "x" * 200).status_code == 422              # absurdly long
    assert "8 characters" in reg("validname", "short").json()["detail"]
    assert c.get("/api/auth/me").status_code == 401                    # no failed attempt signed anyone in


def test_register_me_logout_login_cycle(make_client):
    c = make_client()
    r = c.post("/api/auth/register", json={"username": "Alice_1", "password": PASSWORD})
    assert r.status_code == 201 and r.json()["username"] == "Alice_1" and "password" not in r.text
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie
    assert c.get("/api/auth/me").json()["username"] == "Alice_1"
    assert c.post("/api/auth/logout").status_code == 204
    assert c.get("/api/auth/me").status_code == 401 and c.get("/api/dashboard/stats").status_code == 401
    r = c.post("/api/auth/login", json={"username": "alice_1", "password": PASSWORD})  # user names are not case sensitive
    assert r.status_code == 200 and r.json()["username"] == "Alice_1"
    assert c.get("/api/auth/me").status_code == 200


def test_duplicate_names_and_invalid_credentials(make_client):
    sign_up(make_client(), "Bob.Smith")
    c = make_client()
    assert c.post("/api/auth/register", json={"username": "bob.smith", "password": PASSWORD}).status_code == 409
    wrong = c.post("/api/auth/login", json={"username": "Bob.Smith", "password": "not the password"})
    unknown = c.post("/api/auth/login", json={"username": "nobody-here", "password": PASSWORD})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()                              # does not reveal which usernames exist
    assert c.post("/api/auth/login", json={}).status_code == 401
    assert c.get("/api/auth/me").status_code == 401


def test_repeated_failed_logins_are_throttled(make_client):
    sign_up(make_client(), "locked.out")
    c = make_client()
    for _ in range(8):
        assert c.post("/api/auth/login", json={"username": "locked.out", "password": "wrong password"}).status_code == 401
    r = c.post("/api/auth/login", json={"username": "locked.out", "password": PASSWORD})
    assert r.status_code == 429 and "wait" in r.json()["detail"].lower()


def test_passwords_are_hashed_and_only_a_hash_of_the_session_token_is_stored(make_client):
    from app.database import SessionLocal
    from app.models import AuthSession, User
    c = make_client("eve.storage")
    token = c.cookies.get("phishguard_session")
    with SessionLocal() as db:
        u = db.scalar(select(User).where(User.username_key == "eve.storage"))
        assert u.password_hash.startswith("scrypt$") and PASSWORD not in u.password_hash
        assert db.get(AuthSession, token) is None
        assert db.scalar(select(func.count()).select_from(AuthSession).where(AuthSession.user_id == u.id)) == 1


def test_expired_sessions_are_rejected(make_client):
    from app.database import SessionLocal
    from app.models import AuthSession
    c = make_client("frank.expired")
    uid = c.get("/api/auth/me").json()["id"]
    with SessionLocal() as db:
        db.execute(update(AuthSession).where(AuthSession.user_id == uid).values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
        db.commit()
    assert c.get("/api/auth/me").status_code == 401


# ---------------------------------------------------------------- the backend enforces sign-in everywhere
PROTECTED = [
    ("get", "/api/dashboard/stats"), ("get", "/api/investigations"), ("post", "/api/investigations"), ("post", "/api/investigations/upload"),
    ("get", "/api/investigations/x"), ("get", "/api/investigations/x/events"), ("get", "/api/investigations/x/report"), ("delete", "/api/investigations/x"),
    ("get", "/api/samples"), ("get", "/api/samples/01_paypal_credential_phish"),
    ("post", "/api/threat-intel/lookup"), ("get", "/api/threat-intel/lookups"), ("get", "/api/threat-intel/lookups/1"), ("get", "/api/threat-intel/graph"),
    ("get", "/api/settings"), ("post", "/api/settings/test/virustotal"), ("get", "/api/settings/preferences"), ("put", "/api/settings/preferences"),
    ("get", "/api/model/metrics"), ("post", "/api/model/retrain"),
]


@pytest.mark.parametrize("method,path", PROTECTED)
def test_every_data_route_requires_sign_in(make_client, method, path):
    c = make_client()
    assert getattr(c, method)(path).status_code == 401, (method, path)
    assert c.get("/api/health").status_code == 200                      # health check stays public for hosting platforms


# ---------------------------------------------------------------- data isolation
def test_two_users_cannot_see_each_others_data(make_client):
    alice, bob = make_client("alice.iso"), make_client("bob.iso")
    iid = _investigate(alice)
    assert alice.post("/api/threat-intel/lookup", json={"indicator": "http://paypa1-login.top/verify"}).status_code == 200
    lookup_id = alice.get("/api/threat-intel/lookups").json()[0]["id"]
    alice.put("/api/settings/preferences", json={**alice.get("/api/settings/preferences").json(), "max_url_lookups": 2})

    # Bob cannot reach any of Alice's records by guessing or changing ids ...
    for path in (f"/api/investigations/{iid}", f"/api/investigations/{iid}/report", f"/api/investigations/{iid}/report?format=md"):
        assert bob.get(path).status_code == 404, path
    with bob.stream("GET", f"/api/investigations/{iid}/events") as r:
        assert r.status_code == 404
    assert bob.delete(f"/api/investigations/{iid}").status_code == 404
    assert bob.get(f"/api/threat-intel/lookups/{lookup_id}").status_code == 404
    # ... and nothing of hers shows up in his lists, statistics, graph, lookups or preferences.
    assert bob.get("/api/investigations").json() == {"total": 0, "items": []}
    assert bob.get("/api/investigations", params={"q": "paypa1"}).json()["total"] == 0
    s = bob.get("/api/dashboard/stats").json()
    assert s["total"] == 0 and s["completed"] == 0 and s["recent"] == [] and s["avg_risk"] is None and sum(s["verdicts"].values()) == 0
    assert bob.get("/api/threat-intel/graph").json()["nodes"] == []
    assert bob.get("/api/threat-intel/lookups").json() == []
    assert bob.get("/api/settings/preferences").json()["max_url_lookups"] == 6

    # Bob's attempts did not touch Alice's data, and his own work stays his.
    assert alice.get(f"/api/investigations/{iid}").status_code == 200
    assert alice.get("/api/dashboard/stats").json()["total"] == 1
    assert alice.get("/api/settings/preferences").json()["max_url_lookups"] == 2
    bid = _investigate(bob, "04_legit")
    assert alice.get(f"/api/investigations/{bid}").status_code == 404
    assert [i["id"] for i in alice.get("/api/investigations").json()["items"]] == [iid]
    assert [i["id"] for i in bob.get("/api/investigations").json()["items"]] == [bid]


def test_history_survives_logout_login_and_a_server_restart(make_client):
    from app.main import app
    c = make_client("carol.persist")
    iid = _investigate(c)
    assert c.post("/api/auth/logout").status_code == 204
    assert c.get("/api/investigations").status_code == 401
    with TestClient(app) as restarted:                                   # runs start-up again, like a new server process
        assert restarted.post("/api/auth/login", json={"username": "carol.persist", "password": PASSWORD}).status_code == 200
        items = restarted.get("/api/investigations").json()["items"]
        assert [i["id"] for i in items] == [iid] and items[0]["status"] == "completed"
        assert restarted.get(f"/api/investigations/{iid}/report").json()["verdict"] == "phishing"


def test_investigations_interrupted_by_a_restart_are_marked_failed(make_client):
    from app.database import SessionLocal
    from app.main import app
    from app.models import Investigation
    c = make_client("dave.restart")
    uid = c.get("/api/auth/me").json()["id"]
    with SessionLocal() as db:
        inv = Investigation(user_id=uid, raw_email="Subject: x\n\nhello", status="running")
        db.add(inv)
        db.commit()
        iid = inv.id
    with TestClient(app) as restarted:
        restarted.post("/api/auth/login", json={"username": "dave.restart", "password": PASSWORD})
        d = restarted.get(f"/api/investigations/{iid}").json()
    assert d["status"] == "failed" and "restarted" in d["error"]


# ---------------------------------------------------------------- migration of data that pre-dates accounts
def test_old_database_gains_owner_columns_without_losing_rows(tmp_path, monkeypatch):
    from app import database
    eng = create_engine(f"sqlite:///{tmp_path}/old.db")
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE investigations (id VARCHAR(36) PRIMARY KEY, subject TEXT)"))
        conn.execute(text("CREATE TABLE indicator_lookups (id INTEGER PRIMARY KEY, indicator VARCHAR(2048))"))
        conn.execute(text("INSERT INTO investigations VALUES ('old-1', 'Verify your account')"))
        conn.execute(text("INSERT INTO indicator_lookups VALUES (1, 'evil.example')"))
    monkeypatch.setattr(database, "engine", eng)
    database._add_owner_columns()
    database._add_owner_columns()                                        # running it again is harmless
    for table in ("investigations", "indicator_lookups"):
        assert "user_id" in {c["name"] for c in inspect(eng).get_columns(table)}
    with eng.connect() as conn:
        assert tuple(conn.execute(text("SELECT id, subject, user_id FROM investigations")).one()) == ("old-1", "Verify your account", None)
        assert tuple(conn.execute(text("SELECT indicator, user_id FROM indicator_lookups")).one()) == ("evil.example", None)


def test_pre_accounts_data_goes_to_the_designated_owner_only(make_client, monkeypatch):
    from app.config import get_settings
    from app.database import SessionLocal
    from app.models import IndicatorLookup, Investigation, Preference
    monkeypatch.setattr(get_settings(), "legacy_data_owner", "Heir")
    with SessionLocal() as db:
        inv = Investigation(raw_email="Subject: old\n\nhello", subject="Old report", status="completed", verdict="legitimate", risk_score=5.0, source="upload")
        db.add_all([inv, IndicatorLookup(indicator="old.example", kind="domain", risk_score=1, verdict="legitimate", result={}),
                    Preference(key="max_url_lookups", value=3)])
        db.commit()
        old_id = inv.id
    stranger = make_client("not.the.heir")
    assert stranger.get("/api/investigations").json()["total"] == 0
    heir = make_client("heir")
    items = heir.get("/api/investigations").json()["items"]
    assert [i["id"] for i in items] == [old_id] and items[0]["subject"] == "Old report"
    assert heir.get("/api/threat-intel/lookups").json()[0]["indicator"] == "old.example"
    assert heir.get("/api/settings/preferences").json()["max_url_lookups"] == 3
    assert stranger.get(f"/api/investigations/{old_id}").status_code == 404


# ---------------------------------------------------------------- shared-resource safeguards
def test_retraining_the_shared_model_is_off_by_default(client):
    assert client.post("/api/model/retrain").status_code == 403
    assert client.get("/api/settings").json()["retrain_enabled"] is False
