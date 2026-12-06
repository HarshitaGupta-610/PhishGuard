import base64

from app.config import Settings, get_settings


def test_database_url_normalised_for_hosting_platforms():
    assert Settings(database_url="postgres://u:p@h:5432/d").database_url == "postgresql+psycopg2://u:p@h:5432/d"
    assert Settings(database_url="postgresql://u:p@h/d").database_url == "postgresql+psycopg2://u:p@h/d"
    assert Settings(database_url="sqlite:///x.db").database_url == "sqlite:///x.db"


def test_basic_auth_protects_everything_but_health(client, monkeypatch):
    cfg = get_settings()
    monkeypatch.setattr(cfg, "basic_auth_user", "admin")
    monkeypatch.setattr(cfg, "basic_auth_password", "s3cret")
    assert client.get("/api/health").status_code == 200
    r = client.get("/api/dashboard/stats")
    assert r.status_code == 401 and "Basic" in r.headers["www-authenticate"]
    bad = base64.b64encode(b"admin:wrong").decode()
    assert client.get("/api/dashboard/stats", headers={"Authorization": f"Basic {bad}"}).status_code == 401
    good = base64.b64encode(b"admin:s3cret").decode()
    assert client.get("/api/dashboard/stats", headers={"Authorization": f"Basic {good}"}).status_code == 200
    assert client.post("/api/investigations", json={"raw_email": "x"}).status_code == 401


def test_auth_disabled_by_default(client):
    assert client.get("/api/dashboard/stats").status_code == 200
