import os
import tempfile
from pathlib import Path

# Must be set BEFORE the app is imported: isolated DB, no pacing, no external keys.
_tmp = tempfile.mkdtemp(prefix="pg_tests_")
os.environ.update(DATABASE_URL=f"sqlite:///{_tmp}/test.db", AGENT_STEP_DELAY="0", SEED_ON_STARTUP="false", SERVE_FRONTEND="false",
                  VIRUSTOTAL_API_KEY="", URLHAUS_API_KEY="", GEMINI_API_KEY="")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.config import BASE_DIR  # noqa: E402
from app.database import init_db  # noqa: E402

SAMPLES = BASE_DIR / "data" / "samples"


@pytest.fixture(scope="session", autouse=True)
def _db():
    init_db()


PASSWORD = "correct horse battery"


def sign_up(c, username, password=PASSWORD):
    r = c.post("/api/auth/register", json={"username": username, "password": password})
    assert r.status_code == 201, r.text
    return c


@pytest.fixture(scope="session")
def client():
    """A browser that is signed in as the user 'tester'. Most API tests use this one."""
    from app.main import app
    with TestClient(app) as c:
        sign_up(c, "tester")
        yield c


@pytest.fixture()
def make_client():
    """Factory for extra, separate browsers (own cookie jar). Pass a username to register and sign in as that user."""
    from app.main import app
    made = []

    def make(username=None):
        c = TestClient(app)
        made.append(c)
        return sign_up(c, username) if username else c

    yield make
    for c in made:
        c.close()


def sample(name: str) -> str:
    f = next(SAMPLES.glob(f"{name}*"))
    return f.read_text(encoding="utf-8", errors="replace")
