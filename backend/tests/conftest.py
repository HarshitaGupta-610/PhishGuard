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


@pytest.fixture(scope="session")
def client():
    from app.main import app
    with TestClient(app) as c:
        yield c


def sample(name: str) -> str:
    f = next(SAMPLES.glob(f"{name}*"))
    return f.read_text(encoding="utf-8", errors="replace")
