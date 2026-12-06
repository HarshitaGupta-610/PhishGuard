"""Application configuration. All secrets come from environment variables / .env."""
from functools import lru_cache
from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parent.parent  # backend/


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    # --- external integrations (all optional) ---
    virustotal_api_key: str = ""
    urlhaus_api_key: str = ""          # abuse.ch Auth-Key (free) - required by the URLhaus API
    gemini_api_key: str = ""
    gemini_model: str = "gemini-2.5-flash"

    # --- app ---
    database_url: str = f"sqlite:///{BASE_DIR / 'phishguard.db'}"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    max_upload_mb: int = 5
    agent_step_delay: float = 0.35     # cosmetic pacing so the live trace is readable (seconds)
    intel_cache_hours: int = 24
    http_timeout: float = 10.0
    seed_on_startup: bool = True
    serve_frontend: bool = True        # serve frontend/dist from FastAPI if it has been built
    basic_auth_user: str = ""          # set BOTH to password-protect the whole site (recommended for any public deploy)
    basic_auth_password: str = ""

    @field_validator("database_url")
    @classmethod
    def _normalise_db_url(cls, v: str) -> str:
        # Render/Heroku hand out postgres:// or postgresql:// URLs; SQLAlchemy needs an explicit driver.
        if v.startswith("postgres://"):
            v = "postgresql://" + v[len("postgres://"):]
        if v.startswith("postgresql://"):
            v = "postgresql+psycopg2://" + v[len("postgresql://"):]
        return v

    @property
    def cors_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
