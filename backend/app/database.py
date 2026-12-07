"""SQLAlchemy engine/session. SQLite by default; set DATABASE_URL for PostgreSQL."""
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import get_settings

settings = get_settings()
_is_sqlite = settings.database_url.startswith("sqlite")

engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False, "timeout": 30} if _is_sqlite else {},
    pool_pre_ping=True,
)

if _is_sqlite:
    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _):  # WAL lets the SSE reader and the agent writer coexist
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.close()

SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


_OWNED_TABLES = ("investigations", "indicator_lookups")


def _add_owner_columns() -> None:
    """Databases created before accounts existed have no user_id column. Add it in place: every existing row is kept
    (owner NULL) and is handed to the first account that registers (see auth.claim_legacy_data)."""
    insp = inspect(engine)
    with engine.begin() as conn:
        for table in _OWNED_TABLES:
            if "user_id" not in {c["name"] for c in insp.get_columns(table)}:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN user_id VARCHAR(36) REFERENCES users (id) ON DELETE CASCADE"))
                conn.execute(text(f"CREATE INDEX IF NOT EXISTS ix_{table}_user_id ON {table} (user_id)"))


def init_db() -> None:
    from . import models  # noqa: F401  (register tables)
    Base.metadata.create_all(bind=engine)  # creates new tables (users, sessions, ...) and leaves existing ones untouched
    _add_owner_columns()
