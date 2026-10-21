"""Database engine, session factory and schema initialisation (through Alembic)."""
from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings


class Base(DeclarativeBase):
    pass


def _make_engine(url: str) -> Engine:
    kwargs: dict = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
        # Enough pooled connections for concurrent requests: opening a new SQLite
        # connection per request under load is what made the API slow down.
        kwargs["pool_size"] = 20
        kwargs["max_overflow"] = 20
    eng = create_engine(url, **kwargs)
    if url.startswith("sqlite"):

        @event.listens_for(eng, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA synchronous=NORMAL")  # safe with WAL, much faster commits
            cur.close()

        # WAL is a property of the database file: set it once, not on every connection
        # (switching the journal mode takes a lock, which serialised concurrent requests).
        with eng.connect() as conn:
            conn.exec_driver_sql("PRAGMA journal_mode=WAL")

    return eng


engine: Engine = _make_engine(get_settings().resolved_database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

# SQLite releases Python's GIL on every row it steps over. With many request threads
# reading at once, each row then waits for the GIL ("convoy effect") and throughput
# collapsed from ~480 to ~3 queries/s in the load test. SQLite runs one query at a time
# anyway, so API requests take turns (background scans do not use this lock).
_request_lock = threading.Lock() if engine.dialect.name == "sqlite" else None


@contextmanager
def locked_session() -> Iterator[Session]:
    """A session that takes the request lock only while it is open. Use it for short
    database steps inside long requests (e.g. AI reports) instead of `get_db`."""
    if _request_lock is not None:
        _request_lock.acquire()
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        if _request_lock is not None:
            _request_lock.release()  # threading.Lock may be released from another thread


def get_db() -> Iterator[Session]:
    """FastAPI dependency: one session per request."""
    with locked_session() as db:
        yield db


def run_migrations(url: str | None = None) -> None:
    """Bring the schema to the latest Alembic revision."""
    from alembic import command
    from alembic.config import Config

    backend_dir = Path(__file__).resolve().parent.parent
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", url or get_settings().resolved_database_url)
    command.upgrade(cfg, "head")
