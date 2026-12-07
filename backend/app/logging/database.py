"""SQLAlchemy engine and session management for Module 4 Threat Logging.

Configures SQLite safely for concurrent FastAPI reads and BackgroundTasks writes:
- check_same_thread=False for worker thread compatibility
- WAL journal mode + busy_timeout for file-backed SQLite
- StaticPool for :memory: SQLite in isolated unit tests
"""

from pathlib import Path
from typing import Optional

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import settings
from app.logging.models import Base


def _is_in_memory_sqlite(url: str) -> bool:
    return url in ("sqlite://", "sqlite:///:memory:") or ":memory:" in url


def _ensure_sqlite_parent_dir(url: str) -> None:
    if not url.startswith("sqlite:///") or _is_in_memory_sqlite(url):
        return
    raw_path = url[len("sqlite:///") :]
    if raw_path:
        Path(raw_path).parent.mkdir(parents=True, exist_ok=True)


def create_db_engine(database_url: Optional[str] = None) -> Engine:
    """Creates a SQLAlchemy engine with safe SQLite concurrency defaults."""
    url = database_url or settings.database_url

    if url.startswith("sqlite"):
        if _is_in_memory_sqlite(url):
            return create_engine(
                url,
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
            )

        _ensure_sqlite_parent_dir(url)
        engine = create_engine(
            url,
            connect_args={"check_same_thread": False, "timeout": 15.0},
        )

        @event.listens_for(engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA busy_timeout=5000;")
            cursor.close()

        return engine

    return create_engine(url)


def init_db(engine: Engine) -> None:
    """Creates database tables if they do not exist yet."""
    Base.metadata.create_all(bind=engine)


def get_session_factory(engine: Engine) -> sessionmaker:
    """Returns a configured sessionmaker bound to engine."""
    return sessionmaker(
        bind=engine,
        autoflush=False,
        autocommit=False,
        expire_on_commit=False,
    )
