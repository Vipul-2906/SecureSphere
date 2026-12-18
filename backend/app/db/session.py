import os
from functools import lru_cache
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker


def get_database_url() -> str:
    """Read the database URL without connecting to PostgreSQL."""
    path = os.environ.get("SECURESPHERE_DATABASE_URL_FILE")
    if path:
        database_url = Path(path).read_text(encoding="utf-8").strip()
    else:
        database_url = os.environ.get("SECURESPHERE_DATABASE_URL", "").strip()

    if not database_url:
        raise RuntimeError(
            "SECURESPHERE_DATABASE_URL must be configured "
            "before accessing the database."
        )

    return database_url


@lru_cache(maxsize=4)
def _get_engine(database_url: str) -> Engine:
    """Create and cache an engine for the supplied database URL."""
    return create_engine(
        database_url,
        pool_pre_ping=True,
        connect_args={"connect_timeout": 5},
    )


@lru_cache(maxsize=4)
def _get_session_factory(database_url: str) -> sessionmaker[Session]:
    """Create and cache a session factory."""
    return sessionmaker(
        bind=_get_engine(database_url),
        class_=Session,
        autoflush=False,
        expire_on_commit=False,
    )


def get_engine() -> Engine:
    """Get the lazily initialized database engine."""
    return _get_engine(get_database_url())


def get_session_factory() -> sessionmaker[Session]:
    """Get the lazily initialized session factory."""
    return _get_session_factory(get_database_url())
