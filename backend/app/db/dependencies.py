from collections.abc import Generator

from sqlalchemy.orm import Session
from fastapi import HTTPException

from app.db.session import get_session_factory


def get_db_session() -> Generator[Session, None, None]:
    """Provide a database session and always close it afterward."""
    try:
        session = get_session_factory()()
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(503, "Database access is not configured.") from exc

    try:
        yield session
    finally:
        session.close()
