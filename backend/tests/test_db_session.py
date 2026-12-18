import pytest

from app.db import dependencies, session as db_session


def test_database_url_requires_configuration(monkeypatch):
    monkeypatch.delenv("SECURESPHERE_DATABASE_URL", raising=False)

    with pytest.raises(RuntimeError, match="SECURESPHERE_DATABASE_URL"):
        db_session.get_database_url()


def test_engine_is_created_lazily_and_cached(monkeypatch):
    calls = []

    class FakeEngine:
        pass

    def fake_create_engine(url, **kwargs):
        calls.append((url, kwargs))
        return FakeEngine()

    db_session._get_engine.cache_clear()
    monkeypatch.setattr(db_session, "create_engine", fake_create_engine)
    monkeypatch.setenv(
        "SECURESPHERE_DATABASE_URL",
        "postgresql+psycopg://test:test@localhost/testdb",
    )

    try:
        first = db_session.get_engine()
        second = db_session.get_engine()

        assert first is second
        assert len(calls) == 1
        assert calls[0][1]["pool_pre_ping"] is True
        assert calls[0][1]["connect_args"]["connect_timeout"] == 5
    finally:
        db_session._get_engine.cache_clear()


def test_database_session_is_always_closed(monkeypatch):
    class FakeSession:
        closed = False

        def close(self):
            self.closed = True

    fake_session = FakeSession()

    monkeypatch.setattr(
        dependencies,
        "get_session_factory",
        lambda: lambda: fake_session,
    )

    generator = dependencies.get_db_session()

    assert next(generator) is fake_session
    assert fake_session.closed is False

    with pytest.raises(StopIteration):
        next(generator)

    assert fake_session.closed is True
