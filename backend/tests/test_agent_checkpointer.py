from contextlib import asynccontextmanager

import pytest
from fastapi import FastAPI
from langgraph.checkpoint.postgres.aio import AsyncPostgresSaver
from pydantic import SecretStr

from app.agent.checkpointer import open_checkpointer, postgres_conninfo
from app.core.config import Settings
from app.core.lifespan import lifespan


def test_postgres_conninfo_uses_psycopg_scheme_without_logging_credentials():
    settings = Settings(
        database_url=SecretStr("postgresql+psycopg://tester:synthetic-pass@localhost:5433/test_db")
    )

    assert postgres_conninfo(settings) == (
        "postgresql://tester:synthetic-pass@localhost:5433/test_db"
    )


@pytest.mark.asyncio
async def test_checkpointer_setup_runs_once_and_connection_closes(monkeypatch):
    events = []

    class FakeSaver:
        async def setup(self):
            events.append("setup")

    @asynccontextmanager
    async def fake_from_conn_string(_conn_string, *, serde):
        assert serde is not None
        events.append("open")
        yield FakeSaver()
        events.append("close")

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", staticmethod(fake_from_conn_string))
    settings = Settings(database_url=SecretStr("postgresql://tester:synthetic-pass@localhost/test"))

    async with open_checkpointer(settings) as saver:
        assert isinstance(saver, FakeSaver)
        assert events == ["open", "setup"]

    assert events == ["open", "setup", "close"]


@pytest.mark.asyncio
async def test_checkpointer_setup_failure_is_clear_and_does_not_expose_connection_string(
    monkeypatch,
):
    events = []

    class FailingSaver:
        async def setup(self):
            raise RuntimeError("synthetic-pass was rejected")

    @asynccontextmanager
    async def fake_from_conn_string(_conn_string, *, serde):
        del serde
        yield FailingSaver()
        events.append("close")

    monkeypatch.setattr(AsyncPostgresSaver, "from_conn_string", staticmethod(fake_from_conn_string))
    settings = Settings(database_url=SecretStr("postgresql://tester:synthetic-pass@localhost/test"))

    with pytest.raises(
        RuntimeError, match="Could not initialize PostgreSQL conversation memory"
    ) as error:
        async with open_checkpointer(settings):
            pytest.fail("failed checkpointer should not enter application lifespan")

    assert "synthetic-pass" not in str(error.value)
    assert events == ["close"]


@pytest.mark.asyncio
async def test_application_startup_fails_clearly_when_checkpoint_setup_fails(monkeypatch):
    settings = Settings(database_url=SecretStr("postgresql://tester:synthetic-pass@localhost/test"))
    engine = object()
    closed = []

    @asynccontextmanager
    async def failing_checkpointer(_settings):
        raise RuntimeError("Could not initialize PostgreSQL conversation memory.")
        yield  # pragma: no cover - make this an async context manager

    async def close_engine(_engine):
        closed.append(True)

    monkeypatch.setattr("app.core.lifespan.get_settings", lambda: settings)
    monkeypatch.setattr("app.core.lifespan.create_engine", lambda _settings: engine)
    monkeypatch.setattr("app.core.lifespan.create_session_factory", lambda _engine: object())
    monkeypatch.setattr("app.core.lifespan.close_engine", close_engine)
    monkeypatch.setattr("app.core.lifespan.open_checkpointer", failing_checkpointer)
    app = FastAPI()

    with pytest.raises(RuntimeError, match="Could not initialize PostgreSQL conversation memory"):
        async with lifespan(app):
            pytest.fail("startup must not continue without persistent memory")

    assert closed == [True]
