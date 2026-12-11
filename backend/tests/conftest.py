from contextlib import asynccontextmanager

import pytest
from langgraph.checkpoint.memory import InMemorySaver


@pytest.fixture(autouse=True)
def mock_postgres_checkpointer_for_api_tests(monkeypatch):
    checkpointer = InMemorySaver()

    @asynccontextmanager
    async def open_test_checkpointer(_settings):
        yield checkpointer

    monkeypatch.setattr("app.core.lifespan.open_checkpointer", open_test_checkpointer)
