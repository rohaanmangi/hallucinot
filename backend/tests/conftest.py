from contextlib import asynccontextmanager
from types import SimpleNamespace
from uuid import UUID

import pytest
from fastapi import Request
from langgraph.checkpoint.memory import InMemorySaver

from app.auth.service import require_authenticated
from app.main import app


@pytest.fixture(autouse=True)
def mock_postgres_checkpointer_for_api_tests(monkeypatch):
    checkpointer = InMemorySaver()

    @asynccontextmanager
    async def open_test_checkpointer(_settings):
        yield checkpointer

    monkeypatch.setattr("app.core.lifespan.open_checkpointer", open_test_checkpointer)

    async def test_user(request: Request):
        request.state.auth_user = SimpleNamespace(
            id=UUID("00000000-0000-0000-0000-000000000001"),
            full_name="Test User",
            email="test@example.invalid",
        )
        return request.state.auth_user

    app.dependency_overrides[require_authenticated] = test_user
    yield
    app.dependency_overrides.pop(require_authenticated, None)
