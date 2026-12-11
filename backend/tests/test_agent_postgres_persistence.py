import asyncio
import os
from contextlib import suppress
from uuid import uuid4

import pytest
from langchain_core.messages import HumanMessage
from pydantic import SecretStr
from sqlalchemy.engine import make_url

from app.agent.checkpointer import open_checkpointer
from app.agent.graph import build_chat_graph
from app.core.config import Settings, get_settings
from tests.test_agent_graph import FakeModel, make_finding

TEST_DATABASE_URL = os.environ.get("HALLUCINOT_TEST_DATABASE_URL")


@pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="Set HALLUCINOT_TEST_DATABASE_URL to a disposable PostgreSQL database.",
)
def test_conversation_survives_checkpointer_reopen_and_isolated_by_thread():
    if hasattr(asyncio, "WindowsSelectorEventLoopPolicy"):
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(_verify_persistent_conversation())


async def _verify_persistent_conversation():
    assert TEST_DATABASE_URL is not None
    test_url = make_url(TEST_DATABASE_URL)
    application_url = make_url(get_settings().database_url.get_secret_value())
    if test_url.database == application_url.database:
        pytest.fail(
            "HALLUCINOT_TEST_DATABASE_URL must name a disposable database, not the app database."
        )

    settings = Settings(database_url=SecretStr(TEST_DATABASE_URL))
    thread_id, other_thread_id, scan_id = str(uuid4()), str(uuid4()), str(uuid4())
    model = FakeModel(["security_analysis"])

    async def send(checkpointer, thread, message):
        graph = build_chat_graph(model, [make_finding()], {}, checkpointer)
        return await asyncio.to_thread(
            graph.invoke,
            {"messages": [HumanMessage(content=message)], "scan_id": scan_id},
            {"configurable": {"thread_id": thread}},
        )

    try:
        async with open_checkpointer(settings) as checkpointer:
            first = await send(checkpointer, thread_id, "first persistent turn")
            assert first["status"] == "completed"

        async with open_checkpointer(settings) as checkpointer:
            followup = await send(checkpointer, thread_id, "persistent follow-up")
            assert followup["status"] == "completed"
            saved = await checkpointer.aget_tuple({"configurable": {"thread_id": thread_id}})
            assert saved is not None
            assert saved.checkpoint["channel_values"]["scan_id"] == scan_id
            messages = saved.checkpoint["channel_values"]["messages"]
            contents = [getattr(message, "content", "") for message in messages]
            assert "first persistent turn" in contents
            assert "persistent follow-up" in contents

            await send(checkpointer, other_thread_id, "other thread only")
            other = await checkpointer.aget_tuple({"configurable": {"thread_id": other_thread_id}})
            assert other is not None
            other_contents = [
                getattr(message, "content", "")
                for message in other.checkpoint["channel_values"]["messages"]
            ]
            assert "other thread only" in other_contents
            assert "first persistent turn" not in other_contents
            assert "persistent follow-up" not in other_contents
    finally:
        with suppress(Exception):
            async with open_checkpointer(settings) as checkpointer:
                await checkpointer.adelete_thread(thread_id)
                await checkpointer.adelete_thread(other_thread_id)
