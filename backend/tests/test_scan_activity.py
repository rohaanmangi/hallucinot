import asyncio
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from langgraph.checkpoint.memory import InMemorySaver

from app.scans.activity import (
    activity_thread_id,
    build_activity_graph,
    persist_scan_activity,
    read_scan_activity,
)
from app.scans.router import get_scan_activity


def test_scan_activity_is_persisted_ordered_cursorable_and_deduplicated():
    async def exercise():
        saver = InMemorySaver()
        graph = build_activity_graph(saver)
        scan_id, owner_id = uuid4(), uuid4()
        for key, stage, status in (
            ("scan:init", "scan_initialized", "completed"),
            ("python:start", "python_analysis", "running"),
        ):
            await persist_scan_activity(
                graph,
                saver,
                scan_id,
                owner_id,
                event_key=key,
                stage=stage,
                status=status,
                message=stage,
            )
        # A fresh graph object can extend persisted state without local writer memory.
        graph = build_activity_graph(saver)
        await persist_scan_activity(
            graph,
            saver,
            scan_id,
            owner_id,
            event_key="python:done",
            stage="python_analysis",
            status="completed",
            message="python_analysis",
        )
        await persist_scan_activity(
            graph,
            saver,
            scan_id,
            owner_id,
            event_key="python:done",
            stage="python_analysis",
            status="completed",
            message="duplicate must not be appended",
        )
        first = await read_scan_activity(saver, scan_id, owner_id, after=0, limit=2)
        second = await read_scan_activity(
            saver, scan_id, owner_id, after=first["next_cursor"], limit=2
        )
        assert [item["event_id"] for item in first["events"]] == [1, 2]
        assert first["has_more"] is True
        assert [item["event_id"] for item in second["events"]] == [3]
        assert second["has_more"] is False
        assert second["events"][0]["message"] == "python_analysis"

    asyncio.run(exercise())


def test_scan_activity_history_is_bounded_and_tracks_final_review_status():
    async def exercise():
        saver = InMemorySaver()
        graph = build_activity_graph(saver)
        scan_id, owner_id = uuid4(), uuid4()
        for index in range(105):
            await persist_scan_activity(
                graph,
                saver,
                scan_id,
                owner_id,
                event_key=f"event:{index}",
                stage="specialist",
                status="completed",
                message="Specialist completed.",
            )
        await persist_scan_activity(
            graph,
            saver,
            scan_id,
            owner_id,
            event_key="final",
            stage="final_status",
            status="partial",
            message="Review is partial.",
            review_status="incomplete",
        )
        result = await read_scan_activity(saver, scan_id, owner_id, limit=100)
        assert len(result["events"]) == 100
        assert result["events_truncated"] is True
        assert result["review_status"] == "partial"
        assert result["events"][0]["event_id"] == 7
        retained_checkpoints = saver.storage[activity_thread_id(scan_id)][""]
        assert len(retained_checkpoints) <= 3

    asyncio.run(exercise())


def test_activity_retrieval_checks_stored_identity_and_scan_owner():
    async def exercise():
        saver = InMemorySaver()
        graph = build_activity_graph(saver)
        scan_id, owner_id = uuid4(), uuid4()
        await persist_scan_activity(
            graph,
            saver,
            scan_id,
            owner_id,
            event_key="init",
            stage="scan_initialized",
            status="completed",
            message="Scan initialized.",
            review_status="running",
        )
        valid = await read_scan_activity(saver, scan_id, owner_id)
        other_user = await read_scan_activity(saver, scan_id, uuid4())
        other_scan = await read_scan_activity(saver, uuid4(), owner_id)
        assert len(valid["events"]) == 1
        assert other_user["events"] == []
        assert other_scan["events"] == []

        scan = SimpleNamespace(id=scan_id, owner_id=owner_id, status="running")

        class Session:
            async def scalar(self, _statement):
                return scan if request.state.auth_user.id == owner_id else None

            async def commit(self):
                return None

        request = SimpleNamespace(
            state=SimpleNamespace(auth_user=SimpleNamespace(id=owner_id)),
            app=SimpleNamespace(
                state=SimpleNamespace(agent_checkpointer=saver, scan_tasks={scan_id: object()})
            ),
        )
        response = await get_scan_activity(scan_id, request, Session(), after=0, limit=10)
        assert response["scan_id"] == scan_id
        assert response["scan_status"] == "running"
        assert response["review_status"] == "running"
        assert response["events"][0]["event_id"] == 1

        request.app.state.scan_tasks.clear()
        restarted = await get_scan_activity(scan_id, request, Session(), after=0, limit=10)
        assert restarted["scan_status"] == "interrupted"
        assert restarted["review_status"] == "partial"

        request.state.auth_user.id = uuid4()
        with pytest.raises(HTTPException) as error:
            await get_scan_activity(scan_id, request, Session(), after=0, limit=10)
        assert error.value.status_code == 404

    asyncio.run(exercise())


def test_empty_activity_after_cursor_returns_current_cursor_and_no_events():
    async def exercise():
        result = await read_scan_activity(InMemorySaver(), uuid4(), uuid4(), after=9, limit=10)
        assert result["events"] == []
        assert result["next_cursor"] == 9
        assert result["has_more"] is False

    asyncio.run(exercise())
