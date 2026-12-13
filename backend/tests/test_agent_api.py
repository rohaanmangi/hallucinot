from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import Request
from fastapi.testclient import TestClient
from langgraph.checkpoint.memory import InMemorySaver
from psycopg import OperationalError

from app.agent.router import get_chat_model
from app.auth.service import require_authenticated
from app.core.database import get_session
from app.db.models.finding import Finding
from app.db.models.scan import Scan
from app.main import app
from tests.test_agent_graph import FakeModel, make_categorized_finding, make_finding


@pytest.fixture(autouse=True)
def use_test_checkpointer(monkeypatch):
    checkpointer = InMemorySaver()

    @asynccontextmanager
    async def open_test_checkpointer(_settings):
        yield checkpointer

    monkeypatch.setattr("app.core.lifespan.open_checkpointer", open_test_checkpointer)
    return checkpointer


class MemorySession:
    def __init__(self, scan):
        self.scan = scan
        self.scans = {scan.id: scan}
        self.query_scan = None
        self.findings = [Finding(**make_finding(), scan_id=self.scan.id)]

    async def get(self, model, key):
        return self.scans.get(key) if model is Scan else None

    async def scalar(self, _statement):
        return self.query_scan or next(iter(self.scans.values()), None)

    async def scalars(self, _statement):
        return self.findings


def test_chat_api_returns_real_graph_activity_and_reuses_thread(use_test_checkpointer):
    scan = Scan(
        id=uuid4(),
        project_id=uuid4(),
        status="completed",
        coverage={"overall_status": "completed"},
        created_at=datetime.now(UTC),
    )
    memory = MemorySession(scan)
    memory.findings.extend(
        [
            Finding(
                **{
                    **make_categorized_finding("agent_safety", "agent.tool-permissions"),
                    "id": uuid4(),
                },
                scan_id=scan.id,
            ),
            Finding(
                **{
                    **make_categorized_finding("code_quality", "ruff.F401", "ruff"),
                    "id": uuid4(),
                },
                scan_id=scan.id,
            ),
        ]
    )

    async def session_override():
        yield memory

    app.dependency_overrides[get_session] = session_override
    model = FakeModel(["security_analysis", "ai_agent_risk", "quality_evaluation"])
    app.dependency_overrides[get_chat_model] = lambda: model
    try:
        with TestClient(app) as client:
            first = client.post(
                "/api/v1/agent/chat",
                json={"message": "Run a full security audit", "scan_id": str(scan.id)},
            )
            assert first.status_code == 200, first.text
            body = first.json()
            assert body["status"] == "completed", body
            assert body["scan_id"] == str(scan.id)
            assert body["routed_agents"] == [
                "security_analysis",
                "ai_agent_risk",
                "quality_evaluation",
            ]
            assert {result["agent"] for result in body["agent_results"]} == set(
                body["routed_agents"]
            )
            assert all(result["status"] == "completed" for result in body["agent_results"])
            assert isinstance(body["response"], str)
            assert all("analysis" in result for result in body["agent_results"])
            route_event = next(
                event for event in body["activity"] if event["name"] == "route_request"
            )
            assert "Selected:" in route_event["message"]
            assert {event["agent"] for event in body["activity"] if event["kind"] == "tool"} == {
                "security_analysis",
                "ai_agent_risk",
                "quality_evaluation",
            }
            assert body["finding_refs"][0]["rule_id"] == "python.dynamic-evaluation"
            allowed_ids = {str(finding.id) for finding in memory.findings}
            assert {item["id"] for item in body["finding_refs"]} <= allowed_ids
            analysis_ids = {
                observation["finding_id"]
                for agent_result in body["agent_results"]
                if agent_result["analysis"]
                for observation in agent_result["analysis"]["observations"]
            }
            assert analysis_ids <= {item["id"] for item in body["finding_refs"]}
            assert all(finding.scan_id == scan.id for finding in memory.findings)

            second = client.post(
                "/api/v1/agent/chat",
                json={
                    "message": "What should I fix first?",
                    "scan_id": str(scan.id),
                    "thread_id": body["thread_id"],
                },
            )
            assert second.status_code == 200, second.text
            assert second.json()["thread_id"] == body["thread_id"]
            latest_route_context = " ".join(str(item) for item in model.route_inputs[-1])
            assert "Run a full security audit" in latest_route_context
            assert "What should I fix first?" in latest_route_context
            assert use_test_checkpointer is not None
    finally:
        app.dependency_overrides.clear()


def test_chat_api_rejects_unfinished_scan():
    scan = Scan(id=uuid4(), project_id=uuid4(), status="running")

    async def session_override():
        yield MemorySession(scan)

    app.dependency_overrides[get_session] = session_override
    app.dependency_overrides[get_chat_model] = lambda: FakeModel(["security_analysis"])
    try:
        with TestClient(app) as client:
            response = client.post(
                "/api/v1/agent/chat",
                json={"message": "Explain findings", "scan_id": str(scan.id)},
            )
        assert response.status_code == 409
    finally:
        app.dependency_overrides.clear()


def test_chat_api_prevents_reusing_a_thread_for_another_scan(use_test_checkpointer):
    scan = Scan(id=uuid4(), project_id=uuid4(), status="completed")
    other_scan = Scan(id=uuid4(), project_id=uuid4(), status="completed")
    memory = MemorySession(scan)
    memory.scans[other_scan.id] = other_scan

    async def session_override():
        yield memory

    app.dependency_overrides[get_session] = session_override
    app.dependency_overrides[get_chat_model] = lambda: FakeModel(["security_analysis"])
    try:
        with TestClient(app) as client:
            first = client.post(
                "/api/v1/agent/chat",
                json={"message": "Explain this scan", "scan_id": str(scan.id)},
            )
            assert first.status_code == 200
            memory.query_scan = other_scan
            second = client.post(
                "/api/v1/agent/chat",
                json={
                    "message": "Use the earlier conversation",
                    "scan_id": str(other_scan.id),
                    "thread_id": first.json()["thread_id"],
                },
            )
            assert second.status_code == 409
    finally:
        app.dependency_overrides.clear()


def test_chat_api_prevents_reusing_a_thread_across_users(use_test_checkpointer):
    scan = Scan(id=uuid4(), project_id=uuid4(), status="completed")
    memory = MemorySession(scan)
    user = SimpleNamespace(id=uuid4(), full_name="User A", email="a@example.invalid")

    async def session_override():
        yield memory

    async def user_override(request: Request):
        request.state.auth_user = user
        return user

    app.dependency_overrides[get_session] = session_override
    app.dependency_overrides[require_authenticated] = user_override
    app.dependency_overrides[get_chat_model] = lambda: FakeModel(["security_analysis"])
    try:
        with TestClient(app) as client:
            first = client.post(
                "/api/v1/agent/chat",
                json={"message": "Explain this scan", "scan_id": str(scan.id)},
            )
            assert first.status_code == 200

            user.id = uuid4()
            second = client.post(
                "/api/v1/agent/chat",
                json={
                    "message": "Continue the earlier conversation",
                    "scan_id": str(scan.id),
                    "thread_id": first.json()["thread_id"],
                },
            )
        assert second.status_code == 409
        assert second.json()["error"]["message"] == (
            "This conversation cannot be used with the selected scan or account."
        )
    finally:
        app.dependency_overrides.clear()


def test_chat_api_rejects_existing_thread_without_scan_association():
    scan = Scan(id=uuid4(), project_id=uuid4(), status="completed")
    memory = MemorySession(scan)

    class UnassociatedCheckpoint:
        async def aget_tuple(self, _config):
            return SimpleNamespace(checkpoint={"channel_values": {}})

    async def session_override():
        yield memory

    app.dependency_overrides[get_session] = session_override
    app.dependency_overrides[get_chat_model] = lambda: FakeModel(["security_analysis"])
    try:
        with TestClient(app) as client:
            client.app.state.agent_checkpointer = UnassociatedCheckpoint()
            response = client.post(
                "/api/v1/agent/chat",
                json={"message": "Continue", "scan_id": str(scan.id), "thread_id": str(uuid4())},
            )
        assert response.status_code == 409
    finally:
        app.dependency_overrides.clear()


def test_chat_api_reports_checkpoint_read_failure_safely(caplog):
    scan = Scan(id=uuid4(), project_id=uuid4(), status="completed")
    memory = MemorySession(scan)

    class UnavailableCheckpoint:
        async def aget_tuple(self, _config):
            raise RuntimeError("synthetic database connection string")

    async def session_override():
        yield memory

    app.dependency_overrides[get_session] = session_override
    app.dependency_overrides[get_chat_model] = lambda: FakeModel(["security_analysis"])
    try:
        with TestClient(app) as client:
            client.app.state.agent_checkpointer = UnavailableCheckpoint()
            response = client.post(
                "/api/v1/agent/chat",
                json={"message": "Continue", "scan_id": str(scan.id), "thread_id": str(uuid4())},
            )
        assert response.status_code == 503
        assert response.json()["error"]["message"] == (
            "Conversation memory is temporarily unavailable. Please try again later."
        )
        assert "synthetic database connection string" not in response.text
        assert "synthetic database connection string" not in caplog.text
        assert "Agent checkpoint read failed" in caplog.text
        assert "RuntimeError" in caplog.text
    finally:
        app.dependency_overrides.clear()


def test_chat_api_reports_checkpoint_write_failure_safely(use_test_checkpointer):
    scan = Scan(id=uuid4(), project_id=uuid4(), status="completed")
    memory = MemorySession(scan)

    class FailingWriteCheckpoint(InMemorySaver):
        def put(self, *_args, **_kwargs):
            raise OperationalError("synthetic checkpoint connection failure")

    async def session_override():
        yield memory

    app.dependency_overrides[get_session] = session_override
    app.dependency_overrides[get_chat_model] = lambda: FakeModel(["security_analysis"])
    try:
        with TestClient(app) as client:
            client.app.state.agent_checkpointer = FailingWriteCheckpoint()
            response = client.post(
                "/api/v1/agent/chat",
                json={"message": "Explain findings", "scan_id": str(scan.id)},
            )
        assert response.status_code == 503
        assert response.json()["error"]["message"] == (
            "Conversation memory is temporarily unavailable. Please try again later."
        )
        assert "synthetic checkpoint connection failure" not in response.text
    finally:
        app.dependency_overrides.clear()


def test_chat_api_returns_clear_error_when_model_is_unconfigured():
    app.dependency_overrides[get_session] = lambda: None
    try:
        with TestClient(app) as client:
            client.app.state.settings = client.app.state.settings.model_copy(
                update={"llm_model": None, "llm_api_key": None}
            )
            response = client.post(
                "/api/v1/agent/chat",
                json={"message": "Run a full security audit", "scan_id": str(uuid4())},
            )
        assert response.status_code == 503
        assert "LLM_MODEL and LLM_API_KEY" in response.json()["error"]["message"]
    finally:
        app.dependency_overrides.clear()
