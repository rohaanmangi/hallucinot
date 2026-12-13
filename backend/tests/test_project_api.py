from datetime import UTC, datetime
from uuid import UUID, uuid4

from fastapi.testclient import TestClient

from app.core.database import get_session
from app.db.models.project import Project
from app.db.models.scan import Scan
from app.main import app

TEST_OWNER_ID = UUID("00000000-0000-0000-0000-000000000001")


class MemorySession:
    def __init__(self, project: Project, active_scan=None) -> None:
        self.project = project
        self.active_scan = active_scan
        self.added = None

    async def get(self, model, key):
        if model is Project and key == self.project.id:
            return self.project
        return None

    async def scalar(self, statement):
        if statement.column_descriptions[0]["entity"] is Project:
            return self.project if self.project.owner_id == TEST_OWNER_ID else None
        return self.active_scan

    def add(self, value) -> None:
        self.added = value

    async def commit(self) -> None:
        now = datetime.now(UTC)
        if isinstance(self.added, Scan):
            self.added.id = uuid4()
            self.added.created_at = now

    async def refresh(self, value) -> None:
        return None

    async def rollback(self) -> None:
        return None


def make_project(storage_key: str | None) -> Project:
    now = datetime.now(UTC)
    return Project(
        id=uuid4(),
        owner_id=TEST_OWNER_ID,
        name="Test project",
        source_type="zip",
        source_reference="test.zip",
        source_revision=None,
        source_fingerprint="a" * 64,
        storage_key=storage_key,
        language="python",
        detected_frameworks=[],
        created_at=now,
        updated_at=now,
    )


def request_scan(project: Project, tmp_path, monkeypatch, active_scan=None):
    monkeypatch.setattr("app.projects.router.enqueue_scan", lambda *_args: None)
    storage_root = tmp_path / "storage"
    if project.storage_key:
        (storage_root / project.storage_key).mkdir(parents=True, exist_ok=True)
    memory = MemorySession(project, active_scan)

    async def session_override():
        yield memory

    app.dependency_overrides[get_session] = session_override
    try:
        with TestClient(app) as client:
            client.app.state.settings = client.app.state.settings.model_copy(
                update={"project_storage_root": storage_root}
            )
            if active_scan is not None:
                client.app.state.scan_tasks[active_scan.id] = None
            response = client.post(f"/api/v1/projects/{project.id}/scans")
    finally:
        app.dependency_overrides.pop(get_session, None)
    return response, memory


def test_scan_request_persists_transparent_queued_state(tmp_path, monkeypatch) -> None:
    project = make_project(str(uuid4()))
    response, memory = request_scan(project, tmp_path, monkeypatch)

    assert response.status_code == 202
    assert response.json()["status"] == "queued"
    coverage = response.json()["coverage"]
    assert coverage["analysis_engine"] == "starting"
    assert coverage["detail_available"] is False
    assert coverage["overall_status"] == "unknown"
    assert coverage["categories"]["security"]["status"] == "unknown"
    assert response.json()["warnings"] == []
    assert memory.added is not None


def test_scan_request_rejects_missing_source_and_duplicate_active_scan(
    tmp_path, monkeypatch
) -> None:
    project_without_source = make_project(None)
    response, _ = request_scan(project_without_source, tmp_path, monkeypatch)
    assert response.status_code == 409
    assert "source is no longer available" in response.json()["error"]["message"]

    project = make_project(str(uuid4()))
    active_scan = Scan(id=uuid4(), project_id=project.id, owner_id=TEST_OWNER_ID, status="running")
    monkeypatch.setattr("app.projects.router.enqueue_scan", lambda *_args: None)
    response, _ = request_scan(project, tmp_path, monkeypatch, active_scan=active_scan)
    assert response.status_code == 409
    assert "already has a scan" in response.json()["error"]["message"]
