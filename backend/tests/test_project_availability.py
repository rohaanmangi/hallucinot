from datetime import UTC, datetime
from uuid import UUID, uuid4

from app.core.config import Settings
from app.db.models.project import Project
from app.projects.router import _project_out


def test_project_source_availability_reflects_the_current_directory(tmp_path):
    project_id = uuid4()
    project = Project(
        id=project_id,
        owner_id=UUID("00000000-0000-0000-0000-000000000001"),
        name="Demo",
        source_type="github",
        source_reference="https://github.com/example/demo",
        source_revision=None,
        source_fingerprint="a" * 64,
        storage_key=str(project_id),
        language="python",
        detected_frameworks=[],
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
    )
    settings = Settings.model_construct(project_storage_root=tmp_path)

    assert _project_out(project, settings).source_available is False
    (tmp_path / str(project_id)).mkdir()
    assert _project_out(project, settings).source_available is True
