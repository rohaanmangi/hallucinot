from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    status: Literal[
        "queued", "running", "completed", "completed_with_warnings", "failed", "interrupted"
    ]
    analyzer_version: str | None
    tool_versions: dict[str, str]
    coverage: dict[str, object]
    warnings: list[str]
    error_summary: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
