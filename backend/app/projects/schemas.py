from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    name: str
    source_type: Literal["zip", "github"]
    source_reference: str
    source_revision: str | None
    language: Literal["python"]
    detected_frameworks: list[str]
    source_available: bool
    created_at: datetime
    updated_at: datetime


class ProjectPage(BaseModel):
    items: list[ProjectOut]
    next_cursor: str | None


class GitHubImport(BaseModel):
    url: str = Field(min_length=1, max_length=500)
    name: str | None = Field(default=None, min_length=1, max_length=120)
