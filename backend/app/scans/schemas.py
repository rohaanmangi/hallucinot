from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.agent.schemas import AgentChatResponse
from app.analysis.coverage import CATEGORY_IDS, _summary_status

CoverageStatus = Literal["completed", "partial", "failed", "skipped", "not_applicable", "unknown"]
CheckStatus = Literal["completed", "skipped", "failed", "not_applicable"]


class CoverageCheckOut(BaseModel):
    id: str
    name: str
    categories: list[str]
    status: CheckStatus
    explanation: str


class CategoryCoverageOut(BaseModel):
    status: CoverageStatus
    findings: int | None = None
    checks: list[str] = Field(default_factory=list)


class CoverageOut(BaseModel):
    model_config = ConfigDict(extra="allow")

    schema_version: int | None = None
    detail_available: bool = False
    overall_status: CoverageStatus = "unknown"
    categories: dict[str, CategoryCoverageOut]
    checks: list[CoverageCheckOut] = Field(default_factory=list)
    files: dict[str, int] | None = None
    dependencies_audited: int | None = None
    tools: dict[str, str] | None = None
    limitations: list[str] = Field(default_factory=list)


def coverage_response(value: object) -> CoverageOut:
    if isinstance(value, CoverageOut):
        return value
    raw = value if isinstance(value, dict) else {}
    if raw.get("schema_version") == 1 and raw.get("detail_available") is True:
        try:
            detailed = CoverageOut.model_validate(
                {
                    key: raw[key]
                    for key in (
                        "schema_version",
                        "detail_available",
                        "overall_status",
                        "categories",
                        "checks",
                        "files",
                        "dependencies_audited",
                        "tools",
                        "limitations",
                    )
                    if key in raw
                }
            )
            category_summaries = {}
            for category in CATEGORY_IDS:
                relevant = [check for check in detailed.checks if category in check.categories]
                prior = detailed.categories.get(category)
                category_summaries[category] = CategoryCoverageOut(
                    status=_summary_status([check.status for check in relevant])
                    if relevant
                    else "unknown",
                    findings=prior.findings if prior else None,
                    checks=[check.id for check in relevant],
                )
            detailed.categories = category_summaries
            detailed.overall_status = (
                _summary_status([check.status for check in detailed.checks])
                if detailed.checks
                else "unknown"
            )
            return detailed
        except ValidationError:
            # Malformed persisted coverage must fail closed instead of implying success or
            # making the scan detail and report endpoints unavailable.
            raw = {}

    old_categories = raw.get("categories", {})
    old_categories = old_categories if isinstance(old_categories, dict) else {}
    categories = {
        category: {
            "status": "unknown",
            "findings": (
                summary.get("findings")
                if isinstance(summary, dict)
                and isinstance(summary.get("findings"), int)
                and summary.get("findings") >= 0
                else None
            ),
            "checks": [],
        }
        for category, summary in old_categories.items()
    }
    for category in (
        "code_quality",
        "security",
        "prompt_injection",
        "agent_safety",
        "evaluation_testing",
    ):
        categories.setdefault(category, {"status": "unknown", "checks": []})
    safe_legacy = {
        "schema_version": None,
        "detail_available": False,
        "overall_status": "unknown",
        "categories": categories,
        "checks": [],
        "files": (
            {key: item for key, item in raw["files"].items() if isinstance(item, int) and item >= 0}
            if isinstance(raw.get("files"), dict)
            else None
        ),
        "dependencies_audited": (
            raw.get("dependencies_audited")
            if isinstance(raw.get("dependencies_audited"), int)
            and raw.get("dependencies_audited") >= 0
            else None
        ),
        "tools": (
            {key: item for key, item in raw["tools"].items() if isinstance(item, str)}
            if isinstance(raw.get("tools"), dict)
            else None
        ),
        "limitations": [],
    }
    if isinstance(raw.get("analysis_engine"), str):
        safe_legacy["analysis_engine"] = raw["analysis_engine"]
    return CoverageOut.model_validate(safe_legacy)


class ScanOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    project_id: UUID
    status: Literal[
        "queued", "running", "completed", "completed_with_warnings", "failed", "interrupted"
    ]
    analyzer_version: str | None
    tool_versions: dict[str, str]
    coverage: CoverageOut
    warnings: list[str]
    error_summary: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    agent_review: AgentChatResponse | None = None

    @field_validator("coverage", mode="before")
    @classmethod
    def normalize_coverage(cls, value: object) -> CoverageOut:
        return coverage_response(value)


class ScanActivityEventOut(BaseModel):
    event_id: int
    event_key: str
    stage: str
    status: Literal["pending", "running", "completed", "failed", "skipped", "partial"]
    message: str
    occurred_at: datetime
    specialist: str | None = None
    finding_count: int | None = None
    review_status: str | None = None
    error_summary: str | None = None


class ScanActivityOut(BaseModel):
    scan_id: UUID
    scan_status: str
    review_status: str | None = None
    events: list[ScanActivityEventOut]
    next_cursor: int = Field(ge=0)
    has_more: bool
    events_truncated: bool = False
