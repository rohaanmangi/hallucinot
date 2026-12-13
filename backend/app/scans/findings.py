from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis.redaction import redact_sensitive_text
from app.auth.service import require_authenticated
from app.core.database import get_session
from app.db.models.finding import Finding
from app.db.models.scan import Scan
from app.scans.presentation import finding_presentation

router = APIRouter(
    prefix="/api/v1/scans", tags=["findings"], dependencies=[Depends(require_authenticated)]
)
SessionDep = Annotated[AsyncSession, Depends(get_session)]
FindingCategory = Literal[
    "security",
    "prompt_injection",
    "agent_safety",
    "ai_agent_safety",
    "code_quality",
    "evaluation_testing",
]
FindingSeverity = Literal["critical", "high", "medium", "low", "info"]
SEVERITIES = ("critical", "high", "medium", "low", "info")


def _filtered_statement(
    scan_id: UUID,
    category: FindingCategory | None,
    severity: FindingSeverity | None,
    search: str | None = None,
):
    statement = select(Finding).where(Finding.scan_id == scan_id)
    if category == "ai_agent_safety":
        statement = statement.where(Finding.category.in_(("prompt_injection", "agent_safety")))
    elif category:
        statement = statement.where(Finding.category == category)
    if severity:
        statement = statement.where(Finding.severity == severity)
    if search:
        escaped_search = (
            search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        )
        pattern = f"%{escaped_search}%"
        statement = statement.where(
            Finding.title.ilike(pattern, escape="\\")
            | Finding.rule_id.ilike(pattern, escape="\\")
            | Finding.description.ilike(pattern, escape="\\")
            | Finding.file_path.ilike(pattern, escape="\\")
        )
    return statement


def finding_out(finding: Finding) -> dict[str, object]:
    plain = finding_presentation(finding)
    return {
        "id": finding.id,
        "scan_id": finding.scan_id,
        "category": finding.category,
        "rule_id": redact_sensitive_text(finding.rule_id),
        "title": redact_sensitive_text(finding.title),
        "severity": finding.severity,
        "confidence": finding.confidence,
        "classification": finding.classification,
        "description": redact_sensitive_text(finding.description),
        "remediation": redact_sensitive_text(finding.remediation),
        "file_path": redact_sensitive_text(finding.file_path) if finding.file_path else None,
        "start_line": finding.start_line,
        "end_line": finding.end_line,
        "evidence": redact_sensitive_text(finding.evidence) if finding.evidence else None,
        "source_tool": redact_sensitive_text(finding.source_tool),
        "plain_title": redact_sensitive_text(plain["title"]),
        "plain_what": redact_sensitive_text(plain["what"]),
        "plain_why": redact_sensitive_text(plain["why"]),
        "plain_action": redact_sensitive_text(plain["action"]),
    }


@router.get("/{scan_id}/findings")
async def list_findings(
    scan_id: UUID,
    request: Request,
    session: SessionDep,
    category: FindingCategory | None = None,
    severity: FindingSeverity | None = None,
    classification: str | None = None,
    search: Annotated[str | None, Query(max_length=120)] = None,
    sort: Literal["priority", "location", "title"] = "priority",
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[dict[str, object]]:
    if (
        await session.scalar(
            select(Scan.id).where(Scan.id == scan_id, Scan.owner_id == request.state.auth_user.id)
        )
        is None
    ):
        raise HTTPException(status_code=404, detail="Scan was not found.")
    statement = _filtered_statement(scan_id, category, severity, search)
    if classification:
        statement = statement.where(Finding.classification == classification)
    ordering = {
        "priority": (
            case(
                {severity_name: index for index, severity_name in enumerate(SEVERITIES)},
                value=Finding.severity,
                else_=len(SEVERITIES),
            ),
            Finding.file_path,
            Finding.id,
        ),
        "location": (Finding.file_path, Finding.start_line, Finding.id),
        "title": (func.lower(Finding.title), Finding.id),
    }[sort]
    findings = await session.scalars(statement.order_by(*ordering).offset(offset).limit(limit))
    return [finding_out(finding) for finding in findings]


@router.get("/{scan_id}/findings/summary")
async def findings_summary(
    scan_id: UUID,
    request: Request,
    session: SessionDep,
    category: FindingCategory | None = None,
    severity: FindingSeverity | None = None,
    search: Annotated[str | None, Query(max_length=120)] = None,
) -> dict[str, object]:
    if (
        await session.scalar(
            select(Scan.id).where(Scan.id == scan_id, Scan.owner_id == request.state.auth_user.id)
        )
        is None
    ):
        raise HTTPException(status_code=404, detail="Scan was not found.")

    statement = (
        _filtered_statement(scan_id, category, severity, search)
        .with_only_columns(Finding.category, Finding.severity, func.count())
        .group_by(Finding.category, Finding.severity)
    )
    rows = await session.execute(statement)
    by_category: dict[str, int] = {}
    by_category_severity: dict[str, dict[str, int]] = {}
    by_severity = {severity: 0 for severity in SEVERITIES}
    total = 0
    for category, severity, count in rows.all():
        count = int(count)
        by_category[category] = by_category.get(category, 0) + count
        by_category_severity.setdefault(category, {item: 0 for item in SEVERITIES})
        if severity in SEVERITIES:
            by_category_severity[category][severity] += count
        if severity in by_severity:
            by_severity[severity] += count
        total += count
    return {
        "total": total,
        "by_severity": by_severity,
        "by_category": by_category,
        "by_category_severity": by_category_severity,
    }


@router.get("/{scan_id}/findings/{finding_id}")
async def get_finding(scan_id: UUID, finding_id: UUID, request: Request, session: SessionDep):
    finding = await session.scalar(
        select(Finding)
        .join(Scan, Scan.id == Finding.scan_id)
        .where(
            Finding.id == finding_id,
            Finding.scan_id == scan_id,
            Scan.owner_id == request.state.auth_user.id,
        )
    )
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding was not found.")
    return finding_out(finding)
