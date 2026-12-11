from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis.redaction import redact_sensitive_text
from app.core.database import get_session
from app.db.models.finding import Finding
from app.db.models.scan import Scan

router = APIRouter(prefix="/api/v1/scans", tags=["findings"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def finding_out(finding: Finding) -> dict[str, object]:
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
    }


@router.get("/{scan_id}/findings")
async def list_findings(
    scan_id: UUID,
    session: SessionDep,
    category: str | None = None,
    severity: str | None = None,
    classification: str | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[dict[str, object]]:
    if await session.get(Scan, scan_id) is None:
        raise HTTPException(status_code=404, detail="Scan was not found.")
    statement = select(Finding).where(Finding.scan_id == scan_id)
    if category:
        statement = statement.where(Finding.category == category)
    if severity:
        statement = statement.where(Finding.severity == severity)
    if classification:
        statement = statement.where(Finding.classification == classification)
    findings = await session.scalars(
        statement.order_by(Finding.severity, Finding.file_path).limit(limit)
    )
    return [finding_out(finding) for finding in findings]


@router.get("/{scan_id}/findings/{finding_id}")
async def get_finding(scan_id: UUID, finding_id: UUID, session: SessionDep):
    finding = await session.get(Finding, finding_id)
    if finding is None or finding.scan_id != scan_id:
        raise HTTPException(status_code=404, detail="Finding was not found.")
    return finding_out(finding)
