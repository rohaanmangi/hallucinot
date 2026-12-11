from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_session
from app.db.models.scan import Scan
from app.scans.schemas import ScanOut, coverage_response

router = APIRouter(prefix="/api/v1/scans", tags=["scans"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


async def _mark_interrupted_if_abandoned(
    request: Request, session: AsyncSession, scans: list[Scan]
) -> None:
    active_ids = request.app.state.scan_tasks
    now = datetime.now(UTC)
    changed = False
    for scan in scans:
        if scan.status in {"queued", "running"} and scan.id not in active_ids:
            scan.status = "interrupted"
            scan.error_summary = "The backend restarted before this scan finished."
            scan.completed_at = now
            changed = True
    if changed:
        await session.commit()


@router.get("")
async def list_scans(
    request: Request,
    session: SessionDep,
    project_id: UUID | None = None,
    limit: int = Query(default=25, ge=1, le=100),
):
    statement = select(Scan).order_by(Scan.created_at.desc(), Scan.id.desc()).limit(limit)
    if project_id:
        statement = statement.where(Scan.project_id == project_id)
    scans = list((await session.scalars(statement)).all())
    await _mark_interrupted_if_abandoned(request, session, scans)
    return [
        {
            "id": scan.id,
            "project_id": scan.project_id,
            "status": scan.status,
            "created_at": scan.created_at,
            "started_at": scan.started_at,
            "completed_at": scan.completed_at,
            "warnings": scan.warnings,
            "error_summary": scan.error_summary,
        }
        for scan in scans
    ]


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: UUID, request: Request, session: SessionDep):
    scan = await session.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan was not found.")
    await _mark_interrupted_if_abandoned(request, session, [scan])
    return {
        "id": scan.id,
        "project_id": scan.project_id,
        "status": scan.status,
        "analyzer_version": scan.analyzer_version,
        "tool_versions": scan.tool_versions,
        "coverage": coverage_response(scan.coverage),
        "warnings": scan.warnings,
        "error_summary": scan.error_summary,
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
    }
