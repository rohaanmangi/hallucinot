from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.service import require_authenticated
from app.core.database import get_session
from app.db.models.scan import Scan
from app.scans.activity import read_scan_activity
from app.scans.agent_review import scan_agent_review
from app.scans.schemas import ScanActivityOut, ScanOut, coverage_response

router = APIRouter(
    prefix="/api/v1/scans", tags=["scans"], dependencies=[Depends(require_authenticated)]
)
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
    statement = (
        select(Scan)
        .where(Scan.owner_id == request.state.auth_user.id)
        .order_by(Scan.created_at.desc(), Scan.id.desc())
        .limit(limit)
    )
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
    scan = await session.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.owner_id == request.state.auth_user.id)
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan was not found.")
    await _mark_interrupted_if_abandoned(request, session, [scan])
    agent_review = None
    if scan.status in {"completed", "completed_with_warnings"}:
        agent_review = await scan_agent_review(request.app.state.agent_checkpointer, scan)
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
        "agent_review": agent_review,
    }


@router.get("/{scan_id}/activity", response_model=ScanActivityOut)
async def get_scan_activity(
    scan_id: UUID,
    request: Request,
    session: SessionDep,
    after: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
):
    scan = await session.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.owner_id == request.state.auth_user.id)
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan was not found.")
    await _mark_interrupted_if_abandoned(request, session, [scan])
    try:
        activity = await read_scan_activity(
            request.app.state.agent_checkpointer,
            scan.id,
            scan.owner_id,
            after=after,
            limit=limit,
        )
    except Exception:
        raise HTTPException(
            status_code=503,
            detail="Scan activity is temporarily unavailable. Try again shortly.",
        ) from None
    if scan.status == "interrupted" and activity.get("review_status") in {"pending", "running"}:
        activity["review_status"] = "partial"
    return {
        "scan_id": scan.id,
        "scan_status": scan.status,
        **activity,
    }
