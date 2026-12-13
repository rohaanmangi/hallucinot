from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.service import require_authenticated
from app.core.database import get_session
from app.db.models.finding import Finding
from app.db.models.project import Project
from app.db.models.scan import Scan

router = APIRouter(
    prefix="/api/v1/dashboard", tags=["dashboard"], dependencies=[Depends(require_authenticated)]
)
SessionDep = Annotated[AsyncSession, Depends(get_session)]


@router.get("")
async def dashboard_summary(request: Request, session: SessionDep) -> dict[str, int]:
    user_id = request.state.auth_user.id
    project_count = await session.scalar(
        select(func.count()).select_from(Project).where(Project.owner_id == user_id)
    )
    active_count = await session.scalar(
        select(func.count())
        .select_from(Scan)
        .where(Scan.owner_id == user_id, Scan.status.in_(["queued", "running"]))
    )
    completed_count = await session.scalar(
        select(func.count())
        .select_from(Scan)
        .where(
            Scan.owner_id == user_id,
            Scan.status.in_(["completed", "completed_with_warnings"]),
        )
    )
    finding_count = await session.scalar(
        select(func.count())
        .select_from(Finding)
        .join(Scan, Scan.id == Finding.scan_id)
        .where(Scan.owner_id == user_id)
    )
    high_priority_count = await session.scalar(
        select(func.count())
        .select_from(Finding)
        .join(Scan, Scan.id == Finding.scan_id)
        .where(Scan.owner_id == user_id, Finding.severity.in_(["critical", "high"]))
    )
    return {
        "projects_total": int(project_count or 0),
        "scans_in_progress": int(active_count or 0),
        "scans_completed": int(completed_count or 0),
        "findings_total": int(finding_count or 0),
        "high_priority_findings": int(high_priority_count or 0),
    }
