from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_session
from app.db.models.project import Project
from app.db.models.scan import Scan

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


@router.get("")
async def dashboard_summary(session: SessionDep) -> dict[str, int]:
    project_count = await session.scalar(select(func.count()).select_from(Project))
    active_count = await session.scalar(
        select(func.count()).select_from(Scan).where(Scan.status.in_(["queued", "running"]))
    )
    completed_count = await session.scalar(
        select(func.count())
        .select_from(Scan)
        .where(Scan.status.in_(["completed", "completed_with_warnings"]))
    )
    return {
        "projects_total": int(project_count or 0),
        "scans_in_progress": int(active_count or 0),
        "scans_completed": int(completed_count or 0),
    }
