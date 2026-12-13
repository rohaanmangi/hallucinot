import asyncio
import base64
from contextlib import suppress
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.checkpointer import delete_threads_for_scans
from app.auth.service import require_authenticated
from app.core.config import Settings
from app.core.database import get_session
from app.db.models.project import Project
from app.db.models.scan import Scan
from app.projects.importers import (
    ImportRejected,
    download_public_github_project,
    project_source_directory,
    remove_project_source,
    sanitize_project_name,
    stage_project_archive,
    validate_github_url,
)
from app.projects.schemas import GitHubImport, ProjectOut, ProjectPage
from app.scans.schemas import ScanOut
from app.scans.service import enqueue_scan

router = APIRouter(
    prefix="/api/v1/projects", tags=["projects"], dependencies=[Depends(require_authenticated)]
)
SessionDep = Annotated[AsyncSession, Depends(get_session)]
ArchiveFile = Annotated[UploadFile, File(...)]


def _project_out(project: Project, settings: Settings) -> ProjectOut:
    return ProjectOut(
        id=project.id,
        name=project.name,
        source_type=project.source_type,
        source_reference=project.source_reference,
        source_revision=project.source_revision,
        language=project.language,
        detected_frameworks=project.detected_frameworks,
        source_available=project_source_directory(settings, project.storage_key) is not None,
        created_at=project.created_at,
        updated_at=project.updated_at,
    )


def _encode_cursor(created_at: datetime, project_id: UUID) -> str:
    raw = f"{created_at.isoformat()}|{project_id}".encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _decode_cursor(value: str) -> tuple[datetime, UUID]:
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode()
        created_at, project_id = raw.split("|", maxsplit=1)
        return datetime.fromisoformat(created_at), UUID(project_id)
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=422, detail="The project page cursor is invalid.") from None


async def _save_project(
    session: AsyncSession,
    settings: Settings,
    archive: bytes,
    source_type: str,
    source_reference: str,
    source_revision: str | None,
    requested_name: str | None,
    owner_id: UUID,
) -> Project:
    project_id = uuid4()
    try:
        imported = await asyncio.to_thread(
            stage_project_archive,
            archive,
            settings,
            project_id,
            source_type,
            source_reference,
            source_revision,
            requested_name,
        )
    except ImportRejected as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    project = Project(
        id=project_id,
        owner_id=owner_id,
        name=imported.name,
        source_type=imported.source_type,
        source_reference=imported.source_reference,
        source_revision=imported.source_revision,
        source_fingerprint=imported.fingerprint,
        storage_key=imported.storage_key,
        language="python",
        detected_frameworks=[],
    )
    session.add(project)
    try:
        await session.commit()
    except Exception:
        with suppress(Exception):
            await session.rollback()
        await asyncio.to_thread(remove_project_source, settings, imported.storage_key)
        raise HTTPException(
            status_code=503,
            detail=(
                "The repository was downloaded but could not be saved. "
                "Check database availability and try again."
            ),
        ) from None
    try:
        await session.refresh(project)
    except Exception:
        with suppress(Exception):
            await session.rollback()
        raise HTTPException(
            status_code=503,
            detail=(
                "The repository was saved, but HalluciNot could not confirm the import response. "
                "Refresh the project list before trying again."
            ),
        ) from None
    return project


@router.get("", response_model=ProjectPage)
async def list_projects(
    request: Request,
    session: SessionDep,
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
    cursor: Annotated[str | None, Query()] = None,
) -> ProjectPage:
    user_id = request.state.auth_user.id
    statement = (
        select(Project)
        .where(Project.owner_id == user_id)
        .order_by(Project.created_at.desc(), Project.id.desc())
    )
    if cursor:
        created_at, project_id = _decode_cursor(cursor)
        statement = statement.where(
            (Project.created_at < created_at)
            | ((Project.created_at == created_at) & (Project.id < project_id))
        )
    projects = list((await session.scalars(statement.limit(limit + 1))).all())
    has_more = len(projects) > limit
    items = projects[:limit]
    next_cursor = _encode_cursor(items[-1].created_at, items[-1].id) if has_more and items else None
    return ProjectPage(
        items=[_project_out(project, request.app.state.settings) for project in items],
        next_cursor=next_cursor,
    )


@router.post("/import/zip", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
async def import_zip(
    request: Request,
    file: ArchiveFile,
    session: SessionDep,
    name: Annotated[str | None, Query(min_length=1, max_length=120)] = None,
) -> ProjectOut:
    settings: Settings = request.app.state.settings
    archive = await file.read(settings.zip_max_bytes + 1)
    if len(archive) > settings.zip_max_bytes:
        raise HTTPException(
            status_code=413, detail="The compressed archive exceeds the upload size limit."
        )
    display_name = sanitize_project_name(file.filename or "Python project")
    project = await _save_project(
        session,
        settings,
        archive,
        "zip",
        name or display_name,
        None,
        name,
        request.state.auth_user.id,
    )
    return _project_out(project, settings)


@router.post("/import/github", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
async def import_github(
    data: GitHubImport,
    request: Request,
    session: SessionDep,
) -> ProjectOut:
    settings: Settings = request.app.state.settings
    try:
        _, _, canonical_url = validate_github_url(data.url)
        archive, canonical_url, commit, inferred_name = await asyncio.to_thread(
            download_public_github_project, data.url, settings
        )
    except ImportRejected as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    project = await _save_project(
        session,
        settings,
        archive,
        "github",
        canonical_url,
        commit,
        data.name or inferred_name,
        request.state.auth_user.id,
    )
    return _project_out(project, settings)


@router.get("/{project_id}", response_model=ProjectOut)
async def get_project(
    project_id: UUID,
    request: Request,
    session: SessionDep,
) -> ProjectOut:
    project = await session.scalar(
        select(Project).where(
            Project.id == project_id, Project.owner_id == request.state.auth_user.id
        )
    )
    if project is None:
        raise HTTPException(status_code=404, detail="Project was not found.")
    return _project_out(project, request.app.state.settings)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(
    project_id: UUID,
    request: Request,
    session: SessionDep,
) -> None:
    project = await session.scalar(
        select(Project).where(
            Project.id == project_id, Project.owner_id == request.state.auth_user.id
        )
    )
    if project is None:
        raise HTTPException(status_code=404, detail="Project was not found.")
    storage_key = project.storage_key
    scans = list((await session.scalars(select(Scan).where(Scan.project_id == project.id))).all())
    if scans:
        await delete_threads_for_scans(
            request.app.state.agent_checkpointer,
            {str(scan.id) for scan in scans},
            str(request.state.auth_user.id),
        )
    await session.delete(project)
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(status_code=409, detail="Project could not be deleted.") from None
    await asyncio.to_thread(remove_project_source, request.app.state.settings, storage_key)


@router.post(
    "/{project_id}/scans",
    response_model=ScanOut,
    status_code=status.HTTP_202_ACCEPTED,
)
async def start_scan(
    project_id: UUID,
    session: SessionDep,
    request: Request,
) -> ScanOut:
    project = await session.scalar(
        select(Project).where(
            Project.id == project_id, Project.owner_id == request.state.auth_user.id
        )
    )
    if project is None:
        raise HTTPException(status_code=404, detail="Project was not found.")
    if project_source_directory(request.app.state.settings, project.storage_key) is None:
        raise HTTPException(
            status_code=409,
            detail=(
                "The imported source is no longer available. Import the project again to scan it."
            ),
        )
    active_scan = await session.scalar(
        select(Scan).where(Scan.project_id == project_id, Scan.status.in_(["queued", "running"]))
    )
    if active_scan:
        if active_scan.id in request.app.state.scan_tasks:
            raise HTTPException(
                status_code=409, detail="This project already has a scan in progress."
            )
        active_scan.status = "interrupted"
        active_scan.error_summary = "The backend restarted before this scan finished."
        active_scan.completed_at = datetime.now(UTC)
    if len(request.app.state.scan_tasks) >= request.app.state.settings.max_queued_scans:
        raise HTTPException(status_code=429, detail="The scan queue is full. Try again shortly.")
    scan = Scan(
        project_id=project_id,
        owner_id=project.owner_id,
        status="queued",
        tool_versions={},
        coverage={"analysis_engine": "starting"},
        warnings=[],
    )
    session.add(scan)
    try:
        await session.commit()
        await session.refresh(scan)
    except IntegrityError:
        await session.rollback()
        raise HTTPException(
            status_code=409, detail="This project already has a scan in progress."
        ) from None
    except Exception:
        await session.rollback()
        raise
    enqueue_scan(request.app, scan.id)
    return ScanOut.model_validate(scan)
