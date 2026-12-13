import asyncio
import logging
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Request
from langchain_core.messages import HumanMessage
from psycopg import Error as PsycopgError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.graph import agent_names, build_chat_graph
from app.agent.model import AgentConfigurationError, create_chat_model
from app.agent.schemas import AgentChatRequest, AgentChatResponse
from app.agent.state import ScanFinding
from app.analysis.redaction import redact_sensitive_text
from app.auth.service import require_authenticated
from app.core.database import get_session
from app.db.models.finding import Finding
from app.db.models.scan import Scan
from app.scans.findings import finding_out

router = APIRouter(
    prefix="/api/v1/agent", tags=["agent chat"], dependencies=[Depends(require_authenticated)]
)
logger = logging.getLogger(__name__)
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def _safe_exception_types(error: BaseException) -> str:
    """Return exception class names without logging potentially sensitive messages."""
    names: list[str] = []
    current: BaseException | None = error
    visited: set[int] = set()
    while current is not None and id(current) not in visited and len(names) < 8:
        visited.add(id(current))
        names.append(type(current).__name__)
        current = current.__cause__ or current.__context__
    return "->".join(names)


def get_chat_model(request: Request):
    try:
        return create_chat_model(request.app.state.settings)
    except AgentConfigurationError as error:
        raise HTTPException(
            status_code=503,
            detail="Agent chat is not configured. Set LLM_MODEL and LLM_API_KEY.",
        ) from error


ModelDep = Annotated[object, Depends(get_chat_model)]


@router.post("/chat", response_model=AgentChatResponse)
async def chat(
    payload: AgentChatRequest,
    request: Request,
    session: SessionDep,
    model: ModelDep,
) -> AgentChatResponse:
    if payload.scan_id is None and payload.project_id is None:
        raise HTTPException(status_code=422, detail="Provide a project_id or scan_id.")

    scan: Scan | None = None
    if payload.scan_id:
        scan = await session.scalar(
            select(Scan).where(
                Scan.id == payload.scan_id, Scan.owner_id == request.state.auth_user.id
            )
        )
    else:
        scan = await session.scalar(
            select(Scan)
            .where(
                Scan.project_id == payload.project_id,
                Scan.owner_id == request.state.auth_user.id,
                Scan.status.in_(["completed", "completed_with_warnings"]),
            )
            .order_by(Scan.created_at.desc(), Scan.id.desc())
            .limit(1)
        )
    if scan is None:
        raise HTTPException(status_code=404, detail="A completed scan was not found.")
    if payload.project_id and scan.project_id != payload.project_id:
        raise HTTPException(status_code=404, detail="Scan was not found for this project.")
    if scan.status not in {"completed", "completed_with_warnings"}:
        raise HTTPException(status_code=409, detail="Chat requires a completed scan.")

    finding_rows = await session.scalars(
        select(Finding)
        .where(Finding.scan_id == scan.id)
        .order_by(Finding.severity, Finding.file_path, Finding.start_line)
        .limit(300)
    )
    findings: list[ScanFinding] = [
        finding_out(row)  # type: ignore[misc]
        for row in finding_rows
    ]

    checkpointer = request.app.state.agent_checkpointer
    thread_id = payload.thread_id or uuid4()
    config = {"configurable": {"thread_id": str(thread_id)}}
    if payload.thread_id:
        try:
            prior = await checkpointer.aget_tuple(config)
        except Exception as error:
            logger.warning(
                "Agent checkpoint read failed: exception_types=%s",
                _safe_exception_types(error),
            )
            raise HTTPException(
                status_code=503,
                detail="Conversation memory is temporarily unavailable. Please try again later.",
            ) from None
        prior_values = prior.checkpoint.get("channel_values", {}) if prior else {}
        prior_scan_id = prior_values.get("scan_id")
        prior_user_id = prior_values.get("user_id")
        if prior and (
            prior_scan_id != str(scan.id) or prior_user_id != str(request.state.auth_user.id)
        ):
            raise HTTPException(
                status_code=409,
                detail="This conversation cannot be used with the selected scan or account.",
            )

    safe_message = redact_sensitive_text(payload.message.strip())[:4000]
    execution_id = uuid4()
    try:
        graph = build_chat_graph(
            model,
            findings,
            scan.coverage if isinstance(scan.coverage, dict) else {},
            checkpointer,
            request.app.state.settings.agent_finding_context_max_bytes,
            execution_id,
        )
        result = await asyncio.to_thread(
            graph.invoke,
            {
                "messages": [HumanMessage(content=safe_message)],
                "scan_id": str(scan.id),
                "user_id": str(request.state.auth_user.id),
            },
            config,
        )
    except HTTPException:
        raise
    except Exception as error:
        # Provider and graph exception strings can contain request data or credentials.
        logger.error(
            "Agent graph invocation failed: exception_types=%s",
            _safe_exception_types(error),
        )
        current_error: BaseException | None = error
        while current_error is not None:
            if isinstance(current_error, PsycopgError):
                raise HTTPException(
                    status_code=503,
                    detail=(
                        "Conversation memory is temporarily unavailable. Please try again later."
                    ),
                ) from None
            current_error = current_error.__cause__ or current_error.__context__
        del error
        raise HTTPException(
            status_code=502,
            detail=(
                "Agent analysis could not be completed. Check model configuration and try again."
            ),
        ) from None

    refs = result.get("finding_refs", [])
    unique_refs = {str(item.get("id")): item for item in refs if item.get("id")}
    try:
        return AgentChatResponse(
            response=redact_sensitive_text(str(result.get("response", "")))[:6000],
            thread_id=thread_id,
            scan_id=scan.id,
            status=result.get("status", "incomplete"),
            routed_agents=result.get("selected_agents", agent_names()),
            activity=result.get("activity", []),
            tools_invoked=result.get("tools_invoked", []),
            finding_refs=list(unique_refs.values()),
            agent_results=result.get("agent_results", []),
        )
    except Exception:
        raise HTTPException(
            status_code=502,
            detail="Agent analysis returned an invalid response.",
        ) from None
