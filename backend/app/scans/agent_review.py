"""Run and retrieve the scan's optional LangGraph reviewer summary."""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Any
from uuid import UUID, uuid4

from langchain_core.messages import HumanMessage

from app.agent.graph import build_chat_graph
from app.agent.model import AgentConfigurationError, create_chat_model
from app.agent.schemas import AgentChatResponse
from app.agent.state import AgentName, ScanFinding
from app.db.models.scan import Scan

logger = logging.getLogger(__name__)
SCAN_REVIEW_MESSAGE = (
    "Complete an evidence-grounded review of this scan's saved findings. Explain the "
    "most important results in plain language, preserve finding references, and state "
    "uncertainties and limitations."
)


def _safe_exception_types(error: BaseException) -> str:
    names: list[str] = []
    current: BaseException | None = error
    visited: set[int] = set()
    while current is not None and id(current) not in visited and len(names) < 8:
        visited.add(id(current))
        names.append(type(current).__name__[:80])
        current = current.__cause__ or current.__context__
    return "->".join(names)


async def run_scan_agent_review(
    app: Any,
    scan_id: UUID,
    owner_id: UUID,
    findings: list[ScanFinding],
    coverage: dict[str, object],
    selected_agents: list[AgentName] | None = None,
    activity_callback: Callable[[dict[str, object]], Awaitable[None]] | None = None,
) -> str:
    """Run one full review, saved under the scan UUID in the existing checkpointer."""
    if not findings:
        return "skipped_no_findings"

    try:
        model = create_chat_model(app.state.settings)
    except AgentConfigurationError:
        return "not_configured"
    except Exception as error:
        logger.warning(
            "Automatic scan reviewer model setup failed: scan_id=%s exception_types=%s",
            str(scan_id),
            _safe_exception_types(error),
        )
        return "failed"

    execution_id = uuid4()
    loop = asyncio.get_running_loop()

    def notify_activity(event: dict[str, object]) -> None:
        if activity_callback is None:
            return
        try:
            asyncio.run_coroutine_threadsafe(activity_callback(event), loop).result(timeout=30)
        except Exception as error:
            logger.warning(
                "Automatic reviewer activity persistence failed: exception_type=%s",
                type(error).__name__[:80],
            )

    try:
        graph = build_chat_graph(
            model,
            findings,
            coverage,
            app.state.agent_checkpointer,
            app.state.settings.agent_finding_context_max_bytes,
            execution_id,
            notify_activity if activity_callback is not None else None,
        )
        await asyncio.to_thread(
            graph.invoke,
            {
                "messages": [HumanMessage(content=SCAN_REVIEW_MESSAGE)],
                "scan_id": str(scan_id),
                "user_id": str(owner_id),
                **({"preselected_agents": selected_agents} if selected_agents is not None else {}),
            },
            {"configurable": {"thread_id": str(scan_id)}},
        )
    except Exception as error:
        logger.warning(
            "Automatic scan reviewer invocation failed: execution_id=%s scan_id=%s "
            "exception_types=%s",
            str(execution_id),
            str(scan_id),
            _safe_exception_types(error),
        )
        return "failed"

    try:
        saved = await app.state.agent_checkpointer.aget_tuple(
            {"configurable": {"thread_id": str(scan_id)}}
        )
        values = saved.checkpoint.get("channel_values", {}) if saved else {}
        return str(values.get("status", "incomplete"))
    except Exception as error:
        logger.warning(
            "Automatic scan reviewer state check failed: execution_id=%s scan_id=%s "
            "exception_types=%s",
            str(execution_id),
            str(scan_id),
            _safe_exception_types(error),
        )
        return "failed"


async def scan_agent_review(checkpointer: Any, scan: Scan) -> AgentChatResponse | None:
    """Return only a finalized checkpoint that matches this scan and its owner."""
    try:
        saved = await checkpointer.aget_tuple({"configurable": {"thread_id": str(scan.id)}})
    except Exception as error:
        logger.warning(
            "Automatic scan reviewer read failed: scan_id=%s exception_types=%s",
            str(scan.id),
            _safe_exception_types(error),
        )
        return None

    values = saved.checkpoint.get("channel_values", {}) if saved else {}
    if (
        not values
        or values.get("scan_id") != str(scan.id)
        or values.get("user_id") != str(scan.owner_id)
        or not isinstance(values.get("response"), str)
        or not isinstance(values.get("selected_agents"), list)
        or not isinstance(values.get("activity"), list)
    ):
        return None
    try:
        return AgentChatResponse(
            response=values["response"],
            thread_id=scan.id,
            scan_id=scan.id,
            status=values.get("status", "incomplete"),
            routed_agents=values["selected_agents"],
            activity=values["activity"],
            tools_invoked=values.get("tools_invoked", []),
            finding_refs=values.get("finding_refs", []),
            agent_results=values.get("agent_results", []),
        )
    except Exception:
        return None
