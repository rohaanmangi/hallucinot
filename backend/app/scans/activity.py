"""Bounded, persistent activity history for primary scan workflows."""

from datetime import UTC, datetime
from typing import Literal, NotRequired, TypedDict
from uuid import UUID

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph

ActivityStatus = Literal["pending", "running", "completed", "failed", "skipped", "partial"]
MAX_SCAN_ACTIVITY_EVENTS = 100
ACTIVITY_THREAD_PREFIX = "scan-activity:"


class ScanActivityEvent(TypedDict):
    event_id: int
    event_key: str
    stage: str
    status: ActivityStatus
    message: str
    occurred_at: str
    specialist: NotRequired[str]
    finding_count: NotRequired[int]
    review_status: NotRequired[str]
    error_summary: NotRequired[str]


class ScanActivityState(TypedDict, total=False):
    scan_id: str
    user_id: str
    events: list[ScanActivityEvent]
    event_sequence: int
    event: dict[str, object]
    review_status: str


def activity_thread_id(scan_id: UUID | str) -> str:
    return f"{ACTIVITY_THREAD_PREFIX}{scan_id}"


def build_activity_graph(checkpointer: BaseCheckpointSaver):
    def append_event(state: ScanActivityState) -> dict[str, object]:
        events = list(state.get("events", []))
        event = state.get("event", {})
        key = event.get("event_key")
        if not isinstance(key, str) or not key:
            raise ValueError("Scan activity events require an idempotency key.")
        if any(saved.get("event_key") == key for saved in events):
            return {}
        sequence = state.get("event_sequence", 0) + 1
        item: ScanActivityEvent = {
            "event_id": sequence,
            "event_key": key,
            "stage": str(event.get("stage", "workflow"))[:80],
            "status": event.get("status", "pending"),  # type: ignore[typeddict-item]
            "message": str(event.get("message", ""))[:500],
            "occurred_at": datetime.now(UTC).isoformat(),
        }
        specialist = event.get("specialist")
        if isinstance(specialist, str):
            item["specialist"] = specialist[:80]
        finding_count = event.get("finding_count")
        if isinstance(finding_count, int) and finding_count >= 0:
            item["finding_count"] = finding_count
        review_status = event.get("review_status")
        if isinstance(review_status, str):
            item["review_status"] = review_status[:80]
        error_summary = event.get("error_summary")
        if isinstance(error_summary, str):
            item["error_summary"] = error_summary[:240]
        events.append(item)
        updates: dict[str, object] = {
            "events": events[-MAX_SCAN_ACTIVITY_EVENTS:],
            "event_sequence": sequence,
        }
        if isinstance(review_status, str):
            updates["review_status"] = review_status[:80]
        return updates

    graph = StateGraph(ScanActivityState)
    graph.add_node("append_event", append_event)
    graph.add_edge(START, "append_event")
    graph.add_edge("append_event", END)
    return graph.compile(checkpointer=checkpointer)


async def persist_scan_activity(
    graph,
    checkpointer: BaseCheckpointSaver,
    scan_id: UUID | str,
    user_id: UUID | str,
    *,
    event_key: str,
    stage: str,
    status: ActivityStatus,
    message: str,
    specialist: str | None = None,
    finding_count: int | None = None,
    review_status: str | None = None,
    error_summary: str | None = None,
) -> None:
    scan_id_text = str(scan_id)
    user_id_text = str(user_id)
    thread_id = activity_thread_id(scan_id_text)
    saved = await checkpointer.aget_tuple({"configurable": {"thread_id": thread_id}})
    prior = saved.checkpoint.get("channel_values", {}) if saved else {}
    if prior and (prior.get("scan_id") != scan_id_text or prior.get("user_id") != user_id_text):
        raise ValueError("Scan activity checkpoint identity does not match the request.")
    prior_events = prior.get("events", [])
    if not isinstance(prior_events, list):
        prior_events = []
    if any(isinstance(item, dict) and item.get("event_key") == event_key for item in prior_events):
        return
    event: dict[str, object] = {
        "event_key": event_key,
        "stage": stage,
        "status": status,
        "message": message,
    }
    for key, value in (
        ("specialist", specialist),
        ("finding_count", finding_count),
        ("review_status", review_status),
        ("error_summary", error_summary),
    ):
        if value is not None:
            event[key] = value
    # Keep only the current bounded event snapshot in the dedicated activity thread.
    # The full reviewer conversation uses a different thread and is not affected.
    await checkpointer.adelete_thread(thread_id)
    await graph.ainvoke(
        {
            "scan_id": scan_id_text,
            "user_id": user_id_text,
            "events": prior_events[-MAX_SCAN_ACTIVITY_EVENTS:],
            "event_sequence": prior.get("event_sequence", 0),
            "event": event,
        },
        {"configurable": {"thread_id": thread_id}},
    )


async def read_scan_activity(
    checkpointer: BaseCheckpointSaver,
    scan_id: UUID | str,
    user_id: UUID | str,
    *,
    after: int = 0,
    limit: int = 50,
) -> dict[str, object]:
    saved = await checkpointer.aget_tuple(
        {"configurable": {"thread_id": activity_thread_id(scan_id)}}
    )
    values = saved.checkpoint.get("channel_values", {}) if saved else {}
    if values and (values.get("scan_id") != str(scan_id) or values.get("user_id") != str(user_id)):
        return {"events": [], "next_cursor": after, "has_more": False, "review_status": None}
    events = values.get("events", [])
    if not isinstance(events, list):
        events = []
    remaining = [
        event for event in events if isinstance(event, dict) and event.get("event_id", 0) > after
    ]
    page = remaining[:limit]
    next_cursor = page[-1]["event_id"] if page else after
    stored_review_status = values.get("review_status")
    review_status = {
        "incomplete": "partial",
        "not_configured": "skipped",
        "skipped_no_findings": "skipped",
        "skipped_no_applicable_findings": "skipped",
        "interrupted": "partial",
    }.get(stored_review_status, stored_review_status)
    return {
        "events": page,
        "next_cursor": next_cursor,
        "has_more": len(remaining) > len(page),
        "review_status": review_status,
        "events_truncated": bool(events and events[0].get("event_id", 1) > 1),
    }
