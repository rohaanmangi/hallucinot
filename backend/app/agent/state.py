from __future__ import annotations

from typing import Annotated, Literal, NotRequired, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph import add_messages

AgentName = Literal["security_analysis", "ai_agent_risk", "quality_evaluation"]


class ActivityEvent(TypedDict):
    agent: str
    kind: Literal["supervisor", "agent", "tool"]
    name: str
    status: Literal["running", "completed", "failed", "incomplete"]
    message: str
    error_type: str | None


class SpecialistContextSummary(TypedDict):
    context_limited: bool
    findings_available: int
    findings_included: int
    findings_omitted: int
    findings_truncated: int
    requested_finding_unfit: bool


class ChatGraphState(TypedDict, total=False):
    messages: Annotated[list[AnyMessage], add_messages]
    scan_id: str
    user_id: str
    preselected_agents: list[AgentName]
    selected_agents: list[AgentName]
    agent_summaries: dict[str, str]
    agent_analyses: dict[str, dict[str, object]]
    agent_contexts: dict[str, SpecialistContextSummary]
    activity: list[ActivityEvent]
    tools_invoked: list[str]
    finding_refs: list[dict[str, object]]
    agent_results: list[dict[str, object]]
    response: str
    status: Literal["completed", "incomplete"]


class ScanWorkflowState(TypedDict, total=False):
    """In-process state for the primary scan and its nested reviewer graph."""

    scan_id: str
    thread_id: str
    user_id: str
    project_id: str
    repository_metadata: dict[str, str | None]
    findings: list[ScanFinding]
    scan_summary: dict[str, object]
    coverage: dict[str, object]
    warnings: list[str]
    review_status: str
    route_decision: list[AgentName]
    specialist_statuses: dict[str, str]
    specialist_outputs: dict[str, dict[str, object]]
    final_review: str
    workflow_status: Literal["running", "completed", "incomplete", "failed"]
    error: str | None
    activity: list[dict[str, str]]


class SpecialistState(TypedDict):
    messages: Annotated[list[AnyMessage], add_messages]
    evidence: str
    question: str


class ScanFinding(TypedDict):
    id: str
    category: str
    rule_id: str
    title: str
    severity: str
    confidence: str
    classification: str
    description: str
    remediation: str
    file_path: str | None
    start_line: int | None
    end_line: int | None
    evidence: str | None
    source_tool: str


class ToolTrace(TypedDict):
    activity: list[ActivityEvent]
    tools_invoked: list[str]
    finding_refs: list[dict[str, object]]
    context_summaries: NotRequired[dict[str, SpecialistContextSummary]]
    candidate_counts: NotRequired[dict[str, int]]
    provider_outcomes: NotRequired[dict[str, str]]
