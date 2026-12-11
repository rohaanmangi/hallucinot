from typing import Annotated, Literal, TypedDict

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


class ChatGraphState(TypedDict, total=False):
    messages: Annotated[list[AnyMessage], add_messages]
    scan_id: str
    selected_agents: list[AgentName]
    agent_summaries: dict[str, str]
    activity: list[ActivityEvent]
    tools_invoked: list[str]
    finding_refs: list[dict[str, object]]
    agent_results: list[dict[str, str]]
    response: str
    status: Literal["completed", "incomplete"]


class SpecialistState(TypedDict):
    messages: Annotated[list[AnyMessage], add_messages]
    evidence: str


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
