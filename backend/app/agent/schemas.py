from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.agent.state import AgentName


class AgentChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=4000)
    project_id: UUID | None = None
    scan_id: UUID | None = None
    thread_id: UUID | None = None


class ActivityOut(BaseModel):
    agent: str
    kind: Literal["supervisor", "agent", "tool"]
    name: str
    status: Literal["running", "completed", "failed", "incomplete"]
    message: str
    error_type: str | None = None


class FindingReferenceOut(BaseModel):
    id: UUID
    rule_id: str
    title: str
    category: str
    severity: str
    file_path: str | None
    start_line: int | None


class AgentResultOut(BaseModel):
    agent: AgentName
    status: Literal["completed", "failed", "incomplete"]
    summary: str


class AgentChatResponse(BaseModel):
    response: str
    thread_id: UUID
    scan_id: UUID
    status: Literal["completed", "incomplete"]
    routed_agents: list[AgentName]
    activity: list[ActivityOut]
    tools_invoked: list[str]
    finding_refs: list[FindingReferenceOut]
    agent_results: list[AgentResultOut] = Field(default_factory=list)


class RoutingDecision(BaseModel):
    agents: list[AgentName] = Field(min_length=1, max_length=3)
    reason: str = Field(min_length=1, max_length=240)
