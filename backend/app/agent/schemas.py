from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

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


class EvidenceObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: UUID
    explanation: str = Field(min_length=1, max_length=1200)
    practical_impact: str = Field(min_length=1, max_length=1200)
    recommendations: list[str] = Field(default_factory=list, max_length=5)
    uncertainty: Literal["low", "moderate", "high"] = "moderate"


class SpecialistAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observations: list[EvidenceObservation] = Field(default_factory=list, max_length=50)
    general_recommendations: list[str] = Field(default_factory=list, max_length=5)
    limitations: list[str] = Field(default_factory=list, max_length=5)

    @model_validator(mode="after")
    def require_evidence_for_observations(self):
        ids = [item.finding_id for item in self.observations]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate finding references")
        return self


class SupervisorSynthesis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_order: list[UUID] = Field(default_factory=list, max_length=150)
    general_recommendations: list[str] = Field(default_factory=list, max_length=5)


class SpecialistContextOut(BaseModel):
    context_limited: bool
    findings_available: int = Field(ge=0)
    findings_included: int = Field(ge=0)
    findings_omitted: int = Field(ge=0)
    findings_truncated: int = Field(ge=0)
    requested_finding_unfit: bool = False


class AgentResultOut(BaseModel):
    agent: AgentName
    status: Literal["completed", "failed", "incomplete"]
    summary: str
    analysis: SpecialistAnalysis | None = None
    context: SpecialistContextOut | None = None


def validate_specialist_analysis(
    value: SpecialistAnalysis | dict[str, object],
    retrieved_findings: list[dict[str, object]],
) -> SpecialistAnalysis:
    parsed = (
        value if isinstance(value, SpecialistAnalysis) else SpecialistAnalysis.model_validate(value)
    )
    allowed_ids = {str(item.get("id")) for item in retrieved_findings}
    unknown = [
        str(item.finding_id)
        for item in parsed.observations
        if str(item.finding_id) not in allowed_ids
    ]
    if unknown:
        raise ValueError("specialist referenced finding IDs absent from retrieved scan evidence")
    return parsed


def validate_synthesis(
    value: SupervisorSynthesis | dict[str, object], allowed_ids: set[str]
) -> SupervisorSynthesis:
    parsed = (
        value
        if isinstance(value, SupervisorSynthesis)
        else SupervisorSynthesis.model_validate(value)
    )
    if any(str(item) not in allowed_ids for item in parsed.finding_order):
        raise ValueError("supervisor referenced finding IDs absent from specialist evidence")
    return parsed.model_copy(update={"finding_order": list(dict.fromkeys(parsed.finding_order))})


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
