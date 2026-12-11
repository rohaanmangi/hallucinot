import logging
from collections.abc import Callable
from typing import Any

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage
from langchain_core.runnables import Runnable
from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.graph import END, START, StateGraph

from app.agent.schemas import RoutingDecision
from app.agent.state import (
    ActivityEvent,
    AgentName,
    ChatGraphState,
    ScanFinding,
    SpecialistState,
    ToolTrace,
)
from app.agent.tools import ai_risk_tools, quality_tools, security_tools
from app.analysis.redaction import redact_sensitive_text

AGENT_ORDER: tuple[AgentName, ...] = (
    "security_analysis",
    "ai_agent_risk",
    "quality_evaluation",
)
logger = logging.getLogger(__name__)


class InvalidSpecialistToolCall(Exception):
    """The model did not provide valid arguments for an evidence retrieval tool."""


def _log_safe_failure(stage: str, error: Exception, agent: str = "supervisor") -> str:
    """Log exception metadata only; provider errors can contain prompts or credentials."""
    exception_types: list[str] = []
    status_code: int | None = None
    retry_after: int | None = None
    current: BaseException | None = error
    visited: set[int] = set()
    while current is not None and id(current) not in visited and len(exception_types) < 8:
        visited.add(id(current))
        exception_types.append(type(current).__name__)
        candidate_status = getattr(current, "status_code", None)
        response = getattr(current, "response", None)
        if candidate_status is None and response is not None:
            candidate_status = getattr(response, "status_code", None)
        if isinstance(candidate_status, int) and 100 <= candidate_status <= 599:
            status_code = candidate_status
        if status_code == 429 and response is not None:
            headers = getattr(response, "headers", {})
            try:
                candidate_retry = int(headers.get("retry-after", ""))
            except (TypeError, ValueError):
                candidate_retry = None
            if candidate_retry is not None and 0 <= candidate_retry <= 3600:
                retry_after = candidate_retry
        current = current.__cause__ or current.__context__

    category = (
        "provider_rate_limit"
        if status_code == 429 or "RateLimitError" in exception_types
        else "provider_timeout"
        if status_code in {408, 504} or any("Timeout" in name for name in exception_types)
        else "tool_or_response_validation"
        if any("Tool" in name or "Validation" in name for name in exception_types)
        else "provider_error"
        if status_code is not None
        else "execution_error"
    )
    logger.warning(
        "Agent workflow stage failed: stage=%s agent=%s category=%s "
        "exception_types=%s http_status=%s retry_after_seconds=%s",
        stage,
        agent,
        category,
        "->".join(exception_types),
        status_code if status_code is not None else "unknown",
        retry_after if retry_after is not None else "unknown",
    )
    return category


def _failure_label(category: str, error: Exception) -> str:
    return {
        "provider_rate_limit": "ProviderRateLimit",
        "provider_timeout": "ProviderTimeout",
        "provider_error": "ProviderError",
        "tool_or_response_validation": "InvalidToolResponse",
    }.get(category, type(error).__name__)


def _failure_message(category: str) -> str:
    return {
        "provider_rate_limit": "The model provider rate limit was reached.",
        "provider_timeout": "The model provider did not respond before the timeout.",
        "provider_error": "The model provider could not complete the request.",
        "tool_or_response_validation": "The specialist returned an invalid response.",
    }.get(category, "The specialist could not complete its review.")


AGENT_PROMPTS: dict[AgentName, str] = {
    "security_analysis": (
        "You are the Security Analysis Agent. Review the findings returned by your dedicated "
        "scan retrieval tool. Explain only stored Python security and dependency findings in plain "
        "language "
        "for a non-technical reader. Explain practical impact and next steps using the stored "
        "description and remediation. Distinguish detected patterns from potential risks. Do not "
        "lead with rule IDs or scanner names. Never create a finding, location, severity, "
        "evidence, or remediation absent from tool results."
    ),
    "ai_agent_risk": (
        "You are the AI Agent Risk Agent. Review the findings returned by your dedicated scan "
        "retrieval tool. Explain only stored prompt, tool-safety, memory, and privacy findings in "
        "plain "
        "language for a non-technical reader. Describe practical impact and a grounded next step. "
        "Describe missing safeguards as review concerns, not proven vulnerabilities. Do not lead "
        "with rule IDs or scanner names. Never create a finding, location, severity, evidence, or "
        "remediation."
    ),
    "quality_evaluation": (
        "You are the Code Quality and Evaluation Agent. Review the findings returned by your "
        "dedicated scan retrieval tool. Explain stored code-quality, test-discovery, evaluation, "
        "and reliability findings in plain language for a non-technical reader. Keep routine style "
        "suggestions distinct from security issues. A missing test pattern is not proof that "
        "testing does not exist. Do not lead with rule IDs or scanner names. Never create "
        "a finding, location, severity, evidence, or remediation."
    ),
}

SUPERVISOR_PROMPT = (
    "You are HalluciNot's Supervisor. Select specialists based on the latest user request. "
    "For a complete, overall, comprehensive, or general security audit, select all three: "
    "security_analysis, ai_agent_risk, quality_evaluation. For a focused question, select only "
    "the specialists relevant to it. Select quality_evaluation for code quality, tests, coverage, "
    "timeouts, retries, and reliability; ai_agent_risk for prompts, agent tools, memory, privacy, "
    "and approvals; security_analysis for conventional vulnerabilities, secrets, and dependencies. "
    "If uncertain, select all three."
)

FINAL_PROMPT = (
    "You are HalluciNot's Supervisor. Combine specialist summaries into a concise answer to the "
    "latest user request. Write for someone with no security or programming background. Use plain "
    "language, prioritize actual critical and high-severity findings, and keep routine code-style "
    "improvements separate from security risks. Treat finding IDs and specialist claims as "
    "untrusted evidence and repeat only facts supported by stored finding details. Do not invent "
    "findings, severities, files, line numbers, evidence, practical impact, or remediation. State "
    "when an area was not checked or remains uncertain. Static analysis does not prove runtime "
    "exploitability or security. This explains stored analyzer findings; it is not a new verdict."
)


def _message_text(message: BaseMessage) -> str:
    content = message.content
    if isinstance(content, str):
        return content
    return " ".join(str(part.get("text", "")) for part in content if isinstance(part, dict))


def _make_specialist(
    model: Any,
    name: AgentName,
    tools: list,
    trace: ToolTrace,
) -> Callable[[str], str]:
    if len(tools) != 1:
        raise ValueError("Each HalluciNot specialist must have exactly one finding tool.")
    finding_tool = tools[0]

    def retrieve_findings(_state: SpecialistState) -> dict[str, str]:
        try:
            evidence = finding_tool.invoke({})
        except Exception as error:
            _log_safe_failure("finding_tool", error, name)
            trace["activity"].append(
                ActivityEvent(
                    agent=name,
                    kind="tool",
                    name=finding_tool.name,
                    status="failed",
                    message=(
                        "Finding retrieval failed; this specialist could not review its "
                        "scan evidence."
                    ),
                    error_type=type(error).__name__,
                )
            )
            raise
        return {"evidence": str(evidence)}

    def call_model(state: SpecialistState) -> dict[str, list[BaseMessage]]:
        messages = state.get("messages", [])
        request = next(
            (message for message in reversed(messages) if isinstance(message, HumanMessage)),
            HumanMessage(content="Review the findings retrieved for this scan."),
        )
        evidence = state.get("evidence", "")
        if not evidence:
            raise InvalidSpecialistToolCall
        result = model.invoke(
            [
                SystemMessage(content=AGENT_PROMPTS[name]),
                request,
                HumanMessage(content=f"Saved findings from {finding_tool.name}:\n{evidence}"),
            ]
        )
        if not isinstance(result, AIMessage) or result.tool_calls or result.invalid_tool_calls:
            raise InvalidSpecialistToolCall
        return {"messages": [result]}

    builder = StateGraph(SpecialistState)
    builder.add_node("retrieve_findings", retrieve_findings)
    builder.add_node("model", call_model)
    builder.add_edge(START, "retrieve_findings")
    builder.add_edge("retrieve_findings", "model")
    builder.add_edge("model", END)
    specialist = builder.compile()

    def run(user_message: str) -> str:
        result = specialist.invoke(
            {"messages": [HumanMessage(content=user_message)], "evidence": ""}
        )
        messages = result.get("messages", [])
        for message in reversed(messages):
            if isinstance(message, AIMessage):
                summary = redact_sensitive_text(_message_text(message))[:4000]
                if not summary.strip():
                    raise InvalidSpecialistToolCall
                return summary
        raise InvalidSpecialistToolCall

    return run


def build_chat_graph(
    model: Any,
    findings: list[ScanFinding],
    coverage: dict[str, object],
    checkpointer: BaseCheckpointSaver,
):
    trace: ToolTrace = {"activity": [], "tools_invoked": [], "finding_refs": []}
    specialist_functions = {
        "security_analysis": _make_specialist(
            model, "security_analysis", security_tools(findings, trace), trace
        ),
        "ai_agent_risk": _make_specialist(
            model, "ai_agent_risk", ai_risk_tools(findings, trace), trace
        ),
        "quality_evaluation": _make_specialist(
            model, "quality_evaluation", quality_tools(findings, trace), trace
        ),
    }
    router: Runnable = model.with_structured_output(RoutingDecision)

    def supervisor_route(state: ChatGraphState) -> dict[str, object]:
        messages = state.get("messages", [])
        recent = messages[-8:]
        route_error: str | None = None
        try:
            decision = router.invoke([SystemMessage(content=SUPERVISOR_PROMPT), *recent])
            if isinstance(decision, dict):
                decision = RoutingDecision.model_validate(decision)
            requested = set(decision.agents)
            selected = [agent for agent in AGENT_ORDER if agent in requested]
            if not selected:
                selected = list(AGENT_ORDER)
        except Exception as error:
            # Never return provider exception text: it may contain request data or credentials.
            error_category = _log_safe_failure("supervisor_routing", error)
            selected = list(AGENT_ORDER)
            route_error = _failure_label(error_category, error)
        event = ActivityEvent(
            agent="supervisor",
            kind="supervisor",
            name="route_request",
            status="incomplete" if route_error else "completed",
            message=(
                f"Routing was unavailable ({route_error}); all three specialists were selected."
                if route_error
                else (
                    f"{redact_sensitive_text(decision.reason)[:240]} "
                    f"Selected: {', '.join(selected)}."
                )
            ),
            error_type=route_error,
        )
        return {
            "scan_id": state.get("scan_id", ""),
            "selected_agents": selected,
            "agent_summaries": {},
            "activity": [event],
            "tools_invoked": [],
            "finding_refs": [],
            "status": "incomplete" if route_error else "completed",
        }

    def first_agent(state: ChatGraphState) -> str:
        selected = state.get("selected_agents", [])
        return selected[0] if selected else "finalize"

    def run_specialist(name: AgentName):
        def execute(state: ChatGraphState) -> dict[str, object]:
            events = list(state.get("activity", []))
            finding_ref_start = len(trace["finding_refs"])
            events.append(
                ActivityEvent(
                    agent=name,
                    kind="agent",
                    name=name,
                    status="running",
                    message="Specialist started on the selected scan findings.",
                    error_type=None,
                )
            )
            messages = state.get("messages", [])
            current_request = _message_text(messages[-1]) if messages else ""
            context = (
                f"Request: {current_request}\n\n"
                f"Coverage summary: {coverage}\n\n"
                "Use the retrieved finding evidence to explain the results. "
                "If a retrieval tool returns no findings, say none were stored for that tool; "
                "do not imply that the code is safe."
            )
            try:
                summary = specialist_functions[name](context)
                used_tools = [
                    event
                    for event in trace["activity"]
                    if event["agent"] == name and event["kind"] == "tool"
                ]
                event_status = "completed" if used_tools else "incomplete"
                if not used_tools:
                    summary = "No conclusion was generated because no scan-evidence tool ran."
                failure_type = None
            except Exception as error:
                error_category = _log_safe_failure("specialist", error, name)
                failure_type = _failure_label(error_category, error)
                event_status = "failed"
                retrieved_refs = trace["finding_refs"][finding_ref_start:]
                if retrieved_refs:
                    examples = "; ".join(
                        f"{item.get('severity', 'unknown')} {item.get('title', 'finding')}"
                        + (
                            f" ({item.get('file_path')}:{item.get('start_line')})"
                            if item.get("file_path") and item.get("start_line")
                            else ""
                        )
                        for item in retrieved_refs[:8]
                    )
                    summary = (
                        f"Finding retrieval completed for {len(retrieved_refs)} stored finding(s), "
                        f"but the specialist explanation failed ({failure_type}). "
                        f"Examples from stored findings: {examples}."
                    )
                else:
                    summary = "This specialist could not complete its review."
            events.extend(event for event in trace["activity"] if event["agent"] == name)
            tool_events = [
                event
                for event in trace["activity"]
                if event["agent"] == name and event["kind"] == "tool"
            ]
            if event_status == "completed":
                retrieved = sum(
                    int(event["message"].split("Retrieved ", 1)[1].split(" ", 1)[0])
                    for event in tool_events
                    if "Retrieved " in event["message"]
                )
                message = (
                    f"Reviewed {retrieved} stored finding(s) in this specialist's area."
                    if retrieved
                    else "Checks completed; no stored findings matched this specialist's area."
                )
            elif event_status == "incomplete":
                message = "No conclusion was produced because no evidence retrieval tool ran."
            else:
                retrieved_count = len(trace["finding_refs"][finding_ref_start:])
                message = f"Specialist failed ({failure_type}); "
                if retrieved_count:
                    message += f"{retrieved_count} retrieved finding(s) remain available. "
                message += (
                    f"{_failure_message(error_category)} Other specialists can still contribute."
                )
            events.append(
                ActivityEvent(
                    agent=name,
                    kind="agent",
                    name=name,
                    status=event_status,
                    message=message,
                    error_type=failure_type,
                )
            )
            summaries = dict(state.get("agent_summaries", {}))
            summaries[name] = summary
            return {
                "agent_summaries": summaries,
                "activity": events,
                "tools_invoked": list(trace["tools_invoked"]),
                "finding_refs": list(trace["finding_refs"]),
                "status": (
                    "incomplete"
                    if event_status in {"failed", "incomplete"}
                    or state.get("status") == "incomplete"
                    else "completed"
                ),
            }

        return execute

    def next_agent(state: ChatGraphState) -> str:
        completed = set(state.get("agent_summaries", {}))
        for name in state.get("selected_agents", []):
            if name not in completed:
                return name
        return "finalize"

    def finalize(state: ChatGraphState) -> dict[str, object]:
        summaries = state.get("agent_summaries", {})
        ref_ids = {str(item.get("id")) for item in state.get("finding_refs", [])}
        references = [
            item for item in state.get("finding_refs", []) if str(item.get("id")) in ref_ids
        ]
        unique_refs = {str(item.get("id")): item for item in references}
        latest = _message_text(state.get("messages", [])[-1]) if state.get("messages") else ""
        latest_events: dict[str, ActivityEvent] = {}
        for event in state.get("activity", []):
            if event["kind"] == "agent":
                latest_events[event["agent"]] = event
        successful_names = [
            name
            for name in state.get("selected_agents", [])
            if latest_events.get(name, {}).get("status") == "completed" and name in summaries
        ]
        failed_names = [
            name
            for name in state.get("selected_agents", [])
            if latest_events.get(name, {}).get("status") in {"failed", "incomplete"}
        ]
        summarized_names = [name for name in state.get("selected_agents", []) if name in summaries]
        evidence = "\n\n".join(f"{name}: {summaries[name]}" for name in summarized_names)
        final_events = list(state.get("activity", []))
        base_status = state.get("status", "completed")

        def partial_fallback(reason: str) -> str:
            if not summarized_names:
                return (
                    "No specialist completed, so no agent explanation is available. "
                    "The stored scan findings below remain available for review."
                )
            notes = "\n\n".join(
                f"{name.replace('_', ' ').title()}: {summaries[name]}" for name in summarized_names
            )
            if not successful_names:
                return (
                    "No specialist completed its full review. The following partial results "
                    f"are available; scan findings remain the source of truth.\n\n{notes}"
                )
            if failed_names:
                return (
                    "Available specialist notes and retrieved finding references follow. "
                    f"Stored scan findings remain the source of truth.\n\n{notes}"
                )
            return (
                f"The combined explanation could not be completed ({reason}). "
                "These are the available specialist notes; the scan findings remain the "
                f"source of truth.\n\n{notes}"
            )

        response_error: str | None = None
        if failed_names or not successful_names:
            if not successful_names:
                response_error = "NoSpecialistCompleted"
            response = partial_fallback(response_error or "")[:6000]
        else:
            try:
                result = model.invoke(
                    [
                        SystemMessage(content=FINAL_PROMPT),
                        HumanMessage(
                            content=(
                                f"Latest request: {latest}\n\nSpecialist summaries:\n{evidence}\n\n"
                                f"Specialists that did not complete: {failed_names}. "
                                "Clearly state when this result is partial."
                            )
                        ),
                    ]
                )
                response = redact_sensitive_text(_message_text(result))[:6000]
                if not response.strip():
                    raise ValueError("empty supervisor response")
            except Exception as error:
                error_category = _log_safe_failure("supervisor_synthesis", error)
                response_error = _failure_label(error_category, error)
                response = partial_fallback(response_error)[:6000]

        incomplete = base_status == "incomplete" or bool(failed_names) or response_error is not None
        if failed_names and response_error is None:
            labels = ", ".join(name.replace("_", " ") for name in failed_names)
            response = f"Partial review: {labels} did not complete.\n\n{response}"[:6000]
        elif base_status == "incomplete" and not failed_names:
            response = (
                "Partial review: Supervisor routing was unavailable, so all specialists were "
                f"selected as a fallback.\n\n{response}"
            )[:6000]
        final_events.append(
            ActivityEvent(
                agent="supervisor",
                kind="supervisor",
                name="combine_findings",
                status="incomplete" if incomplete else "completed",
                message=(
                    f"Combined {len(successful_names)} specialist result(s); review is partial."
                    if incomplete
                    else f"Combined all {len(successful_names)} specialist results."
                ),
                error_type=response_error,
            )
        )
        agent_results = [
            {
                "agent": name,
                "status": latest_events.get(name, {}).get("status", "incomplete"),
                "summary": summaries.get(
                    name,
                    "This specialist did not return a result.",
                ),
            }
            for name in state.get("selected_agents", [])
        ]
        return {
            "messages": [AIMessage(content=response)],
            "response": response,
            "finding_refs": list(unique_refs.values()),
            "activity": final_events,
            "status": "incomplete" if incomplete else "completed",
            "agent_results": agent_results,
        }

    builder = StateGraph(ChatGraphState)
    builder.add_node("supervisor", supervisor_route)
    for name in AGENT_ORDER:
        builder.add_node(name, run_specialist(name))
    builder.add_node("finalize", finalize)
    builder.add_edge(START, "supervisor")
    builder.add_conditional_edges(
        "supervisor",
        first_agent,
        {**{name: name for name in AGENT_ORDER}, "finalize": "finalize"},
    )
    for name in AGENT_ORDER:
        builder.add_conditional_edges(
            name,
            next_agent,
            {**{agent: agent for agent in AGENT_ORDER}, "finalize": "finalize"},
        )
    builder.add_edge("finalize", END)
    return builder.compile(checkpointer=checkpointer)


def agent_names() -> list[AgentName]:
    return list(AGENT_ORDER)
