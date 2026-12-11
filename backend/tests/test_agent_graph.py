import json
from types import SimpleNamespace

from langchain_core.messages import AIMessage, HumanMessage
from langgraph.checkpoint.memory import InMemorySaver

from app.agent.graph import build_chat_graph
from app.agent.schemas import RoutingDecision
from app.agent.tools import ai_risk_tools, quality_tools, security_tools


class FakeModel:
    def __init__(
        self,
        agents,
        fail_agents=None,
        fail_after_tool_agents=None,
        fail_route=False,
        fail_synthesis=False,
        fail_exceptions=None,
        invalid_tool_agents=None,
    ):
        self.agents = agents
        self.fail_agents = set(fail_agents or [])
        self.fail_after_tool_agents = set(fail_after_tool_agents or [])
        self.fail_route = fail_route
        self.fail_synthesis = fail_synthesis
        self.fail_exceptions = dict(fail_exceptions or {})
        self.invalid_tool_agents = set(invalid_tool_agents or [])
        self.synthesis_calls = 0
        self.specialist_calls = []
        self.route_inputs = []

    def with_structured_output(self, _schema):
        return self

    def invoke(self, messages):
        prompt = messages[0].content
        if isinstance(prompt, str) and "Supervisor. Select specialists" in prompt:
            self.route_inputs.append([message.content for message in messages])
            if self.fail_route:
                raise RuntimeError("synthetic routing failure")
            if len(messages) == 2 and "security only" in messages[-1].content:
                return RoutingDecision(agents=["security_analysis"], reason="Security question")
            return RoutingDecision(
                agents=self.agents,
                reason="Complete audit" if len(self.agents) == 3 else "Focused review",
            )
        if isinstance(prompt, str) and "Supervisor. Combine specialist summaries" in prompt:
            self.synthesis_calls += 1
            if self.fail_synthesis:
                raise RuntimeError("synthetic synthesis failure")
            return AIMessage(content="Combined stored finding summaries.")

        agent_by_prompt = {
            "You are the Security Analysis Agent.": "security_analysis",
            "You are the AI Agent Risk Agent.": "ai_agent_risk",
            "You are the Code Quality and Evaluation Agent.": "quality_evaluation",
        }
        agent = next(
            (
                name
                for prefix, name in agent_by_prompt.items()
                if isinstance(prompt, str) and prompt.startswith(prefix)
            ),
            None,
        )
        if agent is None:
            raise AssertionError("unexpected model call")
        self.specialist_calls.append(agent)
        if agent in self.fail_exceptions:
            raise self.fail_exceptions[agent]
        if agent in self.fail_agents or agent in self.fail_after_tool_agents:
            raise RuntimeError("synthetic provider failure")
        if agent in self.invalid_tool_agents:
            return AIMessage(
                content="",
                invalid_tool_calls=[
                    {
                        "name": "unexpected-tool",
                        "args": "{malformed arguments",
                        "id": "invalid-tool-call",
                        "error": "Arguments could not be parsed.",
                    }
                ],
            )
        return AIMessage(content="Stored findings were reviewed.")


def make_finding():
    return {
        "id": "9ff570e2-179d-4afb-8adc-b7de68d17c20",
        "category": "security",
        "rule_id": "python.dynamic-evaluation",
        "title": "Dynamic evaluation",
        "severity": "high",
        "confidence": "high",
        "classification": "detected_pattern",
        "description": "Direct eval call.",
        "remediation": "Avoid evaluating untrusted strings.",
        "file_path": "agent.py",
        "start_line": 7,
        "end_line": 7,
        "evidence": "eval(user_input)",
        "source_tool": "hallucinot",
    }


def make_categorized_finding(category: str, rule_id: str, source_tool: str = "hallucinot"):
    return {**make_finding(), "category": category, "rule_id": rule_id, "source_tool": source_tool}


def test_specialist_tools_select_scan_findings_by_actual_categories_and_rule_ids():
    findings = [
        make_categorized_finding("code_quality", "ruff.F401", "ruff"),
        make_categorized_finding("evaluation_testing", "tests.missing"),
        make_categorized_finding("security", "bandit.B602", "bandit"),
        make_categorized_finding("security", "dependency.vulnerable", "pip-audit"),
        make_categorized_finding("agent_safety", "agent.shell-tool"),
    ]

    def selected(tool_factory):
        trace = {"activity": [], "tools_invoked": [], "finding_refs": []}
        tool = tool_factory(findings, trace)[0]
        payload = json.loads(tool.invoke({}))
        return payload["findings"]

    assert {item["rule_id"] for item in selected(quality_tools)} == {
        "ruff.F401",
        "tests.missing",
    }
    assert {item["rule_id"] for item in selected(security_tools)} == {
        "bandit.B602",
        "dependency.vulnerable",
    }
    assert {item["rule_id"] for item in selected(ai_risk_tools)} == {"agent.shell-tool"}


def test_full_audit_routes_all_agents_and_runs_each_dedicated_tool_once():
    model = FakeModel(["security_analysis", "ai_agent_risk", "quality_evaluation"])
    graph = build_chat_graph(
        model,
        [make_finding()],
        {"overall_status": "completed"},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "scan-1"},
        {"configurable": {"thread_id": "full-audit"}},
    )

    assert result["selected_agents"] == ["security_analysis", "ai_agent_risk", "quality_evaluation"]
    assert {event["agent"] for event in result["activity"] if event["kind"] == "tool"} == {
        "security_analysis",
        "ai_agent_risk",
        "quality_evaluation",
    }
    assert result["tools_invoked"] == [
        "get_security_findings",
        "get_ai_agent_risk_findings",
        "get_quality_and_reliability_findings",
    ]
    assert result["finding_refs"][0]["rule_id"] == "python.dynamic-evaluation"
    assert result["status"] == "completed"
    assert result["response"] == "Combined stored finding summaries."
    assert result["activity"][-1]["name"] == "combine_findings"
    assert result["activity"][-1]["status"] == "completed"
    assert model.specialist_calls == [
        "security_analysis",
        "ai_agent_risk",
        "quality_evaluation",
    ]
    assert model.synthesis_calls == 1
    assert {item["agent"] for item in result["agent_results"]} == set(result["selected_agents"])
    assert all(
        item["status"] == "completed" and item["summary"] for item in result["agent_results"]
    )


def test_narrow_request_conditionally_routes_only_security_agent():
    graph = build_chat_graph(
        FakeModel(["security_analysis"]), [make_finding()], {}, InMemorySaver()
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="security only: explain eval")], "scan_id": "scan-1"},
        {"configurable": {"thread_id": "narrow-audit"}},
    )

    assert result["selected_agents"] == ["security_analysis"]
    assert result["tools_invoked"] == ["get_security_findings"]
    assert {event["agent"] for event in result["activity"] if event["kind"] == "tool"} == {
        "security_analysis"
    }


def test_zero_findings_are_a_completed_check_without_fabricated_references():
    graph = build_chat_graph(
        FakeModel(["security_analysis", "ai_agent_risk", "quality_evaluation"]),
        [],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "empty"},
        {"configurable": {"thread_id": "empty-results"}},
    )

    specialists = [
        event
        for event in result["activity"]
        if event["kind"] == "agent" and event["status"] != "running"
    ]
    assert all(event["status"] == "completed" for event in specialists)
    assert result["finding_refs"] == []
    assert result["tools_invoked"] == [
        "get_security_findings",
        "get_ai_agent_risk_findings",
        "get_quality_and_reliability_findings",
    ]
    assert result["status"] == "completed"


def test_one_specialist_failure_preserves_other_results_and_marks_partial():
    model = FakeModel(
        ["security_analysis", "ai_agent_risk", "quality_evaluation"],
        fail_agents={"quality_evaluation"},
    )
    graph = build_chat_graph(
        model,
        [make_finding()],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "partial"},
        {"configurable": {"thread_id": "one-failure"}},
    )

    assert result["status"] == "incomplete"
    assert "Partial review: quality evaluation did not complete" in result["response"]
    assert "could not complete its review" in result["response"]
    assert model.synthesis_calls == 0
    assert result["finding_refs"][0]["rule_id"] == "python.dynamic-evaluation"
    failed = next(
        event
        for event in result["activity"]
        if event["agent"] == "quality_evaluation"
        and event["kind"] == "agent"
        and event["status"] == "failed"
    )
    assert failed["error_type"] == "RuntimeError"
    assert result["activity"][-1]["status"] == "incomplete"


def test_specialist_narrative_failure_after_retrieval_preserves_actual_findings():
    graph = build_chat_graph(
        FakeModel(
            ["security_analysis", "ai_agent_risk", "quality_evaluation"],
            fail_after_tool_agents={"quality_evaluation"},
        ),
        [
            make_categorized_finding("code_quality", "ruff.F401", "ruff"),
            {
                **make_finding(),
                "id": "e094455c-0d99-42f2-b81c-98c02bfafcad",
            },
        ],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "partial"},
        {"configurable": {"thread_id": "quality-narrative-failure"}},
    )

    assert result["status"] == "incomplete"
    assert {item["rule_id"] for item in result["finding_refs"]} == {
        "ruff.F401",
        "python.dynamic-evaluation",
    }
    quality = next(
        event
        for event in result["activity"]
        if event["agent"] == "quality_evaluation"
        and event["kind"] == "agent"
        and event["status"] == "failed"
    )
    assert "1 retrieved finding(s) remain available" in quality["message"]


def test_all_specialists_failing_returns_an_honest_empty_assessment():
    model = FakeModel(
        ["security_analysis", "ai_agent_risk", "quality_evaluation"],
        fail_agents={"security_analysis", "ai_agent_risk", "quality_evaluation"},
    )
    graph = build_chat_graph(model, [make_finding()], {}, InMemorySaver())
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "failed"},
        {"configurable": {"thread_id": "all-fail"}},
    )

    assert result["status"] == "incomplete"
    assert "No specialist completed" in result["response"]
    assert result["finding_refs"][0]["id"] == make_finding()["id"]
    assert result["tools_invoked"] == [
        "get_security_findings",
        "get_ai_agent_risk_findings",
        "get_quality_and_reliability_findings",
    ]
    assert model.synthesis_calls == 0
    assert result["activity"][-1]["error_type"] == "NoSpecialistCompleted"


def test_supervisor_synthesis_failure_preserves_completed_specialist_notes():
    graph = build_chat_graph(
        FakeModel(
            ["security_analysis", "ai_agent_risk", "quality_evaluation"],
            fail_synthesis=True,
        ),
        [make_finding()],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "synthesis"},
        {"configurable": {"thread_id": "synthesis-fail"}},
    )

    assert result["status"] == "incomplete"
    assert "could not be completed (RuntimeError)" in result["response"]
    assert "Security Analysis" in result["response"]
    assert result["finding_refs"][0]["rule_id"] == "python.dynamic-evaluation"


def test_supervisor_routing_failure_falls_back_to_all_specialists_and_marks_partial():
    graph = build_chat_graph(
        FakeModel(["security_analysis", "ai_agent_risk", "quality_evaluation"], fail_route=True),
        [make_finding()],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "route"},
        {"configurable": {"thread_id": "route-fail"}},
    )

    assert result["selected_agents"] == ["security_analysis", "ai_agent_risk", "quality_evaluation"]
    assert result["status"] == "incomplete"
    assert result["activity"][0]["error_type"] == "RuntimeError"


def test_provider_rate_limit_is_diagnosed_without_logging_provider_text(caplog):
    class APIStatusError(Exception):
        status_code = 429
        response = SimpleNamespace(headers={"retry-after": "3"})

    secret_text = "synthetic provider body with api_key=do-not-log"
    graph = build_chat_graph(
        FakeModel(
            ["security_analysis", "ai_agent_risk", "quality_evaluation"],
            fail_exceptions={"quality_evaluation": APIStatusError(secret_text)},
        ),
        [make_finding()],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "limited"},
        {"configurable": {"thread_id": "rate-limited-provider"}},
    )

    assert result["status"] == "incomplete"
    assert {(item["agent"], item["status"]) for item in result["agent_results"]} == {
        ("security_analysis", "completed"),
        ("ai_agent_risk", "completed"),
        ("quality_evaluation", "failed"),
    }
    assert "provider_rate_limit" in caplog.text
    assert "http_status=429" in caplog.text
    assert "retry_after_seconds=3" in caplog.text
    assert "do-not-log" not in caplog.text
    failed = next(item for item in result["agent_results"] if item["status"] == "failed")
    assert failed["summary"]
    event = next(
        event
        for event in result["activity"]
        if event["kind"] == "agent" and event["status"] == "failed"
    )
    assert event["error_type"] == "ProviderRateLimit"
    assert "rate limit" in event["message"]


def test_provider_timeout_is_classified_without_logging_exception_message(caplog):
    model = FakeModel(
        ["security_analysis"],
        fail_exceptions={
            "security_analysis": TimeoutError("synthetic request body must not be logged")
        },
    )
    graph = build_chat_graph(model, [make_finding()], {}, InMemorySaver())
    result = graph.invoke(
        {"messages": [HumanMessage(content="security only: explain eval")], "scan_id": "timeout"},
        {"configurable": {"thread_id": "provider-timeout"}},
    )

    assert result["status"] == "incomplete"
    assert "category=provider_timeout" in caplog.text
    assert "synthetic request body" not in caplog.text


def test_invalid_tool_arguments_never_count_as_a_completed_specialist():
    graph = build_chat_graph(
        FakeModel(["security_analysis"], invalid_tool_agents={"security_analysis"}),
        [make_finding()],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="security only: explain eval")], "scan_id": "bad-tool"},
        {"configurable": {"thread_id": "invalid-tool-arguments"}},
    )

    specialist = next(
        event
        for event in reversed(result["activity"])
        if event["kind"] == "agent"
        and event["agent"] == "security_analysis"
        and event["status"] != "running"
    )
    assert specialist["status"] == "failed"
    assert specialist["error_type"] == "InvalidToolResponse"
    assert result["tools_invoked"] == ["get_security_findings"]
    tool_event = next(event for event in result["activity"] if event["kind"] == "tool")
    assert tool_event["status"] == "completed"
    assert result["status"] == "incomplete"
