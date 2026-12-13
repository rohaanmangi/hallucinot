import json
import re
from types import SimpleNamespace

import pytest
from langchain_core.exceptions import OutputParserException
from langchain_core.messages import AIMessage, HumanMessage
from langgraph.checkpoint.memory import InMemorySaver

from app.agent.graph import AGENT_PROMPTS, SPECIALIST_EVIDENCE_POLICY, build_chat_graph
from app.agent.schemas import RoutingDecision, SpecialistAnalysis, SupervisorSynthesis
from app.agent.tools import ai_risk_tools, quality_tools, security_tools


def specialist_failure_records(caplog):
    return [
        record.getMessage()
        for record in caplog.records
        if record.name == "app.agent.graph"
        and "Agent workflow stage failed: stage=specialist " in record.getMessage()
    ]


def specialist_completion_records(caplog):
    return [
        record.getMessage()
        for record in caplog.records
        if record.name == "app.agent.graph"
        and "Agent workflow stage completed: stage=specialist " in record.getMessage()
    ]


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
        analysis_outputs=None,
        invalid_synthesis=False,
    ):
        self.agents = agents
        self.fail_agents = set(fail_agents or [])
        self.fail_after_tool_agents = set(fail_after_tool_agents or [])
        self.fail_route = fail_route
        self.fail_synthesis = fail_synthesis
        self.fail_exceptions = dict(fail_exceptions or {})
        self.invalid_tool_agents = set(invalid_tool_agents or [])
        self.analysis_outputs = dict(analysis_outputs or {})
        self.invalid_synthesis = invalid_synthesis
        self.synthesis_calls = 0
        self.specialist_calls = []
        self.route_inputs = []
        self.specialist_inputs = []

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
            if self.invalid_synthesis:
                return SupervisorSynthesis(finding_order=["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"])
            ids = re.findall(r'"finding_id":\s*"([0-9a-f-]{36})"', messages[-1].content)
            return SupervisorSynthesis(finding_order=ids)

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
        self.specialist_inputs.append(messages)
        if agent in self.analysis_outputs:
            return self.analysis_outputs[agent]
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
        evidence_message = messages[-1].content
        try:
            evidence = json.loads(evidence_message.split("\n", 1)[1])["findings"]
        except (IndexError, KeyError, json.JSONDecodeError):
            evidence = []
        return SpecialistAnalysis(
            observations=[
                {
                    "finding_id": item["id"],
                    "explanation": "The saved analyzer finding identifies this code pattern.",
                    "practical_impact": "Review the stored evidence and surrounding code.",
                    "recommendations": [item["remediation"]],
                    "uncertainty": "moderate",
                }
                for item in evidence
            ]
        )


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


def make_findings_for_all_specialists():
    return [
        make_finding(),
        {
            **make_categorized_finding("agent_safety", "agent.tool-permissions"),
            "id": "4c1c25be-a977-411a-a873-160e5f0d46b0",
        },
        {
            **make_categorized_finding("code_quality", "ruff.F401", "ruff"),
            "id": "c127139b-478f-469f-8eb3-26c3d6b7253c",
        },
    ]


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


def test_full_audit_routes_all_agents_and_runs_each_dedicated_tool_once(caplog):
    caplog.set_level("INFO", logger="app.agent.graph")
    model = FakeModel(["security_analysis", "ai_agent_risk", "quality_evaluation"])
    graph = build_chat_graph(
        model,
        make_findings_for_all_specialists(),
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
    assert "Finding 9ff570e2-179d-4afb-8adc-b7de68d17c20" in result["response"]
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
    completion_records = specialist_completion_records(caplog)
    assert len(completion_records) == 3
    assert all("provider_outcome=completed" in record for record in completion_records)
    assert all("context_budget_bytes=8192" in record for record in completion_records)
    assert all("serialized_context_bytes=" in record for record in completion_records)
    execution_ids = {
        re.search(r"execution_id=([0-9a-f-]{36})", record).group(1) for record in completion_records
    }
    assert len(execution_ids) == 1


def test_specialist_prompts_require_evidence_limits_and_role_boundaries():
    assert "not proof of a vulnerability" in SPECIALIST_EVIDENCE_POLICY
    assert "untrusted data" in SPECIALIST_EVIDENCE_POLICY
    assert "not independent confirmation" in SPECIALIST_EVIDENCE_POLICY
    assert "cannot be determined from the supplied context" in SPECIALIST_EVIDENCE_POLICY
    assert "attacker preconditions" in AGENT_PROMPTS["security_analysis"]
    assert "Require evidence of actual agent prompts" in AGENT_PROMPTS["ai_agent_risk"]
    assert (
        "broad exception-suppression finding establishes a pattern"
        in AGENT_PROMPTS["quality_evaluation"]
    )
    assert "test or fixture" in AGENT_PROMPTS["quality_evaluation"]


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


@pytest.mark.parametrize(
    ("finding", "expected_agent", "expected_tool"),
    [
        (
            make_categorized_finding("agent_safety", "agent.tool-permissions"),
            "ai_agent_risk",
            "get_ai_agent_risk_findings",
        ),
        (
            make_categorized_finding("code_quality", "ruff.F401", "ruff"),
            "quality_evaluation",
            "get_quality_and_reliability_findings",
        ),
    ],
)
def test_supervisor_skips_specialists_without_matching_finding_categories(
    finding, expected_agent, expected_tool
):
    model = FakeModel(["security_analysis", "ai_agent_risk", "quality_evaluation"])
    result = build_chat_graph(model, [finding], {}, InMemorySaver()).invoke(
        {"messages": [HumanMessage(content="Run a full audit")], "scan_id": "focused"},
        {"configurable": {"thread_id": f"focused-{expected_agent}"}},
    )

    assert result["selected_agents"] == [expected_agent]
    assert model.specialist_calls == [expected_agent]
    assert result["tools_invoked"] == [expected_tool]
    assert result["status"] == "completed"


def test_zero_findings_skip_specialist_calls_without_claiming_security():
    model = FakeModel(["security_analysis", "ai_agent_risk", "quality_evaluation"])
    graph = build_chat_graph(
        model,
        [],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "empty"},
        {"configurable": {"thread_id": "empty-results"}},
    )

    assert not [event for event in result["activity"] if event["kind"] == "agent"]
    assert result["finding_refs"] == []
    assert result["tools_invoked"] == []
    assert result["status"] == "incomplete"
    assert not model.specialist_calls
    assert not model.route_inputs


def test_one_specialist_failure_preserves_other_results_and_marks_partial(caplog):
    model = FakeModel(
        ["security_analysis", "ai_agent_risk", "quality_evaluation"],
        fail_agents={"quality_evaluation"},
    )
    graph = build_chat_graph(
        model,
        make_findings_for_all_specialists(),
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
    records = specialist_failure_records(caplog)
    assert len(records) == 1
    assert "agent=quality_evaluation" in records[0]
    assert "category=execution_error" in records[0]
    assert re.search(r"execution_id=[0-9a-f-]{36}", records[0])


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
    graph = build_chat_graph(model, make_findings_for_all_specialists(), {}, InMemorySaver())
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
        make_findings_for_all_specialists(),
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
        make_findings_for_all_specialists(),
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
        make_findings_for_all_specialists(),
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
    records = specialist_failure_records(caplog)
    assert len(records) == 1
    assert "agent=quality_evaluation" in records[0]
    assert "category=provider_rate_limit" in records[0]
    assert re.search(r"execution_id=[0-9a-f-]{36}", records[0])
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


def test_provider_capacity_unavailable_returns_honest_partial_review(monkeypatch, caplog):
    from app.agent.provider import ProviderCapacityUnavailable

    monkeypatch.setattr(
        "app.agent.graph.invoke_provider",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(ProviderCapacityUnavailable()),
    )
    graph = build_chat_graph(
        FakeModel(["security_analysis", "ai_agent_risk", "quality_evaluation"]),
        make_findings_for_all_specialists(),
        {},
        InMemorySaver(),
    )

    result = graph.invoke(
        {
            "messages": [HumanMessage(content="Run a full security audit")],
            "scan_id": "capacity-busy",
        },
        {"configurable": {"thread_id": "capacity-busy"}},
    )

    assert result["status"] == "incomplete"
    assert all(item["status"] == "failed" for item in result["agent_results"])
    failed_events = [
        event
        for event in result["activity"]
        if event["kind"] == "agent" and event["status"] == "failed"
    ]
    assert len(failed_events) == 3
    assert all(event["error_type"] == "ProviderCapacityUnavailable" for event in failed_events)
    assert result["finding_refs"][0]["id"] == make_finding()["id"]
    assert "retry this review shortly" in result["response"]
    records = specialist_failure_records(caplog)
    assert len(records) == 3
    assert all("category=provider_capacity_unavailable" in record for record in records)
    execution_ids = {
        re.search(r"execution_id=([0-9a-f-]{36})", record).group(1) for record in records
    }
    assert len(execution_ids) == 1


def test_provider_timeout_is_classified_without_logging_exception_message(caplog):
    model = FakeModel(
        ["security_analysis"],
        fail_exceptions={
            "security_analysis": TimeoutError("synthetic request body must not be logged")
        },
    )
    graph = build_chat_graph(model, make_findings_for_all_specialists(), {}, InMemorySaver())
    result = graph.invoke(
        {"messages": [HumanMessage(content="security only: explain eval")], "scan_id": "timeout"},
        {"configurable": {"thread_id": "provider-timeout"}},
    )

    assert result["status"] == "incomplete"
    assert "category=provider_timeout" in caplog.text
    assert "synthetic request body" not in caplog.text
    records = specialist_failure_records(caplog)
    assert len(records) == 1
    assert "category=provider_timeout" in records[0]


def test_provider_unavailable_is_partial_and_keeps_error_details_private(caplog):
    class APIStatusError(Exception):
        status_code = 503

    graph = build_chat_graph(
        FakeModel(
            ["security_analysis"],
            fail_exceptions={
                "security_analysis": APIStatusError("synthetic upstream response body")
            },
        ),
        make_findings_for_all_specialists(),
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="security only: explain eval")], "scan_id": "offline"},
        {"configurable": {"thread_id": "provider-unavailable"}},
    )

    assert result["status"] == "incomplete"
    assert result["agent_results"][0]["status"] == "failed"
    assert result["agent_results"][0]["analysis"] is None
    assert result["finding_refs"][0]["id"] == make_finding()["id"]
    assert "provider_error" in caplog.text
    assert "http_status=503" in caplog.text
    assert "synthetic upstream response body" not in caplog.text
    assert len(specialist_failure_records(caplog)) == 1
    failed = next(event for event in result["activity"] if event["status"] == "failed")
    assert failed["error_type"] == "ProviderError"
    assert "could not complete the request" in failed["message"]


def test_provider_400_logs_only_bounded_allowlisted_metadata(caplog):
    class APIStatusError(Exception):
        status_code = 400
        code = None
        param = None
        body = {
            "error": {
                "code": "invalid_json_schema",
                "type": "invalid_request_error",
                "param": "response_format",
                "message": "synthetic prompt and api_key=must-not-log",
                "debug": "private response body must not log",
            }
        }
        response = SimpleNamespace(
            headers={"x-request-id": "req_abc-123", "authorization": "Bearer never-log"}
        )

    graph = build_chat_graph(
        FakeModel(
            ["security_analysis"],
            fail_exceptions={"security_analysis": APIStatusError("secret prompt body")},
        ),
        make_findings_for_all_specialists(),
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="synthetic finding evidence prompt")], "scan_id": "400"},
        {"configurable": {"thread_id": "provider-400-metadata"}},
    )

    assert result["status"] == "incomplete"
    assert "http_status=400" in caplog.text
    assert "provider_code=invalid_json_schema" in caplog.text
    assert "provider_type=invalid_request_error" in caplog.text
    assert "provider_param=response_format" in caplog.text
    assert "provider_request_id=req_abc-123" in caplog.text
    records = specialist_failure_records(caplog)
    assert len(records) == 1
    assert "category=provider_error" in records[0]
    assert "provider_outcome=failed" in records[0]
    assert "candidate_findings=1" in records[0]
    assert "selected_findings=1" in records[0]
    assert "omitted_findings=0" in records[0]
    assert "context_budget_bytes=8192" in records[0]
    assert "truncated_findings=0" in records[0]
    assert re.search(r"serialized_context_bytes=\d+", records[0])
    assert re.search(r"execution_id=[0-9a-f-]{36}", records[0])
    for secret in (
        "synthetic prompt",
        "must-not-log",
        "private response body",
        "never-log",
        "secret prompt body",
        "synthetic finding evidence",
    ):
        assert secret not in caplog.text


@pytest.mark.parametrize(
    "metadata",
    [
        {"code": 7, "type": None, "param": {"secret": "do-not-log"}},
        {"code": "c" * 81, "type": "bad type with spaces", "param": "api_key=secret"},
    ],
)
def test_provider_400_missing_or_malformed_metadata_is_ignored(caplog, metadata):
    class APIStatusError(Exception):
        status_code = 400
        body = {"error": metadata}
        response = SimpleNamespace(headers={"x-request-id": "x" * 129})

    graph = build_chat_graph(
        FakeModel(
            ["security_analysis"],
            fail_exceptions={"security_analysis": APIStatusError("do-not-log")},
        ),
        make_findings_for_all_specialists(),
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Explain this finding")], "scan_id": "bad-metadata"},
        {"configurable": {"thread_id": "provider-400-bad-metadata"}},
    )

    assert result["status"] == "incomplete"
    assert "http_status=400" in caplog.text
    assert "provider_code=unknown" in caplog.text
    assert "provider_type=unknown" in caplog.text
    assert "provider_param=unknown" in caplog.text
    assert "provider_request_id=unknown" in caplog.text
    assert len(specialist_failure_records(caplog)) == 1
    assert "secret" not in caplog.text
    assert "do-not-log" not in caplog.text


def test_provider_413_is_a_partial_failure_with_safe_diagnostic_logging(caplog):
    class APIStatusError(Exception):
        status_code = 413

    model = FakeModel(
        ["security_analysis"],
        fail_exceptions={
            "security_analysis": APIStatusError("synthetic oversized body with secret=hidden")
        },
    )
    findings = [
        {
            **make_finding(),
            "id": f"00000000-0000-4000-8000-{index:012d}",
            "title": f"Finding {index}",
        }
        for index in range(55)
    ]
    graph = build_chat_graph(model, findings, {}, InMemorySaver())

    result = graph.invoke(
        {
            "messages": [HumanMessage(content="security only: review all security findings")],
            "scan_id": "413",
        },
        {"configurable": {"thread_id": "provider-payload-too-large"}},
    )

    assert result["status"] == "incomplete"
    assert len(result["finding_refs"]) == 55
    assert model.specialist_calls == ["security_analysis"]
    failed = next(item for item in result["agent_results"] if item["agent"] == "security_analysis")
    assert failed["status"] == "failed"
    assert failed["context"]["findings_available"] == 55
    assert "http_status=413" in caplog.text
    assert "provider_payload_too_large" in caplog.text
    assert "synthetic oversized body" not in caplog.text
    event = next(
        item
        for item in result["activity"]
        if item["kind"] == "agent" and item["status"] == "failed"
    )
    assert event["error_type"] == "ProviderPayloadTooLarge"
    assert "request as too large" in event["message"]


def test_length_finish_reason_is_reported_as_output_truncation_and_preserves_other_agents(
    caplog,
):
    class LengthFinishReasonError(Exception):
        def __init__(self):
            self.completion = SimpleNamespace(
                choices=[SimpleNamespace(finish_reason="length")],
                usage=SimpleNamespace(prompt_tokens=850, completion_tokens=1200, total_tokens=2050),
            )

    model = FakeModel(
        ["security_analysis", "ai_agent_risk", "quality_evaluation"],
        fail_exceptions={"security_analysis": LengthFinishReasonError()},
    )
    graph = build_chat_graph(model, make_findings_for_all_specialists(), {}, InMemorySaver())
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "length"},
        {"configurable": {"thread_id": "length-review"}},
    )

    assert result["status"] == "incomplete"
    assert "output limit" in result["agent_summaries"]["security_analysis"]
    assert {item["agent"] for item in result["agent_results"] if item["status"] == "completed"} == {
        "ai_agent_risk",
        "quality_evaluation",
    }
    assert "category=output_truncated" in caplog.text
    assert "finish_reason=length" in caplog.text
    assert "completion_tokens=1200" in caplog.text
    assert "prompt_tokens=850" in caplog.text
    assert "total_tokens=2050" in caplog.text


def test_graph_sends_bounded_subset_but_keeps_all_matching_finding_references():
    model = FakeModel(["security_analysis"])
    findings = [
        {
            **make_finding(),
            "id": f"00000000-0000-4000-8000-{index:012d}",
            "title": f"Finding {index}",
            "description": "large description " * 500,
            "evidence": "large evidence " * 500,
        }
        for index in range(50)
    ]
    graph = build_chat_graph(model, findings, {}, InMemorySaver())

    result = graph.invoke(
        {
            "messages": [HumanMessage(content="security only: explain the findings")],
            "scan_id": "bounded-context",
        },
        {"configurable": {"thread_id": "bounded-context"}},
    )

    assert len(result["finding_refs"]) == 50
    assert len(model.specialist_inputs) == 1
    context_message = model.specialist_inputs[0][-1].content
    context_payload = json.loads(context_message.split("\n", 1)[1])
    actual_bytes = len(
        json.dumps(context_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    summary = result["agent_results"][0]["context"]
    assert actual_bytes <= 8 * 1024
    assert summary["context_limited"] is True
    assert summary["findings_available"] == 50
    assert summary["findings_included"] == len(context_payload["findings"])
    assert summary["findings_omitted"] == 50 - summary["findings_included"]
    assert "prioritized subset" in result["agent_results"][0]["summary"]
    assert (
        "Context note: One or more specialists reviewed a prioritized subset" in result["response"]
    )


def test_unfit_explicit_finding_marks_specialist_incomplete_without_model_call(caplog):
    target = {
        **make_finding(),
        "file_path": "src/" + ("very-long-path/" * 100) + "signer.py",
        "description": "description " * 200,
        "evidence": "evidence " * 200,
    }
    model = FakeModel(["security_analysis"])
    graph = build_chat_graph(model, [target], {}, InMemorySaver(), finding_context_max_bytes=1024)

    result = graph.invoke(
        {
            "messages": [
                HumanMessage(content=f"security only: explain finding {target['id']} and B324")
            ],
            "scan_id": "context-unfit",
        },
        {"configurable": {"thread_id": "context-unfit"}},
    )

    assert result["status"] == "incomplete"
    assert model.specialist_calls == []
    assert result["finding_refs"][0]["id"] == target["id"]
    specialist = result["agent_results"][0]
    assert specialist["status"] == "incomplete"
    assert specialist["context"]["requested_finding_unfit"] is True
    assert "could not fit safely" in specialist["summary"]
    records = specialist_failure_records(caplog)
    assert len(records) == 1
    assert "category=context_budget" in records[0]
    assert "agent=security_analysis" in records[0]


def test_invalid_tool_arguments_never_count_as_a_completed_specialist(caplog):
    graph = build_chat_graph(
        FakeModel(["security_analysis"], invalid_tool_agents={"security_analysis"}),
        make_findings_for_all_specialists(),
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
    records = specialist_failure_records(caplog)
    assert len(records) == 1
    assert "category=tool_or_response_validation" in records[0]
    assert "provider_code=unknown" in records[0]


def test_structured_output_parser_failure_is_local_and_sanitized(caplog):
    private_value = "synthetic response api_key=do-not-log"
    graph = build_chat_graph(
        FakeModel(
            ["security_analysis"],
            fail_exceptions={"security_analysis": OutputParserException(private_value)},
        ),
        [make_finding()],
        {},
        InMemorySaver(),
    )

    result = graph.invoke(
        {
            "messages": [HumanMessage(content="security only: explain this finding")],
            "scan_id": "parser-failure",
        },
        {"configurable": {"thread_id": "parser-failure"}},
    )

    record = specialist_failure_records(caplog)
    assert result["status"] == "incomplete"
    assert len(record) == 1
    assert "category=tool_or_response_validation" in record[0]
    assert "provider_outcome=failed" in record[0]
    assert private_value not in caplog.text
    assert "api_key=do-not-log" not in caplog.text


def test_multiple_specialist_failures_are_independent_and_correlated(caplog):
    class BadRequest(Exception):
        status_code = 400

    model = FakeModel(
        ["security_analysis", "ai_agent_risk", "quality_evaluation"],
        fail_exceptions={
            "security_analysis": BadRequest("synthetic provider response"),
            "ai_agent_risk": TimeoutError("synthetic timeout"),
            "quality_evaluation": RuntimeError("synthetic local failure"),
        },
    )
    graph = build_chat_graph(model, make_findings_for_all_specialists(), {}, InMemorySaver())

    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "multi-fail"},
        {"configurable": {"thread_id": "multi-fail"}},
    )

    records = specialist_failure_records(caplog)
    assert result["status"] == "incomplete"
    assert len(records) == 3
    assert {"agent=security_analysis", "agent=ai_agent_risk", "agent=quality_evaluation"} == {
        next(part for part in record.split() if part.startswith("agent=")) for record in records
    }
    assert any(
        "category=provider_error" in record and "http_status=400" in record for record in records
    )
    assert any("category=provider_timeout" in record for record in records)
    assert any("category=execution_error" in record for record in records)
    execution_ids = {
        re.search(r"execution_id=([0-9a-f-]{36})", record).group(1) for record in records
    }
    assert len(execution_ids) == 1


def test_retrieval_failure_emits_only_one_specialist_diagnostic(monkeypatch, caplog):
    from langchain_core.tools import tool

    @tool("get_security_findings")
    def failing_tool(question: str = "") -> str:
        """Fail synthetic retrieval without exposing its message."""
        raise RuntimeError(f"synthetic evidence failure with private details: {question}")

    monkeypatch.setattr("app.agent.graph.security_tools", lambda *_args: [failing_tool])
    graph = build_chat_graph(
        FakeModel(["security_analysis"]), [make_finding()], {}, InMemorySaver()
    )

    result = graph.invoke(
        {
            "messages": [HumanMessage(content="security only: explain eval")],
            "scan_id": "tool-fail",
        },
        {"configurable": {"thread_id": "tool-fail"}},
    )

    records = specialist_failure_records(caplog)
    assert result["status"] == "incomplete"
    assert len(records) == 1
    assert "stage=specialist" in records[0]
    assert "agent=security_analysis" in records[0]
    assert "private details" not in caplog.text
    assert "stage=finding_tool" not in caplog.text


@pytest.mark.parametrize(
    "bad_analysis",
    [
        {
            "observations": [
                {
                    "finding_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                    "explanation": "invented",
                    "practical_impact": "unsupported",
                }
            ]
        },
        {
            "observations": [
                {
                    "finding_id": "9ff570e2-179d-4afb-8adc-b7de68d17c20",
                    "explanation": "first",
                    "practical_impact": "impact",
                },
                {
                    "finding_id": "9ff570e2-179d-4afb-8adc-b7de68d17c20",
                    "explanation": "duplicate",
                    "practical_impact": "impact",
                },
            ]
        },
        {
            "observations": [
                {
                    "finding_id": "9ff570e2-179d-4afb-8adc-b7de68d17c20",
                    "explanation": "missing impact",
                }
            ]
        },
    ],
)
def test_untrusted_or_invalid_specialist_output_fails_closed(bad_analysis):
    graph = build_chat_graph(
        FakeModel(["security_analysis"], analysis_outputs={"security_analysis": bad_analysis}),
        [make_finding()],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="security only: explain")], "scan_id": "scan-1"},
        {"configurable": {"thread_id": "invalid-specialist-output"}},
    )

    specialist = next(
        item for item in result["agent_results"] if item["agent"] == "security_analysis"
    )
    assert specialist["status"] == "failed"
    assert specialist["analysis"] is None
    assert result["status"] == "incomplete"
    assert result["finding_refs"][0]["id"] == make_finding()["id"]


def test_empty_evidence_and_general_advice_are_not_presented_as_findings():
    graph = build_chat_graph(
        FakeModel(
            ["security_analysis"],
            analysis_outputs={
                "security_analysis": {
                    "observations": [],
                    "general_recommendations": ["Use scoped permissions."],
                }
            },
        ),
        [make_finding()],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="security only: what next")], "scan_id": "empty"},
        {"configurable": {"thread_id": "empty-general-advice"}},
    )

    agent = result["agent_results"][0]
    assert agent["status"] == "completed"
    assert agent["analysis"]["observations"] == []
    assert agent["analysis"]["general_recommendations"] == ["Use scoped permissions."]
    assert result["finding_refs"][0]["id"] == make_finding()["id"]
    assert "not establish that the project is safe" in result["response"]


def test_supervisor_rejects_unknown_ids_and_falls_back_to_validated_specialist_evidence():
    graph = build_chat_graph(
        FakeModel(["security_analysis"], invalid_synthesis=True),
        [make_finding()],
        {},
        InMemorySaver(),
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="security only: explain")], "scan_id": "scan-1"},
        {"configurable": {"thread_id": "bad-supervisor-reference"}},
    )

    assert result["status"] == "incomplete"
    assert result["finding_refs"][0]["id"] == make_finding()["id"]
    assert "synthetic synthesis failure" not in result["response"]
    assert "Finding 9ff570e2-179d-4afb-8adc-b7de68d17c20" in result["response"]


def test_duplicate_evidence_across_specialists_is_deduplicated_by_finding_id():
    shared = make_finding()
    second = {**make_finding(), "category": "agent_safety"}
    graph = build_chat_graph(
        FakeModel(["security_analysis", "ai_agent_risk"]), [shared, second], {}, InMemorySaver()
    )
    result = graph.invoke(
        {"messages": [HumanMessage(content="Run a full security audit")], "scan_id": "scan-1"},
        {"configurable": {"thread_id": "deduplicated-evidence"}},
    )

    assert len(result["finding_refs"]) == 1
    observations = [
        observation
        for analysis in result["agent_analyses"].values()
        for observation in analysis["observations"]
    ]
    assert len(observations) == 2
    assert result["response"].count("Finding 9ff570e2-179d-4afb-8adc-b7de68d17c20") == 1
