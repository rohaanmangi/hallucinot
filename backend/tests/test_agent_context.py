import copy
import json

import pytest

from app.agent.context import DEFAULT_FINDING_CONTEXT_MAX_BYTES, build_finding_context
from app.agent.schemas import AgentChatResponse
from app.agent.tools import ai_risk_tools, quality_tools, security_tools


def finding(
    *,
    finding_id="00000000-0000-4000-8000-000000000001",
    rule_id="bandit.B324",
    category="security",
    title="Weak SHA1 digest",
    severity="high",
    file_path="src/itsdangerous/signer.py",
    start_line=42,
    description="SHA1 is used in this code path.",
    remediation="Use a safe alternative.",
    evidence="hashlib.sha1(value)",
):
    return {
        "id": finding_id,
        "category": category,
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "confidence": "high",
        "classification": "potential_risk",
        "description": description,
        "remediation": "Use an approved modern digest where appropriate.",
        "file_path": file_path,
        "start_line": start_line,
        "end_line": start_line,
        "evidence": evidence,
        "source_tool": "bandit",
    }


def decoded(result):
    return json.loads(result.serialized)


def test_fifty_large_findings_stay_within_utf8_byte_budget_and_report_omissions():
    findings = [
        finding(
            finding_id=f"00000000-0000-4000-8000-{index:012d}",
            rule_id=f"custom.rule-{index}",
            title=f"Issue {index}",
            description="description " * 500,
            evidence="evidence " * 500,
        )
        for index in range(50)
    ]

    result = build_finding_context(findings, "explain the security findings")
    payload = decoded(result)

    assert len(result.serialized.encode("utf-8")) <= DEFAULT_FINDING_CONTEXT_MAX_BYTES
    assert result.metadata["serialized_bytes"] == len(result.serialized.encode("utf-8"))
    assert result.metadata["context_limited"] is True
    assert result.metadata["findings_available"] == 50
    assert result.metadata["findings_included"] == len(payload["findings"])
    assert result.metadata["findings_omitted"] == 50 - len(payload["findings"])


def test_explicit_bandit_rule_is_prioritized_beyond_original_first_fifty():
    findings = [
        finding(
            finding_id=f"00000000-0000-4000-8000-{index:012d}",
            rule_id=f"custom.rule-{index}",
            title=f"Routine issue {index}",
            severity="low",
            file_path=f"src/other/file_{index}.py",
        )
        for index in range(50)
    ]
    target = finding(finding_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    findings.append(target)

    payload = decoded(build_finding_context(findings, "Explain Bandit B324"))

    assert payload["findings"][0]["id"] == target["id"]
    assert payload["findings"][0]["rule_id"] == "bandit.B324"


@pytest.mark.parametrize(
    ("question", "target"),
    [
        (
            "Explain finding aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            finding(finding_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"),
        ),
        (
            "Review src/itsdangerous/signer.py:42",
            finding(finding_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
        ),
        (
            "Explain python.dynamic-evaluation",
            finding(
                finding_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                rule_id="python.dynamic-evaluation",
                title="Dynamic evaluation",
            ),
        ),
    ],
)
def test_explicit_id_path_line_and_full_rule_id_are_prioritized(question, target):
    unrelated = finding(
        finding_id="dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        rule_id="custom.unrelated",
        title="Unrelated concern",
        file_path="other/module.py",
        start_line=3,
    )

    payload = decoded(build_finding_context([unrelated, target], question))

    assert payload["findings"][0]["id"] == target["id"]


def test_specialist_tools_keep_category_boundaries_and_retain_all_references():
    findings = [
        finding(),
        finding(
            finding_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            rule_id="agent.tool-shell",
            category="agent_safety",
        ),
        finding(
            finding_id="cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            rule_id="ruff.F401",
            category="code_quality",
        ),
    ]

    for factory, expected in (
        (security_tools, {findings[0]["id"]}),
        (ai_risk_tools, {findings[1]["id"]}),
        (quality_tools, {findings[2]["id"]}),
    ):
        trace = {"activity": [], "tools_invoked": [], "finding_refs": []}
        result = factory(findings, trace)[0].invoke({"question": "review these findings"})
        assert {item["id"] for item in json.loads(result)["findings"]} == expected
        assert {item["id"] for item in trace["finding_refs"]} == expected


def test_swallowed_exception_pattern_is_selected_for_quality_not_security():
    finding_record = finding(
        rule_id="reliability.swallowed-exception",
        category="evaluation_testing",
        title="Broad exception is swallowed",
        severity="low",
        description="A broad exception handler contains pass.",
        evidence="except Exception:\n    pass",
    )

    def selected(factory):
        trace = {"activity": [], "tools_invoked": [], "finding_refs": []}
        payload = json.loads(factory([finding_record], trace)[0].invoke({"question": "review"}))
        return {item["id"] for item in payload["findings"]}

    assert selected(quality_tools) == {finding_record["id"]}
    assert selected(security_tools) == set()


def test_truncation_preserves_identity_location_and_explicit_marker():
    target = finding(
        description="é" * 2000,
        evidence="λ" * 2000,
        remediation="fix " * 300,
    )

    result = build_finding_context([target], "Explain Bandit B324", max_bytes=8192)
    payload = decoded(result)
    item = payload["findings"][0]

    assert item["id"] == target["id"]
    assert item["rule_id"] == target["rule_id"]
    assert item["file_path"] == target["file_path"]
    assert item["start_line"] == target["start_line"]
    assert "description" in item["truncated_fields"]
    assert "evidence" in item["truncated_fields"]
    assert item["evidence"].endswith("[truncated]")
    assert payload["context"]["findings_truncated"] == 1
    assert payload["context"]["context_limited"] is True
    assert len(result.serialized.encode("utf-8")) <= 8192


def test_non_ascii_size_uses_encoded_utf8_bytes_and_does_not_mutate_findings():
    findings = [finding(description="安全情報 é λ" * 200, evidence="秘密" * 500)]
    original = copy.deepcopy(findings)

    result = build_finding_context(findings, "Explain SHA1", max_bytes=8192)
    actual_bytes = len(result.serialized.encode("utf-8"))

    assert actual_bytes > len(result.serialized)
    assert actual_bytes <= 8192
    assert result.metadata["serialized_bytes"] == actual_bytes
    assert findings == original


def test_json_control_characters_are_escaped_and_round_trip_as_finding_text():
    raw_text = 'first line\n"quoted"\tcontrol:\x00'
    context = build_finding_context(
        [finding(description=raw_text, evidence=raw_text)], "Explain the stored finding"
    )

    payload = decoded(context)
    serialized = context.serialized
    saved = payload["findings"][0]

    assert saved["description"] == raw_text
    assert saved["evidence"] == raw_text
    assert "\\n" in serialized and "\\t" in serialized and "\\u0000" in serialized
    assert "\x00" not in serialized
    assert len(serialized.encode("utf-8")) == context.metadata["serialized_bytes"]


def test_requested_finding_that_cannot_fit_is_reported_without_silent_omission():
    target = finding(
        file_path="x" * 2000,
        description="description " * 200,
        evidence="evidence " * 200,
        remediation="remediation " * 200,
    )

    result = build_finding_context([target], "Explain Bandit B324", max_bytes=1024)
    payload = decoded(result)

    assert payload["findings"] == []
    assert payload["context"]["requested_finding_unfit"] is True
    assert payload["context"]["context_limited"] is True
    assert payload["context"]["findings_available"] == 1
    assert payload["context"]["findings_omitted"] == 1
    assert len(result.serialized.encode("utf-8")) <= 1024


def test_context_budget_rejects_values_too_small_for_its_metadata():
    with pytest.raises(ValueError, match="at least 1024 bytes"):
        build_finding_context([finding()], "Explain B324", max_bytes=128)


def test_api_response_exposes_context_limit_counts():
    context = build_finding_context([finding()], "Explain B324").metadata
    response = AgentChatResponse(
        response="Explanation",
        thread_id="00000000-0000-4000-8000-000000000010",
        scan_id="00000000-0000-4000-8000-000000000011",
        status="completed",
        routed_agents=["security_analysis"],
        activity=[],
        tools_invoked=["get_security_findings"],
        finding_refs=[],
        agent_results=[
            {
                "agent": "security_analysis",
                "status": "completed",
                "summary": "Reviewed the requested evidence.",
                "context": context,
            }
        ],
    )

    output = response.model_dump(mode="json")["agent_results"][0]["context"]
    assert output == {
        "context_limited": False,
        "findings_available": 1,
        "findings_included": 1,
        "findings_omitted": 0,
        "findings_truncated": 0,
        "requested_finding_unfit": False,
    }
