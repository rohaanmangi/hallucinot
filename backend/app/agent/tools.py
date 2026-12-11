import json
from collections.abc import Callable

from langchain_core.tools import BaseTool, tool

from app.agent.state import ActivityEvent, ScanFinding, ToolTrace
from app.analysis.redaction import redact_sensitive_text

FindingSelector = Callable[[ScanFinding], bool]


def _read_tool(
    name: str,
    description: str,
    findings: list[ScanFinding],
    selector: FindingSelector,
    agent_name: str,
    trace: ToolTrace,
) -> BaseTool:
    @tool(name, description=description)
    def read_scan_findings() -> str:
        """Return bounded, redacted findings from the scan selected for this thread."""
        matches = [finding for finding in findings if selector(finding)][:50]
        payload = [
            {
                key: redact_sensitive_text(str(value)) if isinstance(value, str) else value
                for key, value in finding.items()
            }
            for finding in matches
        ]
        trace["tools_invoked"].append(name)
        trace["finding_refs"].extend(
            {
                key: finding.get(key)
                for key in (
                    "id",
                    "rule_id",
                    "title",
                    "category",
                    "severity",
                    "file_path",
                    "start_line",
                )
            }
            for finding in matches
        )
        trace["activity"].append(
            ActivityEvent(
                agent=agent_name,
                kind="tool",
                name=name,
                status="completed",
                message=f"Retrieved {len(matches)} stored finding(s) for this scan.",
                error_type=None,
            )
        )
        return json.dumps(
            {"findings": payload, "count": len(payload)}, ensure_ascii=True, default=str
        )

    return read_scan_findings


def _tool_set(
    specifications: list[tuple[str, str, FindingSelector]],
    findings: list[ScanFinding],
    agent_name: str,
    trace: ToolTrace,
) -> list[BaseTool]:
    return [
        _read_tool(name, description, findings, selector, agent_name, trace)
        for name, description, selector in specifications
    ]


def security_tools(findings: list[ScanFinding], trace: ToolTrace) -> list[BaseTool]:
    return _tool_set(
        [
            (
                "get_security_findings",
                "Retrieve all stored Python security, secrets, and dependency findings. "
                "Each item retains its source_tool so AST, Bandit, Semgrep, and dependency "
                "results remain distinguishable.",
                lambda item: (
                    item["category"] == "security" or item["rule_id"].startswith("dependency.")
                ),
            ),
        ],
        findings,
        "security_analysis",
        trace,
    )


def ai_risk_tools(findings: list[ScanFinding], trace: ToolTrace) -> list[BaseTool]:
    return _tool_set(
        [
            (
                "get_ai_agent_risk_findings",
                "Retrieve all stored prompt-injection, agent-tool-safety, memory, and privacy "
                "findings from this scan.",
                lambda item: (
                    item["category"] in {"prompt_injection", "agent_safety"}
                    or item["rule_id"].startswith("privacy.")
                ),
            ),
        ],
        findings,
        "ai_agent_risk",
        trace,
    )


def quality_tools(findings: list[ScanFinding], trace: ToolTrace) -> list[BaseTool]:
    return _tool_set(
        [
            (
                "get_quality_and_reliability_findings",
                "Retrieve stored Ruff, code-quality, evaluation, and reliability findings "
                "from this scan.",
                lambda item: item["category"] in {"code_quality", "evaluation_testing"},
            ),
        ],
        findings,
        "quality_evaluation",
        trace,
    )
