from collections.abc import Callable

from langchain_core.tools import BaseTool, tool

from app.agent.context import DEFAULT_FINDING_CONTEXT_MAX_BYTES, build_finding_context
from app.agent.state import ActivityEvent, ScanFinding, ToolTrace

FindingSelector = Callable[[ScanFinding], bool]


def _is_security_finding(item: ScanFinding) -> bool:
    return item["category"] == "security" or item["rule_id"].startswith("dependency.")


def _is_ai_risk_finding(item: ScanFinding) -> bool:
    return item["category"] in {"prompt_injection", "agent_safety"} or item["rule_id"].startswith(
        "privacy."
    )


def _is_quality_finding(item: ScanFinding) -> bool:
    return item["category"] in {"code_quality", "evaluation_testing"}


def specialists_for_findings(findings: list[ScanFinding]) -> list[str]:
    """Return specialists whose dedicated tools can retrieve at least one finding."""
    selectors = (
        ("security_analysis", _is_security_finding),
        ("ai_agent_risk", _is_ai_risk_finding),
        ("quality_evaluation", _is_quality_finding),
    )
    return [name for name, selector in selectors if any(selector(item) for item in findings)]


def _read_tool(
    name: str,
    description: str,
    findings: list[ScanFinding],
    selector: FindingSelector,
    agent_name: str,
    trace: ToolTrace,
    context_max_bytes: int,
) -> BaseTool:
    @tool(name, description=description)
    def read_scan_findings(question: str = "") -> str:
        """Return prioritized, redacted findings within the configured model context budget."""
        try:
            matches = [finding for finding in findings if selector(finding)]
            trace.setdefault("candidate_counts", {})[agent_name] = len(matches)
            context = build_finding_context(matches, question, context_max_bytes)
            trace.setdefault("context_summaries", {})[agent_name] = context.metadata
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
                    message=(
                        f"Retrieved {len(matches)} matching stored finding(s); supplied "
                        f"{context.metadata['findings_included']} within the bounded model context."
                    ),
                    error_type=None,
                )
            )
            return context.serialized
        except Exception as error:
            trace["activity"].append(
                ActivityEvent(
                    agent=agent_name,
                    kind="tool",
                    name=name,
                    status="failed",
                    message=(
                        "Finding retrieval failed; this specialist could not review its scan "
                        "evidence."
                    ),
                    error_type=type(error).__name__[:80],
                )
            )
            raise

    return read_scan_findings


def _tool_set(
    specifications: list[tuple[str, str, FindingSelector]],
    findings: list[ScanFinding],
    agent_name: str,
    trace: ToolTrace,
    context_max_bytes: int,
) -> list[BaseTool]:
    return [
        _read_tool(name, description, findings, selector, agent_name, trace, context_max_bytes)
        for name, description, selector in specifications
    ]


def security_tools(
    findings: list[ScanFinding],
    trace: ToolTrace,
    context_max_bytes: int = DEFAULT_FINDING_CONTEXT_MAX_BYTES,
) -> list[BaseTool]:
    return _tool_set(
        [
            (
                "get_security_findings",
                "Select Python security, secrets, and dependency findings for bounded "
                "explanation context. Each item retains its source_tool so AST, Bandit, "
                "Semgrep, and dependency results remain distinguishable.",
                _is_security_finding,
            ),
        ],
        findings,
        "security_analysis",
        trace,
        context_max_bytes,
    )


def ai_risk_tools(
    findings: list[ScanFinding],
    trace: ToolTrace,
    context_max_bytes: int = DEFAULT_FINDING_CONTEXT_MAX_BYTES,
) -> list[BaseTool]:
    return _tool_set(
        [
            (
                "get_ai_agent_risk_findings",
                "Select prompt-injection, agent-tool-safety, memory, and privacy findings "
                "from this scan for bounded explanation context.",
                _is_ai_risk_finding,
            ),
        ],
        findings,
        "ai_agent_risk",
        trace,
        context_max_bytes,
    )


def quality_tools(
    findings: list[ScanFinding],
    trace: ToolTrace,
    context_max_bytes: int = DEFAULT_FINDING_CONTEXT_MAX_BYTES,
) -> list[BaseTool]:
    return _tool_set(
        [
            (
                "get_quality_and_reliability_findings",
                "Select Ruff, code-quality, evaluation, and reliability findings from this scan "
                "for bounded explanation context.",
                _is_quality_finding,
            ),
        ],
        findings,
        "quality_evaluation",
        trace,
        context_max_bytes,
    )
