from dataclasses import dataclass

from app.analysis.redaction import redact_sensitive_text

FINDING_CATEGORIES = {
    "code_quality",
    "security",
    "prompt_injection",
    "agent_safety",
    "evaluation_testing",
}
SEVERITIES = {"critical", "high", "medium", "low", "info"}
CONFIDENCES = {"high", "medium", "low"}
CLASSIFICATIONS = {"detected_pattern", "potential_risk", "missing_check", "manual_review"}


@dataclass(frozen=True)
class FindingDraft:
    category: str
    rule_id: str
    title: str
    severity: str
    confidence: str
    classification: str
    description: str
    remediation: str
    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    evidence: str | None = None
    source_tool: str = "hallucinot"
    fingerprint: str | None = None

    def __post_init__(self) -> None:
        for field_name in (
            "rule_id",
            "title",
            "description",
            "remediation",
            "file_path",
            "evidence",
            "source_tool",
        ):
            value = getattr(self, field_name)
            if value is not None:
                object.__setattr__(self, field_name, redact_sensitive_text(value))


@dataclass
class AnalysisResult:
    findings: list[FindingDraft]
    warnings: list[str]
    tool_versions: dict[str, str]
    coverage: dict[str, object]
    detected_frameworks: list[str]
