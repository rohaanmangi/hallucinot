import ast
import shutil
import tempfile
from pathlib import Path

from app.analysis.contracts import AnalysisResult, FindingDraft
from app.analysis.inventory import inventory_project
from app.analysis.rules.python_ast import analyze_python_ast, fingerprint_finding
from app.analysis.tools import (
    _tool_environment,
    _tool_version,
    run_bandit,
    run_pip_audit,
    run_ruff,
    run_semgrep,
)
from app.core.config import Settings

TOOL_DISTRIBUTIONS = {
    "ruff": "ruff",
    "bandit": "bandit",
    "semgrep": "semgrep",
    "pip-audit": "pip-audit",
}


def _static_testing_findings(inventory) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    if not inventory.test_files:
        findings.append(
            FindingDraft(
                category="evaluation_testing",
                rule_id="evaluation.no-test-files",
                title="No Python test files were found",
                severity="info",
                confidence="high",
                classification="missing_check",
                description=(
                    "The source inventory did not find pytest-style Python test files. This does "
                    "not rule out tests stored in another language or external test systems."
                ),
                remediation=(
                    "Add automated tests for agent behavior, tool authorization, prompt "
                    "boundaries, and failure cases."
                ),
                source_tool="hallucinot",
            )
        )
    elif inventory.test_functions == 0:
        findings.append(
            FindingDraft(
                category="evaluation_testing",
                rule_id="evaluation.no-test-functions",
                title="No pytest-style test functions were detected",
                severity="low",
                confidence="medium",
                classification="missing_check",
                description=(
                    "Test-named files exist, but no functions named test_* were detected by "
                    "static parsing."
                ),
                remediation=(
                    "Review whether these files contain tests and add pytest test functions "
                    "where appropriate. HalluciNot does not run them."
                ),
                source_tool="hallucinot",
            )
        )
    elif inventory.assertions == 0:
        findings.append(
            FindingDraft(
                category="evaluation_testing",
                rule_id="evaluation.no-assert-statements",
                title="No assert statements were detected in test files",
                severity="info",
                confidence="low",
                classification="manual_review",
                description=(
                    "Static scanning found pytest-style test functions but no Python assert "
                    "statements. Tests may use another assertion API or helper."
                ),
                remediation=(
                    "Confirm that tests make meaningful behavioral assertions and include "
                    "failure and adversarial cases."
                ),
                source_tool="hallucinot",
            )
        )
    if inventory.test_functions and not any(
        any(
            marker in name.casefold()
            for marker in ("security", "prompt", "inject", "tool", "adversar", "permission")
        )
        for name in inventory.test_names
    ):
        findings.append(
            FindingDraft(
                category="evaluation_testing",
                rule_id="evaluation.no-agent-safety-tests-detected",
                title="No agent security or prompt-safety test names were detected",
                severity="info",
                confidence="low",
                classification="manual_review",
                description=(
                    "Static test discovery did not find test function names suggesting "
                    "security, prompt-injection, tool-permission, or adversarial cases. "
                    "Tests may exist under different names or external systems."
                ),
                remediation=(
                    "Review evaluation coverage for prompt injection, tool authorization, "
                    "unsafe output handling, and adversarial inputs."
                ),
                source_tool="hallucinot",
            )
        )
    return findings


def _copy_sanitized_python(inventory, mirror: Path) -> None:
    mirror.mkdir(parents=True, exist_ok=True)
    for source_path, relative in zip(inventory.python_paths, inventory.relative_paths, strict=True):
        target = mirror.joinpath(*Path(relative).parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source_path, target, follow_symlinks=False)


def _normalized_findings(findings: list[FindingDraft]) -> list[FindingDraft]:
    unique: dict[str, FindingDraft] = {}
    for finding in findings:
        fingerprint = finding.fingerprint or fingerprint_finding(finding)
        current = FindingDraft(**{**finding.__dict__, "fingerprint": fingerprint})
        unique.setdefault(fingerprint, current)
    return sorted(
        unique.values(),
        key=lambda item: (
            item.category,
            item.file_path or "",
            item.start_line or 0,
            item.rule_id,
        ),
    )


def analyze_project(source_root: Path, settings: Settings) -> AnalysisResult:
    inventory = inventory_project(source_root, settings)
    findings: list[FindingDraft] = []
    warnings = list(inventory.warnings)
    tool_status: dict[str, str] = {"python_ast": "completed"}
    versions: dict[str, str] = {"python": "3.11-compatible AST"}
    parse_errors = 0

    for path, relative in zip(inventory.python_paths, inventory.relative_paths, strict=True):
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            warnings.append("Some Python files could not be read and were skipped.")
            continue
        try:
            ast.parse(source, filename=relative)
        except (SyntaxError, ValueError, RecursionError):
            parse_errors += 1
            continue
        findings.extend(analyze_python_ast(path, relative, source))

    if parse_errors:
        warnings.append(
            f"{parse_errors} Python file(s) could not be parsed and were skipped by AST rules."
        )
    findings.extend(_static_testing_findings(inventory))

    tool_status["pytest_discovery"] = "completed"
    with tempfile.TemporaryDirectory(prefix="hallucinot-analysis-") as temporary:
        work_dir = Path(temporary)
        home = work_dir / "tool-home"
        home.mkdir()
        env = _tool_environment(home)
        mirror = work_dir / "source"
        _copy_sanitized_python(inventory, mirror)

        tool_runs = [
            ("ruff", run_ruff(mirror, source_root, settings, env)),
            ("bandit", run_bandit(mirror, source_root, settings, env)),
            ("semgrep", run_semgrep(mirror, source_root, settings, env)),
        ]
        for tool, (tool_findings, result) in tool_runs:
            tool_status[tool] = result.status
            findings.extend(tool_findings)
            if result.status != "completed":
                warnings.append(
                    f"{tool} check {result.status}: {result.reason or 'see local analyzer setup'}"
                )
            detected_version = _tool_version(TOOL_DISTRIBUTIONS[tool])
            if detected_version:
                versions[tool] = detected_version

        dependency_findings, audit_result, audited_dependency_count, audit_warnings = run_pip_audit(
            source_root, settings, env, work_dir
        )
        warnings.extend(audit_warnings)
        tool_status["pip_audit"] = audit_result.status
        findings.extend(dependency_findings)
        if audit_result.status not in {"completed", "skipped"}:
            warnings.append(
                "pip-audit check "
                f"{audit_result.status}: "
                f"{audit_result.reason or 'the advisory service may be unreachable'}"
            )
        if audit_result.status == "skipped" and audit_result.reason:
            warnings.append(audit_result.reason)
        detected_version = _tool_version(TOOL_DISTRIBUTIONS["pip-audit"])
        if detected_version:
            versions["pip-audit"] = detected_version

    findings = _normalized_findings(findings)
    category_counts = {
        category: sum(item.category == category for item in findings)
        for category in (
            "code_quality",
            "security",
            "prompt_injection",
            "agent_safety",
            "evaluation_testing",
        )
    }
    partial = any(
        status in {"unavailable", "failed", "timed_out", "output_limited"}
        for status in tool_status.values()
    )
    coverage: dict[str, object] = {
        "files": {
            "python_discovered": inventory.python_file_count,
            "python_analyzed": len(inventory.python_paths) - parse_errors,
            "test_files": len(inventory.test_files),
            "source_bytes": inventory.source_bytes,
        },
        "dependencies_audited": audited_dependency_count,
        "categories": {
            category: {"status": "partial" if partial else "complete", "findings": count}
            for category, count in category_counts.items()
        },
        "tools": tool_status,
        "limitations": [
            "Static analysis does not prove runtime security or exploitability.",
            "Submitted project code and tests were not executed.",
        ],
    }
    return AnalysisResult(
        findings=findings,
        warnings=sorted(set(warnings)),
        tool_versions=versions,
        coverage=coverage,
        detected_frameworks=inventory.frameworks,
    )
