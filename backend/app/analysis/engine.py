import ast
import re
import shutil
import tempfile
from pathlib import Path

from app.analysis.contracts import AnalysisResult, FindingDraft
from app.analysis.coverage import CATEGORY_IDS, build_coverage, make_check
from app.analysis.inventory import inventory_project
from app.analysis.rules.python_ast import analyze_python_ast, fingerprint_finding
from app.analysis.tools import (
    ToolResult,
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
    # Merge only known equivalent checks, and only when the source location and
    # redacted evidence agree. Same-rule findings at separate locations remain separate.
    by_semantic_key: dict[tuple[str, str, int, str], list[FindingDraft]] = {}
    untouched: list[FindingDraft] = []
    for finding in findings:
        family = _cross_tool_family(finding)
        if not family or not finding.file_path or not finding.start_line or not finding.evidence:
            untouched.append(finding)
            continue
        key = (family, finding.file_path, finding.start_line, finding.evidence.strip())
        by_semantic_key.setdefault(key, []).append(finding)

    normalized = list(untouched)
    severity_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    confidence_rank = {"low": 0, "medium": 1, "high": 2}
    for group in by_semantic_key.values():
        grouped_sources: dict[str, list[FindingDraft]] = {}
        for finding in group:
            grouped_sources.setdefault(finding.source_tool, []).append(finding)
        for source_findings in grouped_sources.values():
            source_findings.sort(
                key=lambda item: (item.rule_id, item.title, item.description, item.severity)
            )
        if len(grouped_sources) < 2:
            normalized.extend(group)
            continue
        occurrence_count = max(len(items) for items in grouped_sources.values())
        for occurrence in range(occurrence_count):
            members = [
                items[occurrence] for items in grouped_sources.values() if occurrence < len(items)
            ]
            if len(members) < 2:
                normalized.extend(members)
                continue
            canonical = min(
                members,
                key=lambda item: (
                    0 if item.source_tool == "hallucinot" else 1,
                    0 if item.rule_id.startswith("python.") else 1,
                    item.rule_id,
                    item.source_tool,
                ),
            )
            merged = FindingDraft(
                **{
                    **canonical.__dict__,
                    "severity": max(
                        members, key=lambda item: severity_rank[item.severity]
                    ).severity,
                    "confidence": max(
                        members, key=lambda item: confidence_rank[item.confidence]
                    ).confidence,
                    "source_tool": ", ".join(sorted({item.source_tool for item in members})),
                    "fingerprint": None,
                }
            )
            normalized.append(
                FindingDraft(**{**merged.__dict__, "fingerprint": fingerprint_finding(merged)})
            )

    normalized = [
        FindingDraft(
            **{
                **finding.__dict__,
                "fingerprint": finding.fingerprint or fingerprint_finding(finding),
            }
        )
        for finding in normalized
    ]

    return sorted(
        normalized,
        key=lambda item: (
            item.category,
            item.file_path or "",
            item.start_line or 0,
            item.rule_id,
        ),
    )


def _cross_tool_family(finding: FindingDraft) -> str | None:
    rule_id = finding.rule_id.casefold()
    evidence = (finding.evidence or "").casefold()
    if rule_id == "hallucinot.python.dynamic-eval":
        return "dynamic-exec" if re.search(r"\bexec\s*\(", evidence) else "dynamic-eval"
    if rule_id in {"python.dynamic-eval", "b307"}:
        return "dynamic-eval"
    if rule_id in {"python.dynamic-exec", "b102"}:
        return "dynamic-exec"
    if rule_id in {
        "python.subprocess-shell-true",
        "hallucinot.python.shell-true",
        "b602",
    }:
        return "subprocess-shell-true"
    if rule_id in {"python.unsafe-yaml-load", "hallucinot.python.unsafe-yaml", "b506"}:
        return "unsafe-yaml-load"
    if rule_id in {"python.unsafe-pickle-load", "b301"}:
        return "unsafe-pickle-load"
    if rule_id in {"python.os-shell-command", "b605"}:
        return "os-shell-command"
    return None


def analyze_project(source_root: Path, settings: Settings) -> AnalysisResult:
    inventory = inventory_project(source_root, settings)
    findings: list[FindingDraft] = []
    warnings = list(inventory.warnings)
    tool_status: dict[str, str] = {}
    versions: dict[str, str] = {"python": "3.11-compatible AST"}
    parse_errors = 0
    read_errors = 0
    parsed_files = 0

    for path, relative in zip(inventory.python_paths, inventory.relative_paths, strict=True):
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            read_errors += 1
            warnings.append("Some Python files could not be read and were skipped.")
            continue
        try:
            ast.parse(source, filename=relative)
        except (SyntaxError, ValueError, RecursionError):
            parse_errors += 1
            continue
        parsed_files += 1
        findings.extend(analyze_python_ast(path, relative, source))

    if parse_errors:
        warnings.append(
            f"{parse_errors} Python file(s) could not be parsed and were skipped by AST rules."
        )
    findings.extend(_static_testing_findings(inventory))

    checks: list[dict[str, object]] = []
    has_python_candidates = inventory.python_file_count > 0
    inventory_status = (
        "failed"
        if inventory.warnings
        else "completed"
        if has_python_candidates
        else "not_applicable"
    )
    inventory_explanation = (
        "; ".join(inventory.warnings)
        if inventory.warnings
        else "Python source inventory completed within the configured scan limits."
        if has_python_candidates
        else "No Python source files were discovered; source analysis checks do not apply."
    )
    checks.append(
        make_check(
            "python_source_inventory",
            "Python source inventory",
            CATEGORY_IDS,
            inventory_status,
            inventory_explanation,
        )
    )

    ast_categories = (
        "security",
        "prompt_injection",
        "agent_safety",
        "evaluation_testing",
    )
    if not has_python_candidates:
        ast_status = "not_applicable"
        ast_explanation = "No Python source files were discovered for AST analysis."
    elif not inventory.python_paths or parse_errors or read_errors:
        ast_status = "failed"
        ast_explanation = (
            f"AST analysis could not parse {parse_errors} file(s) and read {read_errors} file(s)."
        )
    else:
        ast_status = "completed"
        ast_explanation = f"AST rules completed for {parsed_files} Python source file(s)."
    checks.append(
        make_check("python_ast", "Python AST rules", ast_categories, ast_status, ast_explanation)
    )
    tool_status["python_ast"] = ast_status

    discovery_status = (
        "failed" if inventory.warnings or parse_errors or read_errors else "completed"
    )
    discovery_explanation = (
        "Test-file and test-function discovery completed from source only."
        if discovery_status == "completed"
        else (
            "Test discovery may be incomplete because some Python source could not be "
            "inventoried or parsed."
        )
    )
    checks.append(
        make_check(
            "test_discovery",
            "Test and evaluation discovery",
            ("evaluation_testing",),
            discovery_status,
            discovery_explanation,
        )
    )
    tool_status["pytest_discovery"] = discovery_status

    framework_status = (
        ("failed" if inventory.warnings else "completed")
        if (has_python_candidates or inventory.frameworks)
        else "not_applicable"
    )
    checks.append(
        make_check(
            "framework_detection",
            "AI framework recognition",
            ("agent_safety",),
            framework_status,
            "Framework markers were checked in Python source and supported manifests."
            if framework_status == "completed"
            else "Framework recognition may be incomplete because source inventory was incomplete."
            if framework_status == "failed"
            else "No Python source or recognized framework manifest was found.",
        )
    )
    supported_frameworks = {"langgraph", "crewai", "autogen"}
    detected_supported = supported_frameworks.intersection(inventory.frameworks)
    checks.append(
        make_check(
            "framework_specific_rules",
            "Framework-specific rules",
            ("agent_safety",),
            "skipped" if detected_supported else "not_applicable",
            "No dedicated framework-specific rule packs are currently implemented; "
            "generic Python checks still ran."
            if detected_supported
            else (
                "No supported AI framework was detected, so framework-specific rules do not apply."
            ),
        )
    )

    def add_tool_check(
        check_id: str,
        name: str,
        categories: tuple[str, ...],
        result: ToolResult | None,
        applicable: bool = True,
    ) -> None:
        if not applicable:
            status = "not_applicable"
            explanation = "No Python source files were discovered for this analyzer."
        elif result is None:
            status = "failed"
            explanation = "Python files were discovered but none could be prepared for analysis."
        elif result.status == "completed":
            status = "completed"
            explanation = f"{name} completed successfully."
        elif result.status == "skipped":
            status = "skipped"
            explanation = result.reason or f"{name} was deliberately skipped."
        else:
            status = "failed"
            explanation = result.reason or f"{name} could not complete ({result.status})."
        checks.append(make_check(check_id, name, categories, status, explanation))
        tool_status[check_id] = result.status if result else status

    with tempfile.TemporaryDirectory(prefix="hallucinot-analysis-") as temporary:
        work_dir = Path(temporary)
        home = work_dir / "tool-home"
        home.mkdir()
        env = _tool_environment(home)
        mirror = work_dir / "source"
        _copy_sanitized_python(inventory, mirror)

        if inventory.python_paths:
            tool_runs = [
                ("ruff", run_ruff(mirror, source_root, settings, env)),
                ("bandit", run_bandit(mirror, source_root, settings, env)),
                ("semgrep", run_semgrep(mirror, source_root, settings, env)),
            ]
        else:
            tool_runs = [(tool, ([], None)) for tool in ("ruff", "bandit", "semgrep")]
        for tool, (tool_findings, result) in tool_runs:
            add_tool_check(
                tool,
                {"ruff": "Ruff", "bandit": "Bandit", "semgrep": "Semgrep"}[tool],
                ("code_quality",)
                if tool == "ruff"
                else ("security", "prompt_injection")
                if tool == "semgrep"
                else ("security",),
                result,
                applicable=has_python_candidates,
            )
            if result is not None:
                findings.extend(tool_findings)
                if result.status != "completed":
                    warnings.append(
                        f"{tool} check {result.status}: "
                        f"{result.reason or 'see local analyzer setup'}"
                    )
                detected_version = _tool_version(TOOL_DISTRIBUTIONS[tool])
                if detected_version:
                    versions[tool] = detected_version

        dependency_findings, audit_result, audited_dependency_count, audit_warnings = run_pip_audit(
            source_root, settings, env, work_dir
        )
        warnings.extend(audit_warnings)
        add_tool_check(
            "pip_audit",
            "Dependency vulnerability audit",
            ("security",),
            audit_result,
        )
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
        category: sum(item.category == category for item in findings) for category in CATEGORY_IDS
    }
    coverage = build_coverage(
        checks,
        category_counts,
        files={
            "python_discovered": inventory.python_file_count,
            "python_analyzed": parsed_files,
            "test_files": len(inventory.test_files),
            "source_bytes": inventory.source_bytes,
        },
        dependencies_audited=audited_dependency_count,
        tools=tool_status,
        limitations=[
            "Static analysis does not prove runtime security or exploitability.",
            "Submitted project code and tests were not executed.",
        ],
    )
    return AnalysisResult(
        findings=findings,
        warnings=sorted(set(warnings)),
        tool_versions=versions,
        coverage=coverage,
        detected_frameworks=inventory.frameworks,
    )
