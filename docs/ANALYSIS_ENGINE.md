# Analysis Engine

**Status:** Planned; no new analyzers are implemented.

## Pipeline

1. Inventory bounded files and ignore VCS, virtualenv, cache, build, binary and oversized files.
2. Detect Python project/dependency manifests and optional LangGraph/CrewAI/AutoGen indicators. Recognition is informational only.
3. Run available applicable checks: AST/custom rules, Ruff, Bandit, Semgrep, pip-audit, and static test/evaluation discovery.
4. Normalize findings and deduplicate by rule/path/location/fingerprint.
5. Persist tool versions, files/lines inspected, category coverage, skipped tools, warnings, findings and terminal status.

No project code, tests, imports, install hooks, build scripts, notebooks, or package manager scripts are executed. Pytest is analyzed as an indicator/configuration; HalluciNot does not invoke pytest against submitted code.

## Categories

1. **Code Quality:** Ruff diagnostics and deterministic maintainability issues.
2. **Security:** Bandit/Semgrep security patterns, dependency audit, secret indicators, unsafe deserialization/dynamic execution and custom rules.
3. **Prompt Injection Risks:** deterministic source patterns for untrusted input entering system/developer instructions, retrieved context, tool outputs, or prompt templates without obvious delimiters/validation. Report context-sensitive uncertainty.
4. **Agent Architecture and Tool Safety:** framework indicators; tool permission breadth, argument validation, approval/side-effect boundaries, dynamic tool loading/execution and unsafe trust transitions.
5. **Evaluation and Testing Coverage:** test files/configuration, assertions, adversarial cases, evaluation harness indicators, and coverage configuration. No execution or claim of test quality solely from file count.

## Finding contract

Severity: `critical`, `high`, `medium`, `low`, `info`. Confidence: `high`, `medium`, `low`. Classification: `detected_pattern`, `potential_risk`, `missing_check`, `manual_review`. Each finding has stable `rule_id`, category, short title, rationale, relative path/line where available, bounded sanitized evidence, remediation, source analyzer, and confidence. Severity ranks review priority; it does not prove exploitability. Absence of findings does not certify safety.

## Tool execution

Use pinned and documented tool versions. Detect availability, invoke executable tools with argument arrays (no shell interpolation), a restricted environment, no project-defined config execution, bounded timeout/output/file count, and no network where feasible. Semgrep rules/configuration must be trusted HalluciNot-owned rules; do not load project-supplied plugins/rules. pip-audit may need package metadata or an advisory database; network behavior must be explicitly disabled or bounded/documented, and report unavailable checks rather than silently reaching arbitrary networks. Preserve only concise sanitized output needed for findings.

Custom AST rules are deterministic and tested against fixtures. Rules must describe observable source patterns and limitations, not claim runtime proof. Framework recognition must degrade gracefully for unknown frameworks. Missing tools result in partial coverage with actionable setup details, not fabricated success.
