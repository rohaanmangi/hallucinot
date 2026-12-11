# Analysis Engine

**Implementation status:** local pipeline is implemented and tested with benign temporary fixtures. Findings persistence against PostgreSQL is awaiting database integration verification.

## Pipeline

1. Inventory bounded UTF-8 Python files and supported manifests; ignore VCS, virtualenv, cache, build, binary, symlink, and oversized content.
2. Detect optional LangGraph, CrewAI, AutoGen, or custom-agent indicators from source and dependency manifests. Recognition is informational and is never required.
3. Parse source using Python AST and run installed Ruff, Bandit, and Semgrep with HalluciNot-owned Semgrep rules. Never load target-supplied analyzer plugins/configuration.
4. For exact, pinned public-PyPI dependencies, use pip-audit against its OSV advisory service. Do not install packages, resolve project dependencies, or use private/direct URL sources. If network/advisory data is unavailable, disclose the skipped/failed check.
5. Discover pytest-style tests, functions, assertions and agent-specific source indicators statically. Never invoke project tests.
6. Normalize, fingerprint and deduplicate findings; save tool versions, inventory/coverage, warnings and limitations.

## Categories and deterministic checks

- **Code quality:** Ruff diagnostics.
- **Security and privacy:** Bandit/Semgrep plus custom rules for dynamic evaluation, shell usage, unsafe deserialization, credential-like literals (literal omitted from evidence), dynamic SQL, input-derived filesystem/network destinations, and credential-like values passed to log/print calls.
- **Prompt injection and LLM security:** prompt-like variables interpolated with names suggesting user, retrieved, tool, or contextual data. This is a low-confidence heuristic; the analyzer cannot determine trust boundaries from names alone.
- **Agent architecture and tool safety:** optional framework hints, tool argument annotations, dangerous-tool options, dynamic execution or shell use in tools, sensitive-action authorization review, unbounded-looking agent loops, and possible module-level shared memory.
- **Reliability, evaluation and testing:** missing pytest-style files/functions/assertions and agent-safety-named test cases; explicit request timeouts; visible retry bounds; broad swallowed exceptions. Coverage is source-pattern discovery, not test execution or a measurement of test quality.

The database keeps five category IDs: `code_quality`, `security`, `prompt_injection`, `agent_safety`, `evaluation_testing`. Memory and privacy checks map to `security` or `agent_safety` rather than adding a sixth category.

## Finding contract

Every finding has a stable rule ID, category, title, severity, confidence, classification, explanation, remediation, optional relative file/line, bounded redacted evidence, source tool and fingerprint. Severity is prioritization, not exploitability. Classifications distinguish `detected_pattern`, `potential_risk`, `missing_check`, and `manual_review`. Missing tools, unreadable files, unsupported dependency manifests, parser errors, and advisory lookup failures are visible as warnings/partial coverage; they never imply a clean result.

## Execution boundaries and limitations

The engine only reads staged project files, copies bounded Python files into a temporary mirror, and invokes installed analyzer executables with argument arrays, a restricted environment, no shell, and time/output limits. Uploaded code, imports, tests, build systems and installation hooks are never run. pip-audit makes a bounded advisory request for pinned public package names/versions; it does not install packages. The scan task is in-process and limited to one concurrent scan in this MVP; restart can interrupt active scans.

AST heuristics are intentionally narrow and can produce false positives/negatives. Name-based taint hints do not perform full data-flow analysis. Missing safeguards are not provable from arbitrary source. Static analysis cannot establish runtime behavior, actual exploitability, or complete security.
