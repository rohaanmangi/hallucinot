# Analysis Engine

HalluciNot performs bounded static analysis of Python project source. It does not import or run the target project, install target dependencies, or execute its tests.

## Categories

The API and database use five stable category IDs:

- `code_quality` — Ruff diagnostics and Python source issues.
- `security` — unsafe APIs, injection patterns, secrets, dependencies, and privacy exposure.
- `prompt_injection` — untrusted input or retrieved/tool content placed in prompts or instructions without clear safeguards.
- `agent_safety` — framework hints, tool permissions, argument validation, authorization, loops, and shared memory.
- `evaluation_testing` — test/evaluation discovery, output checks, timeouts, retries, and reliability practices.

LangGraph, CrewAI, and AutoGen are recognized when source or manifests indicate their use. Recognition is optional and never prevents scanning an ordinary Python project.

## Detection methods

1. Build a bounded inventory of Python files and supported dependency manifests; skip caches, build outputs, virtual environments, binary content, symlinks, and oversized files.
2. Parse Python with the standard-library AST and run deterministic HalluciNot rules.
3. Run installed Ruff, Bandit, and Semgrep using fixed arguments and HalluciNot's bundled Semgrep rules.
4. Run pip-audit only for eligible exact public dependency pins. Do not install or resolve submitted dependencies. Report checks as unavailable when inputs or advisory data are missing.
5. Discover test files, test functions, and assertions from source inventory only. Never run pytest against a submitted project.
6. Normalize and deduplicate findings; record tool versions, scan coverage, and warnings.

Analyzer subprocesses have a restricted environment, no shell, time limits, and output limits. Tool absence or failure is visible in scan coverage/warnings.

## Finding fields

Each persisted finding includes:

- Stable rule ID, category, title, severity, confidence, and classification.
- Description and recommended remediation.
- Optional project-relative file path and start/end line.
- Bounded, redacted evidence, source tool, and fingerprint.

Classifications distinguish `detected_pattern`, `potential_risk`, `missing_check`, and `manual_review`. Severity (`critical`, `high`, `medium`, `low`, `info`) communicates priority; confidence (`high`, `medium`, `low`) communicates certainty. Neither proves exploitability.

## Limits

AST and name-based checks are heuristics. They can miss context, produce false positives, and cannot prove that a safeguard is absent or that a project is exploitable. Static analysis cannot establish runtime behavior or prove a project secure. Dependency advisory lookup requires eligible pinned dependencies and network access. The current analyzer tools are not isolated in a hardened container; keep the unauthenticated application on localhost.
