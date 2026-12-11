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
4. Run pip-audit only for exact pins from `uv.lock` or supported `requirements*.txt` inputs. It uses the OSV advisory service with a bounded timeout, `--no-deps`, and `--disable-pip`; HalluciNot does not install or resolve submitted dependencies. A requirements file is excluded if any active line is unsupported or conflicting. Private/custom/direct sources are excluded and explained. If any declared input is excluded, the dependency check is `failed` even when eligible pins were queried, so users are not told the full dependency set was checked. Unsupported manifest formats are not audited.
5. Discover test files, test functions, and assertions from source inventory only. Never run pytest against a submitted project.
6. Normalize findings and merge only recognized cross-tool equivalents when rule family, file, line, and redacted evidence match. Keep findings at independent locations separate. Record tool versions, scan coverage, and warnings.

Analyzer subprocesses have a restricted environment, no shell, time limits, and output limits. Tool absence or failure is visible in per-check coverage and scan warnings.

## Coverage

Each scan stores stable check IDs with `completed`, `skipped`, `failed`, or `not_applicable` status and a short explanation. Checks are grouped into the five analysis categories; a category is `completed` only when it has applicable checks and all of them completed. A mix of completed and skipped/failed checks is `partial`; categories with no applicable checks are `not_applicable`. Overall analysis coverage is separate from the scan lifecycle status (`queued`, `running`, `completed`, or failed/interrupted states).

The existing `scans.coverage` JSONB column stores detailed coverage, so this format does not require a database migration. Existing scans with the older summary-only shape are returned with `unknown` category coverage and `detail_available: false`; old summary statuses are not treated as verified detailed coverage. Dependency audit is `skipped` when no supported pinned dependency set is available. Framework-specific rules are `not_applicable` if no supported framework is detected, and `skipped` for a detected framework because the current analyzer has no dedicated framework rule packs.

## Finding fields

Each persisted finding includes:

- Stable rule ID, category, title, severity, confidence, and classification.
- Description and recommended remediation.
- Optional project-relative file path and start/end line.
- Bounded, redacted evidence, source tool, and fingerprint.

Classifications distinguish `detected_pattern`, `potential_risk`, `missing_check`, and `manual_review`. Severity (`critical`, `high`, `medium`, `low`, `info`) communicates priority; confidence (`high`, `medium`, `low`) communicates certainty. Neither proves exploitability.

Finding text is passed through a shared best-effort redactor before persistence and again when API or PDF output is produced, which also protects older stored findings. It masks recognized vendor-token shapes, credential assignments, authorization bearer/basic values, URL user-info, PEM private-key blocks, and clearly synthetic test tokens while retaining nearby text. This is defense in depth, not universal secret detection: unfamiliar formats, encoded or split values, unusual credential names, and secrets embedded in unsupported structures may not match. Review uploaded source and reports before sharing them.

The `python.dynamic-eval` and `python.dynamic-exec` AST rules match direct builtin calls and explicit `builtins.eval` / `builtins.exec` calls. Ordinary methods such as `model.eval()` are not dynamic Python evaluation. Aliased builtins and indirect calls are not resolved.

Cross-tool deduplication currently recognizes the same dynamic eval/exec, subprocess `shell=True`, unsafe YAML load, pickle load, and OS shell call reported by known HalluciNot, Semgrep, and Bandit rule IDs. It requires matching project-relative path, start line, and redacted evidence, and records the reporting tools together. It deliberately does not merge findings based only on similar titles, severity, or rule IDs. Same-line repeated findings are retained by occurrence count; distinct evidence and locations are preserved.

## Dependency audit details

Supported inputs are `uv.lock` and `requirements*.txt`. HalluciNot extracts exact package/version pairs and queries advisories; it does not install packages. An existing `uv.lock` is preferred. Public PyPI pins can be checked; private/custom registry and direct-source packages are omitted with a warning. Requirements entries must all be exact supported pins for that file to be included. Unpinned ranges, editable/direct references, index directives, conflicting duplicate pins, unsupported manifest formats, or missing manifests are not treated as a complete audit. No finding severity is inferred from pip-audit output when the advisory response omits severity; such findings use informational severity and say why.

## Deterministic benchmark

`backend/tests/fixtures/analyzer_benchmark/` contains inert vulnerable/safe source examples and review-only cases. The benchmark test invokes the same `analyze_project` pipeline used for submitted projects, checks rule IDs, classifications, paths, lines, remediation/evidence presence, safe counterparts, and repeat-run stability. The submitted fixture files are parsed/scanned only; the test does not import, execute, install, or build them. The current eight paired cases measure 8 true positives, 0 false positives, 0 false negatives, and 8 true negatives in this corpus. Eight other expected patterns are positive detection smoke checks and are not included in those counts. Review-only cases such as proving authorization, session isolation, or prompt-role semantics are explicitly unmeasured because the current static patterns cannot reliably establish those properties. These results describe only this deterministic corpus and are not general precision/recall or security guarantees.

## Limits

AST and name-based checks are heuristics. They can miss context, produce false positives, and cannot prove that a safeguard is absent or that a project is exploitable. Static analysis cannot establish runtime behavior or prove a project secure. Dependency advisory lookup requires eligible pinned dependencies and network access. The current analyzer tools are not isolated in a hardened container; keep the unauthenticated application on localhost.
