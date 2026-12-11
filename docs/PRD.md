# Product Requirements — HalluciNot

**Status:** Product requirements remain authoritative; implementation is underway. The local state and verification limits are tracked in [SESSION_CHECKPOINT](../SESSION_CHECKPOINT.md).

## Purpose and users

HalluciNot is an **AI Agent Code Auditor & Security Analyzer** for students and developers who need a repeatable static review of a Python AI-agent project. A user imports a ZIP or a public GitHub repository, starts an automatically configured scan, reviews evidence and remediation, and downloads a PDF.

## Goals

- Find actionable source-code quality and security patterns with evidence.
- Surface potential prompt injection risks and unsafe agent/tool architecture.
- Identify gaps in evaluation and testing practice.
- Make a credible academic demonstration without external model credentials or running a target agent.
- Present uncertainty accurately: static findings are leads for review, not proof of runtime security or exploitability.

## MVP requirements

1. Python-only intake from ZIP and public GitHub URL.
2. Projects list/details, scan history, scan status/details, findings and PDF download.
3. Automatic bounded selection of applicable built-in and external static checks.
4. Optional recognition of LangGraph, CrewAI, AutoGen and custom agents; lack of recognition cannot block scanning.
5. Finding records with category, rule, severity, confidence, classification, location, evidence, explanation, remediation, source tool and scan identity.
6. Dashboard values derived solely from persisted backend data. Empty/loading/error/partial states are real.
7. Safe project/source retention and deletion controls.

## Categories and terminology

- **Code Quality:** Ruff diagnostics and deterministic maintainability patterns.
- **Security and privacy:** Bandit, Semgrep, pip-audit and deterministic checks for unsafe code, dependency advisories, credential exposure, input-derived paths/network destinations, and shared-memory/logging review.
- **Prompt Injection Risks:** source patterns that place untrusted text in instructions, prompts, tool results or retrieval context without visible boundaries/validation. Static heuristics can miss context and produce false positives.
- **Agent Architecture and Tool Safety:** optional framework detection; tool argument declarations, dangerous tool options, dynamic execution, sensitive actions lacking obvious authorization, unbounded-looking agent loops, and module-level shared-memory review.
- **Reliability, Evaluation and Testing Coverage:** static test discovery, assertions, and basic timeout/reliability checks. Do not execute project tests.

Classifications: `detected_pattern`, `potential_risk`, `missing_check`, `manual_review`. Severity: `critical`, `high`, `medium`, `low`, `info`. Confidence: `high`, `medium`, `low`. A finding may include a concise sanitized code excerpt, but never claims exploitability from static evidence alone.

## UX and acceptance

Navigation: Dashboard, Projects, Scan History. Screens: dashboard; project list/detail; ZIP/GitHub import; new scan; scan progress/status; scan details; finding evidence/remediation; scan history; PDF download.

MVP acceptance: fresh documented setup; safe ZIP and public GitHub imports; automatic scan lifecycle persisted in PostgreSQL; all five stored categories represented with results or explicit unavailable/coverage notes; findings trace to source evidence; no submitted code execution; PDF matches stored scan; dashboard/history use aggregate backend data; tests cover import/security/analyzer/API essentials; complete demonstrable workflow without API keys. Live DB and browser acceptance remain outstanding.

## Exclusions

No chatbot/API target testing, target credentials, third-party agent execution, LLM judge, HalluciNot's own LangGraph or multi-agent orchestration, MCP, Tavily, browser automation, SSE, multi-language scanning, user-configured analyzer setup, private GitHub credentials, or automatic remediation.
