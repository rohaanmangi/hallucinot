# HalluciNot — Authoritative Codex Instructions

This is the single authoritative instruction file for implementation. Verify actual code and tests before describing a feature as complete. The current verified state and exact resume instructions are in [`SESSION_CHECKPOINT.md`](SESSION_CHECKPOINT.md).

## Product

HalluciNot is an AI Agent Code Auditor & Security Analyzer for Python projects submitted as ZIP or public GitHub URLs. It performs static analysis for code quality, security/privacy, prompt injection, agent/tool safety, and reliability/evaluation/testing. Framework recognition for LangGraph, CrewAI, AutoGen and custom agents is optional. Do not run, import, install, build, or execute submitted code or tests. Findings identify patterns and potential risks; static analysis does not prove runtime security or exploitability.

Out of scope: authentication for MVP, external LLM/API providers, HalluciNot orchestration or multi-agent systems, MCP, Tavily, browser/chatbot/API-target testing, target/API-key management, third-party agent execution, multi-language scans, SSE, queues, and unnecessary event architecture.

## Stack and structure

- Frontend: Next.js App Router, TypeScript, Tailwind CSS, Next Image, Geist, lucide-react. Keep screens responsive and data-driven; do not fabricate statistics.
- Backend: Python 3.11, FastAPI, Pydantic, SQLAlchemy 2, PostgreSQL, Alembic, uv.
- Analysis: Python AST, Bandit, Semgrep, Ruff, pip-audit, static pytest discovery, deterministic custom rules.
- Reports: ReportLab.
- Structure: `backend/app/{core,db,modules,projects,scans,analysis,reports}`; Next.js app in `frontend/src/app`; tests under `backend/tests`; product documentation under `docs/`.

## Required workflow

For each phase, inspect the implementation and remaining work; implement essentials; run/fix relevant tests; run formatting/lint/type/build checks; review security/regressions; update documentation and `SESSION_CHECKPOINT.md`; make a meaningful local commit; push a completed verified phase to `origin/main`; verify remote contains that commit; then start the next phase without another approval request.

The user has explicitly authorized phase-wise commits and pushes. Do not push a broken or unverified phase. If blocked, preserve the local work, write the blocker and next steps to the checkpoint, and continue independent work. Do not force-push. Preserve `.env`, credentials, user files, PostgreSQL data, Docker volumes, old history bundle, archive ref and pre-reset stash. Never read, print, stage, or commit `.env` or real credentials. Do not reset databases, remove volumes, or discard work.

## Security invariants

- Treat ZIP/GitHub source, names, manifests, analyzer output and findings as untrusted.
- Enforce archive/file/body limits; reject traversal, duplicate paths, links and special files; stage in bounded isolated directories.
- Accept canonical public GitHub URLs only; constrain hosts, redirects, DNS, downloads and time. Never use shell `git clone` or credentials.
- Run only trusted installed analyzers with no shell, a restricted environment, time/output bounds and bundled rules. Never execute uploaded project code/tests or install dependencies.
- Use exact public dependency pins for advisory lookup only. Report unavailable checks honestly.
- Redact likely secrets; persist relative paths and bounded evidence; escape PDF text; render UI data as text.
- Distinguish `detected_pattern`, `potential_risk`, `missing_check`, and `manual_review`; never imply a clean result proves safety.
- The MVP has no authentication. Keep it local; do not expose it to untrusted networks.

## Database and dependencies

Use additive Alembic migrations. Preserve all existing tables/rows and the named `hallucinot_pgdata` volume. Verify a safe backup and target DB identity before a migration. Never use `create_all()` instead of migrations. Do not connect to or modify an unrelated local PostgreSQL service. Do not add dependencies without a direct MVP need.

## Documentation and completion

Keep README, PRD, architecture, database, API, analysis, security, testing, development, roadmap, changelog and session checkpoint consistent with verified behavior. The current implementation includes partial Phase 1–4 work; do not call the MVP complete before live DB-backed import→scan→findings→PDF and frontend production checks are verified. Report exact test commands/results, commit/push status and remaining blocker after each milestone.
