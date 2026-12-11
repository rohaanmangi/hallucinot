# Codex Instructions

This file is the single authoritative implementation guide for Codex work in HalluciNot. Read it before changing code.

## Product and trust boundaries

HalluciNot statically audits Python projects. The deterministic analyzer owns findings; the optional LangGraph reviewer may route, retrieve, summarize, and explain persisted findings, but may not invent findings, evidence, paths, line numbers, severities, or remediation.

Never execute, import, build, install, or test submitted source. Never send raw source, credentials, or unredacted evidence to a model. Keep finding retrieval scoped to the selected scan. Do not expose raw exception text or secrets in API errors or logs.

## Stack and architecture

- Frontend: Next.js 16, React 19, TypeScript, Tailwind CSS.
- Backend: Python 3.11, FastAPI, Pydantic, SQLAlchemy, PostgreSQL, Alembic, uv.
- Analysis: Python AST, Bandit, Semgrep, Ruff, pip-audit, deterministic custom rules, static test discovery.
- Reports: ReportLab.
- Review: LangGraph, the OpenAI-compatible LangChain adapter, and official PostgreSQL checkpoint saver.
- Database: existing projects/scans/findings schema and migration lineage; saver-owned checkpoint tables use its supported setup.

The Supervisor conditionally routes to three genuine specialist subgraphs: Security Analysis, AI Agent Risk, and Code Quality and Evaluation. Each has an independent prompt and dedicated retrieval tool. Each selected specialist retrieves once then makes one model explanation call. Keep the Supervisor route, actual tool execution, status, and finding references honest. Provider retries are bounded to one per request. A failed specialist stays failed; preserve other results and report incomplete.

## Change rules

- Inspect Git branch, status, complete relevant diff, tests, model/schema/migration dependencies, and runtime paths before edits.
- Preserve all existing uncommitted work. Never use destructive Git commands, rewrite history, or silently revert user changes.
- Do not read or modify .env. Never stage credentials, local data, reports, caches, or generated output.
- Never reset databases or volumes, delete project records, rewrite Alembic revisions, or run docker compose down -v.
- Add migrations only when genuinely necessary; keep them additive and preserve all ancestors.
- Avoid dependencies and abstractions unless the current implementation requires them.
- Keep GitHub import bounded, public-only, SSRF-safe, and archive traversal/symlink-safe.
- Keep API filters validated, scan-scoped, paginated, and non-mutating.
- Treat coverage as actual check completion, distinct from scan lifecycle.
- Keep themes SSR/client consistent and accessible; do not hide hydration errors.
- Update README or the relevant one of the six focused technical/product docs when behavior changes. Keep internal links valid.

## Verification

Run relevant checks using repository scripts. For a release, run backend pytest, Ruff format/check, uv lock --check, frontend lint/typecheck/build, and git diff --check. Use only a separate disposable database for destructive/integration tests. Verify database status read-only unless a migration is specifically authorized and backed up.

Do not claim live provider, browser, database restart, or deployment verification unless it actually succeeded. Current public deployment is not configured; the unauthenticated API must not be exposed publicly until an access-control boundary is established.

## Documentation map

- README.md: onboarding, local setup, user workflow, limitations, and deployment status.
- docs/PRODUCT_REQUIREMENTS.md: product scope and user journeys.
- docs/TECHNICAL_REQUIREMENTS.md: runtime, security, reliability, and acceptance requirements.
- docs/UI_UX_BRIEF.md: interface behavior and accessibility.
- docs/BACKEND_SCHEMA.md: actual persistence and API.
- docs/HIGH_LEVEL_DESIGN.md: system components and top-level flows.
- docs/LOW_LEVEL_DESIGN.md: modules and graph/request details.
- CHANGELOG.md: concise verified milestones.
