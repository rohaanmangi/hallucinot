# Codex Instructions

## Product

HalluciNot is being extended from a Python AI-agent source auditor into a multi-agent security review application. The existing static analyzer remains the source of deterministic findings. LangGraph agents may route, retrieve, summarize, and explain those findings; they must not invent vulnerabilities or evidence. Product-plan acceptance status lives in `docs/REQUIREMENTS_TRACEABILITY.md`.

## Current stack and planned additions

- Frontend: Next.js, TypeScript, Tailwind CSS, React; keep the existing visual identity.
- Backend: Python 3.11, FastAPI, Pydantic, SQLAlchemy, PostgreSQL, Alembic, uv.
- Analyzer: Python AST, Bandit, Semgrep, Ruff, pip-audit, deterministic rules, static test discovery.
- Reports: ReportLab.
- Planned agent runtime: LangGraph with a shared OpenAI-compatible chat model adapter. LangGraph, its model integration, and PostgreSQL checkpoint APIs are not yet installed; verify compatible APIs and driver requirements before selecting exact versions.
- Planned conversation persistence: PostgreSQL-backed LangGraph checkpointer. Use additive schema setup only; preserve the current migration lineage and all existing data.

## Implementation rules

- Follow `docs/IMPLEMENTATION_PHASES.md`; update the traceability table only after verification.
- Inspect existing code, API contracts, tests, database schema, migration dependencies, branch, and worktree before editing.
- Preserve all existing work. Stage only files belonging to the active phase. Never force-push or rewrite history.
- Keep the design synchronous and beginner-friendly where practical. No worker queue, microservices, MCP, or unrelated infrastructure.
- Keep Supervisor routing conditional and visible. Each of the three specialist nodes must have distinct instructions and tool bindings. Full audits route to all specialists; narrow questions route only to relevant specialists.
- Keep analyzer execution deterministic and separate from LLM interpretation. Agents receive redacted persisted findings and coverage. A model outage must not erase or alter scan results.
- Never import, execute, test, build, or install a submitted project or its dependencies.
- Never send raw source, credentials, private keys, or unredacted tool output to a model. Send only bounded, redacted findings and scan metadata. Treat model output as explanation, not a new finding.
- Use environment variables for provider URL, model name, API key, and request timeout. Never hardcode, print, stage, or commit credentials. Do not read or overwrite `.env`; `.env.example` contains placeholders only.
- Keep ZIP/GitHub import protections, secret redaction, scan coverage semantics, safe report escaping, and source retention behavior.
- Preserve PostgreSQL records, Docker volumes, recovery backups, and every Alembic revision. Never use `docker compose down -v`, reset the database, or downgrade migrations.
- Run the relevant backend tests, Ruff checks, frontend lint/typecheck/build, and migration checks for changed behavior. Report checks truthfully.

## Existing worktree note

At the start of the multi-agent transition, Stage 2A/2B analyzer changes are present uncommitted. Preserve them. Do not include them in the Phase 0 documentation commit. Review and integrate them in a later focused analyzer phase after Phase 0.
