# Codex Instructions

## Purpose

HalluciNot statically analyzes Python AI-agent source projects imported from ZIP or public GitHub. Its core workflow is project import, scan, findings review, and PDF download. Framework recognition is optional. This repository is intentionally a small single-backend, single-frontend application.

## Stack and boundaries

- Frontend: Next.js, TypeScript, Tailwind CSS, React.
- Backend: Python 3.11, FastAPI, Pydantic, SQLAlchemy, PostgreSQL, Alembic, uv.
- Analysis: Python AST, Bandit, Semgrep, Ruff, pip-audit, static pytest discovery, and deterministic rules.
- Reports: ReportLab.
- Target frameworks such as LangGraph, CrewAI, and AutoGen are recognized as source patterns; do not add them as HalluciNot runtime dependencies.

Do not add authentication, LLM/API providers, target-agent execution, queues, orchestration, MCP, browser testing, multi-language analysis, or unrelated product features. Avoid new dependencies and architectural layers unless needed by a current requirement.

## Implementation rules

- Inspect existing code, tests, database schema, and migration dependencies before editing or deleting.
- Prefer direct modules and functions that a beginner can follow. Keep API and finding contracts consistent with the database and UI.
- Use `uv` for backend dependency changes and preserve `uv.lock`; use `npm ci` against the frontend lockfile.
- Update concise documentation when behavior or developer commands change.
- Run relevant tests, Ruff format/lint, frontend lint/typecheck/build, and migration checks. Report exactly what ran and any gaps.
- Make a meaningful commit after verified work. Push only when explicitly requested; never force-push.

## Security requirements

- Treat project archives, source, manifests, GitHub responses, analyzer output, and findings as untrusted.
- Never import, execute, test, build, or install a submitted project or its dependencies.
- Keep ZIP traversal, symlink/special-file, size, and extraction protections. Validate public GitHub URLs and constrain network requests against SSRF.
- Run installed analyzers with fixed arguments, no shell, bounded time/output, restricted environment, and bundled rules only.
- Redact secrets from evidence; keep findings bounded and paths relative. Escape report content and render UI content as text.
- Preserve the additive Alembic history and PostgreSQL volume. Never reset/drop database data or run `docker compose down -v`.
- Never read, print, stage, or commit `.env`, credentials, database files, user data, or recovery backups. Preserve `.gemini/`, `var/`, local environment setup, and the old Git backup unless explicitly asked to review an individual item.
- Static analysis identifies patterns and potential risks; never claim it proves security or exploitability.

## Local workflow

Use the commands in [README](README.md) and [Development](docs/DEVELOPMENT.md). The supported Windows backend launcher is `uv run python -m app`; it selects the event-loop policy required by the async PostgreSQL driver.
