# HalluciNot

**AI Agent Code Auditor & Security Analyzer** is a Python static-analysis platform for reviewing source projects without running them. Import a ZIP or public GitHub repository, start a scan, review findings, and download a PDF report.

> **Implementation status (2026-12-11):** Backend APIs and analyzer, frontend, and PDF generation are implemented. Ruff, 46 backend tests, frontend lint/typecheck/build, and live PostgreSQL import/scan/findings/dashboard/history/PDF checks pass. The additive Alembic migration was applied after a verified database backup. A browser-rendered end-to-end walkthrough remains unverified because the available browser automation host was unavailable.

## What it checks

- Python code quality, security and dependency risk.
- Potential prompt injection and unsafe prompt construction.
- Agent tool permissions, validation and architecture concerns.
- Memory/privacy patterns such as shared module-level memory or credential-like values in logs.
- Evaluation and testing practices, identified statically; submitted test code is never run.

Findings describe detected patterns, potential risks, missing checks, or manual-review recommendations. Static analysis does not prove runtime security or exploitability. Framework recognition for LangGraph, CrewAI, AutoGen, and custom agents is optional.

`examples/static_agent_sample/` contains an intentionally unsafe, source-only example for demonstrations. Do not execute or import it.

## Stack

- Frontend: Next.js App Router, React, TypeScript, Tailwind CSS, lucide-react, Geist.
- Backend: Python 3.11, FastAPI, Pydantic Settings, SQLAlchemy 2, PostgreSQL, Alembic, uv.
- Analysis: Python AST, Bandit, Semgrep, Ruff, pip-audit, deterministic rules and static pytest discovery.
- Reports: ReportLab.

## Local development

Prerequisites: Python 3.11, [uv](https://docs.astral.sh/uv/), Node.js/npm, and Docker Desktop with Docker Compose.

```powershell
Copy-Item .env.example .env
docker compose up -d postgres
Set-Location backend
uv sync
uv run alembic upgrade head
uv run python -m app
```

In another terminal:

```powershell
Set-Location frontend
npm ci
npm run dev
```

Open `http://localhost:3000`; the API defaults to `http://localhost:8000`. `.env` is local-only and must never be committed. The Compose service uses the existing named volume `hallucinot_pgdata`; do not remove it or use `docker compose down -v`.

## Verification

From `backend/`:

```powershell
uv run ruff format --check app tests
uv run ruff check app tests
uv run pytest -q
uv run alembic upgrade head --sql
```

From `frontend/`:

```powershell
npm run lint
npm run typecheck
npm run build
```

At the current checkpoint, backend tests pass (46 tests), Ruff and lockfile checks pass, and frontend lint/typecheck/build pass. Live database integration passed for project imports, scans, findings/filtering, dashboard statistics, scan history, and PDF generation. The browser-rendered end-to-end walkthrough remains to be verified.

## Documentation

See [PRD](docs/PRD.md), [Architecture](docs/ARCHITECTURE.md), [API](docs/API.md), [Analysis engine](docs/ANALYSIS_ENGINE.md), [Security](docs/SECURITY.md), [Database](docs/DATABASE.md), [Testing](docs/TESTING.md), [Development](docs/DEVELOPMENT.md), [Roadmap](docs/ROADMAP.md), [Changelog](CHANGELOG.md), and the [session checkpoint](SESSION_CHECKPOINT.md). [CODEX.md](CODEX.md) is the single authoritative implementation instruction file.
