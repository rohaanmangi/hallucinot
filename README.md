# HalluciNot

HalluciNot is a static code auditor for Python AI-agent projects. Import a ZIP archive or a public GitHub repository, review security and quality findings, and download a PDF report. HalluciNot analyzes source as data: it does not run submitted projects, install their dependencies, or require an AI-provider key.

## Features

- Secure, bounded ZIP and public GitHub imports.
- Static checks for code quality, security, prompt-injection risks, agent/tool safety, privacy, reliability, and evaluation/testing practices.
- Optional recognition of LangGraph, CrewAI, AutoGen, and custom Python agents.
- Evidence, severity, confidence, classification, and remediation for findings.
- Persisted projects and scan history, real dashboard counts, and PDF reports.
- An intentionally unsafe sample project for demonstrations in `examples/static_agent_sample/`. It is source material: do not run it.

Static findings are leads for review. They cannot prove runtime security or exploitability.

## Technology

- **Frontend:** Next.js, React, TypeScript, Tailwind CSS, lucide-react.
- **Backend:** Python 3.11, FastAPI, Pydantic, SQLAlchemy, PostgreSQL, Alembic, uv.
- **Analysis:** Python AST, Bandit, Semgrep, Ruff, pip-audit, deterministic rules, and static test discovery.
- **Reports:** ReportLab.

## Project layout

```text
backend/app/       API, database models, project import, scans, analysis, PDF reports
backend/alembic/   additive database migration history
backend/tests/     backend tests
frontend/src/app/  HalluciNot web application
frontend/public/   HalluciNot logo and favicon
examples/          source-only demonstration project
scripts/dev.mjs    starts the local backend and frontend
docs/              architecture, analyzer, and development notes
```

## Prerequisites

- Python 3.11 and [uv](https://docs.astral.sh/uv/).
- Node.js 20.9 or newer and npm.
- Docker Desktop with Docker Compose.

## Setup

In PowerShell, create the local environment file only if it does not already exist. Review its placeholder database password before first use; never overwrite an existing `.env`.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

Start PostgreSQL using the existing Compose service and persistent `hallucinot_pgdata` volume:

```powershell
docker compose up -d postgres
Set-Location backend
uv sync
uv run alembic upgrade head
Set-Location ..
Set-Location frontend
npm ci
Set-Location ..
npm run dev
```

Open <http://localhost:3000>. The API is available at <http://127.0.0.1:8000>. The frontend and API run as local development processes. Keep this unauthenticated MVP on localhost; do not expose it to untrusted networks. Never use `docker compose down -v`.

Configuration is read from the root `.env`. `DATABASE_URL` is required. The sample config also sets PostgreSQL credentials/port and local project storage, upload, GitHub request, and analyzer limits. Do not commit `.env` or real credentials. Keep staged source under the configured local storage path, which is ignored by Git.

## Use HalluciNot

1. Import a Python project from ZIP or enter its public GitHub URL.
2. Start a scan from the imported project.
3. Review scan status, findings, source evidence, and remediation.
4. Download the scan's PDF report.

The analysis runs automatically. Do not configure individual analyzers or provide credentials for submitted agents.

## Tests and checks

Backend, from `backend/`:

```powershell
uv run ruff format --check app tests
uv run ruff check app tests
uv run pytest -q
uv run alembic history
uv run alembic current
```

Frontend, from `frontend/`:

```powershell
npm ci
npm run lint
npm run typecheck
npm run build
```

See [Development](docs/DEVELOPMENT.md) for migration and troubleshooting guidance, [Architecture](docs/ARCHITECTURE.md) for the request flow, and [Analysis Engine](docs/ANALYSIS_ENGINE.md) for finding categories and limitations.
