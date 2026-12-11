# HalluciNot

HalluciNot is a Python AI-agent security auditor being extended with a LangGraph Supervisor and three specialized review agents. The existing application already imports Python projects, runs bounded static analysis, stores findings and scan history in PostgreSQL, and generates PDF reports. The multi-agent chat is planned; it is not implemented yet.

The analyzer remains the authority for deterministic findings. The agents will explain redacted findings and coverage, coordinate follow-up questions, and clearly describe missing or incomplete checks. They will not execute submitted code or create unsupported vulnerability claims.

## Existing capabilities

- Import a ZIP or public GitHub repository.
- Run static Python checks with AST rules, Bandit, Semgrep, Ruff, pip-audit where supported, and test discovery.
- Review findings, source evidence, severity, confidence, classification, remediation, and per-check coverage.
- Review project and scan history and download PDF reports.
- Recognize LangGraph, CrewAI, and AutoGen as target frameworks; framework detection is optional.

## Planned multi-agent features

- A conditional LangGraph Supervisor.
- Security Analysis, AI Agent Risk, and Code Quality and Evaluation specialists with separate tool bindings.
- A FastAPI chat endpoint and a minimal chat screen that shows real node/tool activity.
- PostgreSQL-backed conversation checkpointing and follow-up continuity.
- Configurable OpenAI-compatible model settings. A configured provider is required for chat; existing static scans remain useful without model credentials.

See [Project Plan](docs/PROJECT_PLAN.md), [Implementation Phases](docs/IMPLEMENTATION_PHASES.md), and [Requirements Traceability](docs/REQUIREMENTS_TRACEABILITY.md) for the staged scope and current completion status.

## Technology

- **Frontend:** Next.js, React, TypeScript, Tailwind CSS.
- **Backend:** Python 3.11, FastAPI, Pydantic, SQLAlchemy, PostgreSQL, Alembic, uv.
- **Analysis:** Python AST, Bandit, Semgrep, Ruff, pip-audit, deterministic rules, static test discovery.
- **Reports:** ReportLab.
- **Planned agent runtime:** LangGraph and an OpenAI-compatible chat model adapter. These dependencies are not installed in the current backend yet; the exact versions will be selected and locked in Phase 1 after API and driver compatibility checks.

## Repository layout

```text
backend/app/       FastAPI, projects, scans, analyzer, database, reports
backend/alembic/   Existing additive database migration history
backend/tests/     Backend tests and inert analyzer fixtures
frontend/src/app/  Next.js application
examples/          Source-only demonstration projects
docs/              Product plan, phase plan, architecture, traceability, analyzer notes
```

## Prerequisites

- Python 3.11 and [uv](https://docs.astral.sh/uv/).
- Node.js 20.9 or newer and npm.
- Docker Desktop with Docker Compose for the existing PostgreSQL service.

## Existing application setup

In PowerShell, create the local environment file only if it does not already exist. Never overwrite an existing `.env`:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

Start PostgreSQL using the existing Compose service and persistent volume:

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

Open <http://localhost:3000>. The API is available at <http://127.0.0.1:8000>. Keep the unauthenticated development application on localhost. Never use `docker compose down -v` or reset the database.

The current `.env.example` documents PostgreSQL, CORS, import, analyzer, and local development settings. Planned model settings will be added there with placeholders before the chat feature is implemented. Provider API keys must be supplied locally and must never be committed.

## Current usage

1. Import a Python project from ZIP or enter a public GitHub URL.
2. Start a scan from the imported project.
3. Review scan status, findings, coverage, evidence, and remediation.
4. Download the PDF report.

The analysis runs automatically. HalluciNot analyzes submitted code as data and does not import, execute, build, install dependencies from, or run tests from submitted projects.

## Development checks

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

See [Development](docs/DEVELOPMENT.md) for troubleshooting and migration guidance, [Architecture](docs/ARCHITECTURE.md) for current and planned request flows, and [Analysis Engine](docs/ANALYSIS_ENGINE.md) for checks and limitations.

## Limitations

Static analysis reports code patterns and potential risks. It cannot prove exploitability or prove that an agent is secure. The planned language model will summarize available findings only; its explanation may be incomplete and must not be treated as an independent security verdict. The MVP has no authentication and should remain local during demonstrations.
