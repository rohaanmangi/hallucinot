# HalluciNot

HalluciNot statically reviews Python projects, including AI-agent applications. It helps developers and students find risky code patterns, understand their impact, and decide what to address first. Imported code is read as data; HalluciNot never runs, imports, installs, builds, or tests a submitted project.

The deterministic analyzer is the source of findings. An optional LangGraph Supervisor routes questions to three specialists that retrieve and explain saved findings. The reviewers do not create vulnerabilities or replace analyzer results.

## Features

- Import a public GitHub repository and start a persisted scan.
- Analyze Python code for code quality, security, AI-agent safety, and reliability/testing concerns.
- View actual category and severity totals, coverage, filtered/paginated findings, evidence, and remediation.
- Download a PDF report and revisit scan history.
- Ask optional scan-specific reviewer questions with visible routing, tools, partial status, and persistent conversation threads.
- Use the responsive interface in light or dark mode.

## Technology

- Frontend: Next.js 16, React 19, TypeScript, Tailwind CSS, Lucide.
- Backend: Python 3.11, FastAPI, Pydantic, SQLAlchemy, Alembic, PostgreSQL, uv.
- Analysis: Python AST, Bandit, Semgrep, Ruff, pip-audit, deterministic rules and test discovery.
- Review and reports: LangGraph, OpenAI-compatible chat API, official PostgreSQL checkpoint saver, ReportLab.

## Architecture

```mermaid
flowchart LR
  U[User] --> FE[Next.js web app]
  FE --> API[FastAPI]
  GH[Public GitHub] -->|bounded archive download| API
  API --> DB[(PostgreSQL)]
  API --> SCAN[Static scan service]
  SCAN --> TOOLS[AST · Bandit · Semgrep · Ruff · pip-audit]
  TOOLS --> DB
  API --> LG[LangGraph Supervisor]
  LG --> SEC[Security Analysis]
  LG --> AIR[AI Agent Risk]
  LG --> QUAL[Code Quality and Evaluation]
  SEC --> DB
  AIR --> DB
  QUAL --> DB
  LG --> LLM[Configured model provider]
  LG --> CP[(PostgreSQL checkpoints)]
  API --> PDF[ReportLab PDF]
```

## Prerequisites

- Windows, macOS, or Linux.
- Python 3.11, [uv](https://docs.astral.sh/uv/), Node.js 20.9+, and npm.
- Docker Desktop with Docker Compose (or a compatible local PostgreSQL instance).

## Local setup

From the repository root, in PowerShell:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
docker compose up -d --wait postgres
Push-Location backend
uv sync --locked
uv run alembic upgrade head
Pop-Location
Push-Location frontend
npm ci
Pop-Location
npm run dev
```

Open `http://localhost:3000`. The root development launcher starts the API at `http://127.0.0.1:8000`, uses the existing Compose PostgreSQL service, and stops only services it started. Do not replace an existing `.env` or run `docker compose down -v`.

To run services separately after preparing the database and dependencies:

```powershell
# Terminal 1, from backend/
uv run --locked python -m app

# Terminal 2, from frontend/
$env:BACKEND_URL = "http://127.0.0.1:8000"
npm run dev
```

The frontend sends API requests through the Next.js same-origin rewrite. `BACKEND_URL` is used by that rewrite. Backend CORS is configured with `CORS_ORIGINS` for direct development integrations.

## Environment configuration

Copy `.env.example` only when `.env` does not already exist. Configure `DATABASE_URL` to match your PostgreSQL instance and Compose settings. The example values are for local development only; choose a strong database password before any shared deployment.

Important settings (all are read by the backend from `.env` or the process environment):

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL SQLAlchemy connection URL (required). |
| `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT` | Local Compose database settings. |
| `CORS_ORIGINS` | Allowed browser origins for direct API access. |
| `PROJECT_STORAGE_ROOT` | Local storage for safely extracted project source. |
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | Optional OpenAI-compatible reviewer provider. |
| `LLM_TIMEOUT_SECONDS`, `LLM_MAX_OUTPUT_TOKENS` | Reviewer request bounds. |
| `BACKEND_URL` | Frontend server-side rewrite destination; root launcher sets it from local settings. |

The static analyzer and PDF reports do not require an LLM key. Never share `.env`, print provider/database credentials, or place secrets in frontend `NEXT_PUBLIC_*` variables.

## Use HalluciNot

1. Paste a public GitHub repository URL and select **Import project**. Private repositories are not supported.
2. Select **Start scan** for the imported project. HalluciNot inventories and scans source without executing it or installing its dependencies.
3. Open the result from scan history. Review the actual totals and coverage, filter findings, expand details for evidence and remediation, and download the PDF.
4. To use reviewers, configure an OpenAI-compatible provider, open the completed scan, and ask a question. A full audit routes to all three specialists; focused questions can route to fewer. Provider failures are shown as incomplete, not hidden.

Sample questions:

- What should I fix first based on this scan?
- Explain the AI-agent safety findings in everyday language.
- Which saved findings concern exposed credentials?
- Summarize the recorded results for a non-technical stakeholder.

## Development and tests

Backend commands, from `backend/`:

```powershell
uv run --locked pytest -q
uv run --locked ruff format --check .
uv run --locked ruff check .
uv lock --check
uv run alembic history
uv run alembic current
```

The optional PostgreSQL restart-persistence test requires `HALLUCINOT_TEST_DATABASE_URL` to point to a separate disposable database. Never point it at the application database.

Frontend commands, from `frontend/`:

```powershell
npm run lint
npm run typecheck
npm run build
```

## Deployment status

**No public deployment is configured yet.** There are currently no verified frontend or backend deployment URLs. Deployment needs managed PostgreSQL, persistent project-source storage, provider secrets (if reviewer chat is enabled), platform access, and a safe access-control decision. The current API has no user authentication or per-user data ownership; exposing it directly to the public internet would allow unauthenticated project/scan access and resource use. Do not deploy it publicly until the API is protected. See the deployment requirements in [Technical Requirements](docs/TECHNICAL_REQUIREMENTS.md).

## Security limits

Static analysis can miss issues and can flag safe patterns. Coverage says which checks ran; it does not certify a project as safe or prove exploitability. Dependency advisories are limited to supported pinned manifests and advisory availability. Secret redaction recognizes common formats but is not universal. Reviewer explanations are optional, may be incomplete or inaccurate, and must be checked against the stored finding. The application currently has no authentication and is intended for trusted local use.

## Documentation

- [Product Requirements](docs/PRODUCT_REQUIREMENTS.md)
- [Technical Requirements](docs/TECHNICAL_REQUIREMENTS.md)
- [UI/UX Brief](docs/UI_UX_BRIEF.md)
- [Backend Schema](docs/BACKEND_SCHEMA.md)
- [High-Level Design](docs/HIGH_LEVEL_DESIGN.md)
- [Low-Level Design](docs/LOW_LEVEL_DESIGN.md)
- [Codex implementation guidance](CODEX.md)
- [Changelog](CHANGELOG.md)
