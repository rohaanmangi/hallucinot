# HalluciNot

**Don't Trust the Output. Test the Code.**

**Live application:** [hallucinot-t.vercel.app](https://hallucinot-t.vercel.app/)

HalluciNot statically reviews Python repositories for security patterns, AI-agent safety concerns, code quality, reliability, and missing testing or evaluation practices. Deterministic scanner output is authoritative; LangGraph specialists explain saved findings. Submitted code is treated as untrusted data and is never executed, imported, installed, or built.

## Why this project exists

AI-agent projects can combine ordinary Python defects with model-specific risks such as unsafe tool boundaries and prompt-injection exposure. Scanner output can be difficult to interpret and may overstate what a pattern proves. HalluciNot aims to give developers and students traceable findings, plain-language context, coverage limits, and practical next steps without claiming that static analysis proves exploitability or safety.

## Features

- Account registration, login, logout, session cookies, and per-user project/scan ownership.
- Import from public GitHub repositories in the web UI; a ZIP import API is also implemented.
- LangGraph primary scan workflow: deterministic analysis, persisted findings, category-based review routing, specialist review, and final scan status.
- Searchable, filterable, paginated findings with severity/category totals, evidence, location, and remediation.
- Persisted scan-activity history, automatic review results, scan-specific Reviewer Chat, and PDF reports.
- Responsive Next.js interface with light and dark themes.

## Technology

Next.js 16, React 19, TypeScript, FastAPI, Python 3.11, Pydantic, SQLAlchemy async, Alembic, PostgreSQL, LangGraph, LangChain ChatOpenAI (OpenAI-compatible provider), PostgreSQL checkpoint saver, Bandit, Semgrep, Ruff, pip-audit, Python AST analysis, and ReportLab.

## Architecture and workflow

See [the verified architecture and workflow diagrams](docs/architecture.md). At a high level:

```mermaid
flowchart LR
  U[User] --> FE[Next.js frontend]
  FE -->|same-origin /api rewrite| API[FastAPI]
  API --> IMP[ZIP or public GitHub import]
  API --> SG[LangGraph scan workflow]
  SG --> ANA[Deterministic Python analysis]
  ANA --> DB[(PostgreSQL: scans and findings)]
  SG --> SUP[Reviewer Supervisor]
  SUP --> SEC[Security Analysis]
  SUP --> AIR[AI Agent Risk]
  SUP --> QEV[Quality Evaluation]
  SEC --> TOOLS[Role-specific finding retrieval]
  AIR --> TOOLS
  QEV --> TOOLS
  SEC --> LLM[Configured model provider]
  AIR --> LLM
  QEV --> LLM
  SG --> CP[(PostgreSQL LangGraph checkpoints)]
  FE --> CHAT[Reviewer Chat]
  CHAT --> API
  API --> CP
  API --> PDF[ReportLab PDF]
```

The primary graph always runs deterministic analysis for a valid, non-empty imported source before AI routing. Findings remain stored even when model review is unavailable or partial. The Supervisor chooses only specialists applicable to saved categories. Specialist calls are isolated: valid completed results remain available when another specialist fails. No synthesis is presented as complete if the necessary specialist results are missing.

### The three specialists

Each specialist has a distinct prompt and a dedicated LangChain retrieval tool in its `ToolNode` subgraph. The tool returns only category-matched, redacted scan findings within a bounded UTF-8 context budget. The LLM interprets that context; strict Pydantic validation and scan finding-reference validation run locally.

| Specialist | Scope | Bound retrieval tool |
|---|---|---|
| Security Analysis | Security, secrets, and dependency findings | `get_security_findings` |
| AI Agent Risk | Prompt-injection, agent-safety, and privacy findings | `get_ai_agent_risk_findings` |
| Quality Evaluation | Code quality, evaluation, and reliability/testing findings | `get_quality_and_reliability_findings` |

The tool returns bounded serialized findings; it does not execute submitted code. Category routing and specialist execution are represented in persisted activity. See [architecture](docs/architecture.md) for state, checkpoint, and failure behavior.

### Findings and reports

Every finding originates from deterministic analysis and has a stored ID, category, severity, rule/source, location, evidence, and remediation where available. Severity and category totals are calculated from stored records. Severity groups include Critical, High, Medium, Low, and Informational. Filters and pagination do not remove or alter stored results. PDF generation includes saved scan findings and available review status; it distinguishes pattern detections from confirmed vulnerabilities.

### Reviewer Chat

Reviewer Chat validates scan ownership and uses stored findings without rescanning the repository. It uses the scan's checkpoint thread for automatic review/follow-up continuity, preserves user and scan identity in checkpoint state, and refuses thread reuse across scans or users. Model/provider errors can produce partial answers; deterministic findings remain available.

## Project layout

```text
backend/app/analysis/    deterministic analyzer, rules, coverage, redaction
backend/app/agent/       LangGraph reviewer, tools, schemas, provider, checkpointer
backend/app/scans/       scan graph/service, activity, findings API
backend/app/projects/    safe ZIP/GitHub import and project API
backend/app/auth/        registration, sessions, authentication
backend/app/reports/     authorized PDF report generation
backend/alembic/         versioned database migrations
backend/tests/           backend tests
frontend/src/app/        Next.js routes and application UI
docs/                    design and architecture documentation
```

## Local setup (Windows PowerShell)

Prerequisites: Python 3.11, [uv](https://docs.astral.sh/uv/), Node.js 20.9+ with npm, and Docker Desktop/Compose or a compatible PostgreSQL 16 instance.

From the repository root:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
docker compose up -d --wait postgres
Push-Location backend
uv sync --locked
uv run python -m app.migration_preflight
uv run alembic upgrade head
Pop-Location
Push-Location frontend
npm ci
Pop-Location
npm run dev
```

The root `npm run dev` launcher starts the backend and frontend for local development. Open `http://localhost:3000`; FastAPI's local API documentation is at `http://127.0.0.1:8000/docs`, and the health endpoint is `http://127.0.0.1:8000/api/health`.

For separate terminals after database/dependencies are ready:

```powershell
# Terminal 1
Set-Location backend
uv run --locked python -m app
```

```powershell
# Terminal 2
Set-Location frontend
$env:BACKEND_URL = "http://127.0.0.1:8000"
npm run dev
```

The Next.js rewrite forwards `/api/*` to `BACKEND_URL`. The backend needs PostgreSQL reachable at startup because it initializes the official LangGraph PostgreSQL checkpointer. Copy `.env.example` only if `.env` does not already exist. Set a strong local database password before using the Compose database. Never commit `.env` or place server secrets in frontend `NEXT_PUBLIC_*` variables.

The checked-in `app.migration_preflight` is read-only and detects legacy ownerless or mismatched records before the ownership revision. For an existing database, follow its explicit mapping guidance; do not assign legacy records arbitrarily. Never run migrations against a database you have not identified and backed up.

Important configuration names from `.env.example`: `DATABASE_URL`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT`, `CORS_ORIGINS`, `PROJECT_STORAGE_ROOT`, import/analysis size and timeout limits, `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`, `LLM_TIMEOUT_SECONDS`, `LLM_MAX_OUTPUT_TOKENS`, `AGENT_FINDING_CONTEXT_MAX_BYTES`, and `BACKEND_URL`. LLM settings are optional for deterministic scans and PDF reports; provider-backed review requires a supported configured provider.

## Import and run a scan

1. Register/sign in.
2. Import a public GitHub repository through the project page, or use the backend ZIP import API.
3. Start analysis from the project. Scan work runs as a background task in the backend process; the UI polls scan status and persisted graph activity.
4. Open results to see the deterministic summary, coverage, automatic review statuses, findings, and PDF action.
5. Ask Reviewer Chat about the same scan when model configuration is available. It uses persisted findings and the existing scan thread; it does not rescan.

The imported source directory is removed after a scan finishes. Stored finding evidence and metadata remain; a new scan requires reimporting the source.

## Verification commands

Backend, from `backend/`:

```powershell
uv run --locked pytest -q
uv run --locked ruff format --check .
uv run --locked ruff check .
uv lock --check
```

Frontend, from `frontend/`:

```powershell
npm run lint
npx tsc --noEmit
npm run build
```

The optional PostgreSQL restart-persistence test requires `HALLUCINOT_TEST_DATABASE_URL` to point to a separate disposable database, never the application database.

## Screenshots

No screenshots are currently included in this repository.

## Repository

[https://github.com/rohaanmangi/hallucinot](https://github.com/rohaanmangi/hallucinot)
