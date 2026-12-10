# Architecture

**Status:** Planned; no new-product runtime is implemented yet.

## Decisions

- Frontend: Next.js App Router + TypeScript + Tailwind CSS + shadcn/ui. Apply Impeccable during frontend implementation.
- Backend: Python 3.11 + FastAPI + Pydantic + SQLAlchemy 2 + PostgreSQL + Alembic, managed by uv.
- Analysis: Python stdlib AST plus Bandit, Semgrep, Ruff, pip-audit, pytest-oriented static discovery, and deterministic custom rules.
- PDF: ReportLab.
- Keep one backend, one frontend, one PostgreSQL database, and a bounded in-process scan runner for the MVP. Do not add a queue or event bus. Persist scan stage/status and poll ordinary REST endpoints. On restart, mark abandoned active scans interrupted/failed with a clear message.
- Source remains untrusted; never execute it. Temporary working directories are isolated and removed after analysis where retention policy permits.

## Data flow

```text
ZIP upload / public GitHub URL
  -> import validation and bounded staging
  -> Project metadata in PostgreSQL
  -> Scan record and deterministic analyzer pipeline
  -> Findings + category metrics persisted
  -> REST polling and findings UI
  -> ReportLab PDF from persisted scan data
```

The analyzer pipeline inventories files, detects Python/framework/dependency context, runs applicable checks under limits, normalizes tool output into findings, records coverage/warnings, and finalizes the scan. Tool absence/failure is visible; do not silently fabricate results. Analyzer subprocesses receive no credentials and no network where practical.

## Proposed repository structure

```text
backend/
  pyproject.toml  uv.lock  alembic.ini
  app/
    main.py
    core/                 # settings, database/session, lifespan
    db/models/            # project, scan, finding
    api/                  # router registration and shared dependencies
    projects/             # import validation, service, repository, routes
    scans/                # lifecycle, service, repository, routes
    analysis/             # inventory, pipeline, normalization, rules/
    reports/              # ReportLab generation and routes
  alembic/versions/
  tests/                  # unit, integration, security
frontend/
  src/app/                # dashboard, projects, scans
  src/features/           # projects, scans, findings, reports
  src/components/         # shared shell and shadcn/ui composition
  src/lib/                # typed API client, shared utilities
docs/
```

Avoid a generic plugin framework or duplicated service/repository layers without a concrete need. Modules should be understandable to a beginner: route, service, persistence, analyzer, and schema responsibilities are explicit.

## Imports and scan execution

ZIP validation and GitHub archive retrieval are documented in [SECURITY](SECURITY.md). GitHub import should download a public repository archive over constrained HTTPS; no shell `git clone` or project build. Scan creation returns a scan ID; an in-process task performs bounded work and persists stage transitions. The UI polls scan detail. This is acceptable for a single-process academic MVP, not a horizontally scaled production job system.

## Reuse and replacement

Potentially reusable after review: FastAPI app/config/session/lifespan conventions, SQLAlchemy/Alembic/PostgreSQL foundation, health check, Next.js shell and typed API-client patterns, ReportLab dependency/patterns, `.gitignore` and local compose concept. Redesign schema, API, UI, security policy and analyzer pipeline. Remove/replace target, evaluation, graph, testing execution and old report behavior only after approval. Preserve local database volume and migration history until a data migration decision is made.
