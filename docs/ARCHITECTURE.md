# Architecture

**Status:** Implementation is present locally; live database integration and browser end-to-end verification are pending. See [session checkpoint](../SESSION_CHECKPOINT.md).

## Decisions

- Frontend: Next.js App Router + TypeScript + Tailwind CSS; Geist and lucide-react. The current UI uses simple native controls and project CSS to keep the MVP small; shadcn/ui is not currently installed.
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
    modules/health/       # health route
    modules/dashboard/    # aggregate real counts
    projects/             # import validation, schemas, project and scan-create routes
    scans/                # lifecycle, history, details and findings
    analysis/             # inventory, pipeline, normalization, rules/
    reports/              # ReportLab generator and route
  alembic/versions/
  tests/                  # unit, integration, security
frontend/
  src/app/                # responsive dashboard, projects, scan history/details
  public/                 # HalluciNot wordmark
docs/
```

Avoid a generic plugin framework or duplicated service/repository layers without a concrete need. Modules should be understandable to a beginner: route, service, persistence, analyzer, and schema responsibilities are explicit.

## Imports and scan execution

ZIP validation and GitHub archive retrieval are documented in [SECURITY](SECURITY.md). GitHub import should download a public repository archive over constrained HTTPS; no shell `git clone` or project build. Scan creation returns a scan ID; an in-process task performs bounded work and persists stage transitions. The UI polls scan detail. This is acceptable for a single-process academic MVP, not a horizontally scaled production job system.

## Reuse and replacement

The preserved migration lineage and named PostgreSQL volume remain intact. The new models/migration are additive; no DB migration has yet been applied in this environment. The new frontend is a compact single dashboard that exposes the core project, scan, finding, and report workflows. It is not yet verified against a live DB.
