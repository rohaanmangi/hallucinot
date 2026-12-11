# Testing Strategy and Current Results

Tests use benign fixtures as source text or temporary files; submitted project files are never imported or executed by the test suite.

## Backend checks

From `backend/`:

```powershell
uv run ruff format --check app tests
uv run ruff check app tests
uv run pytest -q
uv run alembic upgrade head --sql
```

Current tests cover ZIP safety and limits, GitHub URL policy, project/scan API states, AST rules and redaction, static analyzer tool execution with a marker proving project code was not run, bounded tool output, dependency pin parsing, framework/test discovery, dashboard counts, finding response mapping, and PDF generation/route behavior/escaping. They do not yet cover a real PostgreSQL migration/API lifecycle.

## Frontend checks

From `frontend/`:

```powershell
npm run lint
npm run typecheck
npm run build
```

The Next.js dashboard uses live `/api/v1` data and provides loading, empty, error and scan-state displays. A live browser walkthrough against PostgreSQL is outstanding.

## Current verification record

- `uv run ruff format app tests`: passed (no remaining formatting changes).
- `uv run ruff check app tests`: passed.
- `uv run pytest -q`: **44 passed** after report/dashboard routes, analyzer rules, PDF route checks, sample-project coverage, and reliability rules.
- `uv lock --check`: passed.
- `uv run alembic upgrade head --sql`: generated SQL for the additive migration; tables `projects`, `scans`, and `findings` were present. No migration was applied.
- Frontend `npm.cmd run lint`, `npm.cmd run typecheck`, and `npm.cmd run build`: passed after finding filters and asynchronous scan-detail refresh were added.
- Docker-backed database migration/integration: not run; Docker daemon unavailable and port 5433 closed. Existing database and named Docker volume were not touched.

## Final acceptance still required

Use a verified disposable Postgres database, not an assumed local database. Preserve and back up the existing volume before any migration. Verify ZIP/GitHub import, scan creation/status, persisted findings and filters, PDF response, cascades, and the browser flow. Re-run all backend/frontend checks and inspect the demo at desktop and mobile widths. Do not execute sample-project source or its tests.
