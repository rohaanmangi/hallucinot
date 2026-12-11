# Development

## Requirements

- Python 3.11, uv, Node.js 20.9 or newer, npm, and Docker Desktop with Compose.
- The repository's PostgreSQL Compose service and named `hallucinot_pgdata` volume.

## Local setup and startup

Run from the repository root in PowerShell. Create `.env` from the placeholder once only; do not replace an existing local configuration.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
docker compose up -d --wait postgres
Push-Location backend
uv sync
uv run alembic upgrade head
Pop-Location
Push-Location frontend
npm ci
Pop-Location
npm run dev
```

The root development script starts the backend and frontend and waits for the existing PostgreSQL service. The application is available at `http://localhost:3000`; the API is on `http://127.0.0.1:8000`. Use `Ctrl+C` to stop the development processes. Keep the unauthenticated app local. Do not use `docker compose down -v`.

`DATABASE_URL` is required and must match the PostgreSQL credentials and port configured in `.env`. `PROJECT_STORAGE_ROOT` defaults to `var/projects`. ZIP size, archive limits, GitHub request timeout, scan limits, analyzer timeout/output limits, and queued-scan capacity have safe defaults in `backend/app/core/config.py`; adjust only when needed for a local demonstration.

## Tests and quality checks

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

Tests use synthetic source and safe temporary fixtures. Do not execute the demonstration project or submitted projects/tests.

## Database migrations

All schema changes must be additive. Check `uv run alembic current` and `uv run alembic history` before a migration. The current database revision is `6c6c8f8f1b21`; the full chain begins at `14a72880d7ad`. Earlier revisions create the previous schema, but remain required ancestors of the current revision for this database and clean installations. Do not delete, squash, rewrite, or downgrade the applied chain. Before applying a migration to a database containing user data, verify the target, make a backup, review generated SQL, then run `uv run alembic upgrade head`. Never reset the database or remove its Docker volume.

## Troubleshooting

- **PostgreSQL not ready:** run `docker compose ps` and `docker compose logs postgres`; confirm port 5433 is available. Preserve the existing volume and inspect the configured endpoint before changing anything.
- **Database connection failed:** check that `DATABASE_URL` matches `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, and `POSTGRES_PORT` in `.env`. Do not print or share the URL.
- **Windows async driver event-loop error:** start the API through `uv run python -m app` (the root `npm run dev` launcher uses this supported entry point), not direct `uvicorn` invocation.
- **Analyzer skipped or warning shown:** install locked backend dependencies with `uv sync`; check the scan's coverage and warnings. Do not install dependencies from an imported project.
- **Frontend dependency/build issue:** from `frontend/`, run `npm ci`, then the lint, typecheck, and build commands above. `next-env.d.ts`, `.next`, and `tsconfig.tsbuildinfo` are generated and ignored.

Never commit `.env`, local database files, reports, caches, build output, or real credentials. Keep local source staging under the configured ignored storage path.
