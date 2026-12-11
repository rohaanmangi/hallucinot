# Development Guide

## Prerequisites

Python 3.11, uv, Node.js/npm, and Docker Desktop with PostgreSQL Compose service. The current environment did not have an available Docker daemon/Compose database, so migration and live API setup steps below are standard local instructions but were not verified end to end here.

## Start locally

Copy the placeholder config once and start the existing Compose PostgreSQL service. Do not remove its named volume.

```powershell
Copy-Item .env.example .env
docker compose up -d postgres
Set-Location backend
uv sync
uv run alembic upgrade head
uv run uvicorn app.main:app --reload
```

In a second terminal:

```powershell
Set-Location frontend
npm ci
npm run dev
```

Visit `http://localhost:3000`. The frontend defaults to `http://localhost:8000` for its API. `GET /api/health` reports database readiness. Never expose the unauthenticated MVP on a public network.

## Checks

From `backend/`: `uv run ruff format --check app tests`, `uv run ruff check app tests`, `uv run pytest -q`, and `uv run alembic upgrade head --sql`.

From `frontend/`: `npm run lint`, `npm run typecheck`, and `npm run build`.

See [Testing](TESTING.md) and the root [Session Checkpoint](../SESSION_CHECKPOINT.md) for latest verified results and blockers.

## Conventions

- Keep modules and API payloads direct; avoid unnecessary service/repository layers.
- Change Python dependencies with uv and keep `pyproject.toml`/`uv.lock` aligned; use `npm ci` from the committed frontend lockfile.
- Migrations are additive and reviewed. Do not reset PostgreSQL or delete Docker volumes.
- Use benign fixtures and stub external network/tool adapters. Never execute submitted code or tests.
- Do not read, print, stage, or commit `.env` or credentials. `.env.example` contains placeholders only.
- No auth, external AI APIs, queue, worker service, or runtime agent execution is part of the MVP.
