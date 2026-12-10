# Development Guide

**Status:** Instructions for the eventual application; commands are proposed, not verified for the replacement product.

## Prerequisites and setup (planned)

Python 3.11, uv, Node.js/npm, and Docker Compose/PostgreSQL. The eventual repository should provide an `.env.example` with placeholders only, document backend/frontend URLs, and keep `.env` ignored.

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
npm install
npm run dev
```

Exact root scripts, ports, and env keys must be finalized during Phase 1. No command here has been verified against the new application.

## Conventions

- Keep backend modules small and explicit: API route → service → SQLAlchemy persistence; analyzer rules return normalized findings.
- Use uv for Python dependency changes and keep `pyproject.toml` and `uv.lock` aligned. Use npm lockfile for frontend. Pin/version external analyzers and disclose versions.
- Migrations are additive and reviewed. Do not drop old tables or reset the database as part of normal development.
- Use only benign fixtures/mocked analyzer binaries in tests. Never execute imported project code.
- Run targeted pytest/Ruff and frontend lint/typecheck after approved implementation changes. Document exact output; tests are not run during the current documentation-only task.
- Never read or print `.env`, commit secrets, or include credentials in docs/logs. `.env.example` must contain placeholders.

## Eventual user workflow

The intended product user needs only to upload a ZIP or enter a public GitHub URL, start a scan, then review findings/download the report. Analyzer configuration, API keys, test authoring, and agent construction are not user steps.
