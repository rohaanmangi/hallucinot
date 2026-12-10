# HalluciNot

**AI Agent Code Auditor & Security Analyzer** — planned Python project scanner for code quality, security, prompt injection risks, agent tool safety, and evaluation practices.

> **Status:** Product reset and planning only. The existing checkout still contains the previous AI endpoint testing application. The new product described here is planned and has not been implemented. Do not treat old screens, APIs, tests, or setup instructions as the new product.

HalluciNot will accept a Python source project as a ZIP upload or a public GitHub repository URL. It will inspect source statically; it will not run submitted code or require model-provider credentials. Analysis will combine Python AST rules with Bandit, Semgrep, Ruff, pip-audit, and Pytest discovery/results where safely available. Findings describe detected patterns, potential risks, missing checks, or manual-review recommendations. They do not prove runtime security or exploitability.

## Planned MVP workflow

1. Import a Python project from ZIP or a public GitHub URL.
2. Review the project and start a scan.
3. HalluciNot automatically detects applicable files/frameworks and runs bounded checks.
4. Review scan status, evidence, severity, and remediation; download a PDF report.

Framework recognition is optional: LangGraph, CrewAI, AutoGen, and custom Python agents are analysis targets, not HalluciNot runtime dependencies.

## Planned stack

- Frontend: Next.js, TypeScript, Tailwind CSS, shadcn/ui; Impeccable during later UI implementation.
- Backend: Python 3.11, FastAPI, SQLAlchemy, PostgreSQL, Alembic, Pydantic, uv.
- Analysis: Python AST, Bandit, Semgrep, Ruff, pip-audit, pytest, deterministic HalluciNot rules.
- Reports: ReportLab.

Exact compatibility and versions will be pinned during implementation. Keep dependencies purposeful; see [Architecture](docs/ARCHITECTURE.md).

## Planned local setup

Prerequisites: Python 3.11, uv, Node.js/npm, and Docker Compose with PostgreSQL. After the planned implementation exists, the intended setup will resemble:

```powershell
Copy-Item .env.example .env
docker compose up -d postgres
Set-Location backend
uv sync
uv run alembic upgrade head
Set-Location ..\frontend
npm install
npm run dev
```

These commands are **not currently verified** for the new product. Configuration names, scripts, and ports will be finalized during implementation. Never commit `.env`; use placeholders in `.env.example` only. See [Development](docs/DEVELOPMENT.md).

## Documentation

- [Product requirements](docs/PRD.md)
- [Architecture and structure](docs/ARCHITECTURE.md)
- [Implementation roadmap](docs/ROADMAP.md)
- [Database](docs/DATABASE.md)
- [API](docs/API.md)
- [Analysis engine](docs/ANALYSIS_ENGINE.md)
- [Security](docs/SECURITY.md)
- [Testing](docs/TESTING.md)
- [Development](docs/DEVELOPMENT.md)
- [Change log](CHANGELOG.md)
- [Authoritative Codex instructions](CODEX.md)

## Current checkout and approval boundary

This repository still contains the previous chatbot/API evaluation implementation, its dependencies and its Git history. Existing uncommitted changes, ignored local environment/configuration, database volume, and Docker data must be preserved until explicit approval. The proposed cleanup and GitHub history replacement procedure is recorded in [ROADMAP](docs/ROADMAP.md). No implementation, cleanup, database reset, commit, or push is authorized by this planning package.
