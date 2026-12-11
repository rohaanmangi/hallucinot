# Architecture

HalluciNot is one FastAPI backend, one Next.js frontend, and one PostgreSQL database. Scans run in a bounded in-process task; the MVP has no queue or worker service.

## Main parts

- `backend/app/projects/` validates ZIP and public GitHub imports and manages project records.
- `backend/app/scans/` creates scans, tracks status, and returns scan history and findings.
- `backend/app/analysis/` inventories source, runs applicable static analyzers, and normalizes findings.
- `backend/app/reports/` builds a PDF from persisted scan and finding data.
- `backend/app/modules/dashboard/` and `health/` expose database-backed dashboard totals and readiness.
- `backend/app/db/models/` defines Project, Scan, and Finding entities. Alembic owns schema changes.
- `frontend/src/app/` renders the dashboard, import workflow, project list, scans, findings, and report links from the API.

## Scan flow

```text
ZIP upload or public GitHub URL
  -> validate and stage bounded source
  -> persist Project and Scan
  -> scan files with AST and installed static analyzers
  -> persist normalized Findings, coverage, and warnings
  -> show status/findings and offer a generated PDF
  -> remove staged source after a successful scan
```

Project source is never executed, imported, built, tested, or installed. Project metadata, scan summaries, and findings remain in PostgreSQL. PDFs are generated on request and are not stored as files. Failed scans may retain staged source for retry.

## Data and limitations

The database has three core entities: Project has many Scans; Scan has many Findings. Dashboard totals are aggregate database queries. No separate metrics table is needed. Review [Development](DEVELOPMENT.md) for migration guidance and [Analysis Engine](ANALYSIS_ENGINE.md) for analyzer behavior.

The scan runner is intentionally simple and single-process. An application restart can interrupt active scans; the service marks abandoned work as interrupted. The MVP has no authentication or production-grade multi-user isolation. Keep it on localhost for demonstrations.
