# API Contract

**Status:** Planned contracts; current routes still implement the old product. Prefix planned routes with `/api/v1`; JSON uses snake_case and UUID strings. Use Pydantic request/response schemas and a consistent error envelope `{ "error": { "code": "...", "message": "...", "details": {} } }` with sanitized details.

## Projects

- `GET /api/health` — service/database status only.
- `GET /api/v1/projects?limit=&cursor=` — paginated project summaries and latest scan summary.
- `POST /api/v1/projects/import/zip` — multipart ZIP upload; returns `201` project summary. Enforce upload and archive limits before staging.
- `POST /api/v1/projects/import/github` — JSON `{ "url": "https://github.com/owner/repo" }`; only public repositories. Returns `201` project summary and resolved revision.
- `GET /api/v1/projects/{project_id}` — project and scan summaries.
- `DELETE /api/v1/projects/{project_id}` — explicit project deletion with cascaded metadata/findings; response `204`.

## Scans and findings

- `POST /api/v1/projects/{project_id}/scans` — start automatic scan; optional `{ "profile": "standard" }` only if a real bounded profile is implemented. Returns `202` `{ "id", "project_id", "status", "created_at" }`.
- `GET /api/v1/scans?project_id=&status=&limit=&cursor=` — paginated scan history.
- `GET /api/v1/scans/{scan_id}` — persisted lifecycle, timestamps, summary counts, category coverage, tool availability/version, warnings and limitations.
- `GET /api/v1/scans/{scan_id}/findings?category=&severity=&classification=&limit=&cursor=` — paginated finding summaries.
- `GET /api/v1/scans/{scan_id}/findings/{finding_id}` — full explanation, bounded evidence and remediation.
- `GET /api/v1/scans/{scan_id}/report.pdf` — generated PDF using the same persisted data.

## Data shape principles

Finding fields: `id`, `scan_id`, `category`, `rule_id`, `title`, `severity`, `confidence`, `classification`, `description`, `file_path`, `start_line`, `end_line`, `evidence`, `remediation`, `source_tool`. Scan status is one of queued/running/completed/completed_with_warnings/failed/interrupted. Never return absolute server paths, raw archives, credentials, environment variables, or unbounded tool output.

Scan progress uses ordinary polling of scan detail. No SSE. Since MVP execution is in-process, a restart may mark active scans interrupted. API status and warning text must reflect that accurately. Use `400` validation errors, `404` missing records, `413` upload limit, `422` invalid archive/repo, `429` capacity limits, and sanitized `500` errors as appropriate. Do not leak internal paths or tracebacks.
