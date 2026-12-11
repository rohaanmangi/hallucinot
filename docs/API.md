# API Reference

Base path is `/api/v1`; JSON fields use snake_case and UUIDs are strings. The implementation currently provides these routes. Every error uses `{ "error": { "code", "message", "details" } }` and avoids internal paths/tracebacks.

## Health and dashboard

- `GET /api/health` — `{status, database}`; returns HTTP 503 when the database cannot be reached.
- `GET /api/v1/dashboard` — live aggregate counts: `projects_total`, `scans_in_progress`, and `scans_completed`.

## Projects

- `GET /api/v1/projects?limit=25&cursor=` — `{items, next_cursor}` in descending creation order.
- `POST /api/v1/projects/import/zip` — multipart field `file`; optional query `name`; returns `201` project summary.
- `POST /api/v1/projects/import/github` — JSON `{ "url": "https://github.com/owner/repo", "name": null }`; public canonical repositories only; returns `201` and resolved revision.
- `GET /api/v1/projects/{project_id}` — project metadata.
- `DELETE /api/v1/projects/{project_id}` — deletes project metadata and cascaded scans/findings; response `204`.
- `POST /api/v1/projects/{project_id}/scans` — creates a bounded automatic scan and returns `202` scan details. Rejects duplicate active scans or unavailable source with `409`.

Project response fields: `id`, `name`, `source_type`, `source_reference`, `source_revision`, `language`, `detected_frameworks`, `source_available`, `created_at`, `updated_at`.

## Scans and findings

- `GET /api/v1/scans?project_id=&limit=25` — recent scan rows; `limit` is 1–100.
- `GET /api/v1/scans/{scan_id}` — lifecycle status, timestamps, analyzer/tool versions, coverage, warnings, and error summary.
- `GET /api/v1/scans/{scan_id}/findings?category=&severity=&classification=&limit=100` — filtered finding list; limit is 1–500.
- `GET /api/v1/scans/{scan_id}/findings/{finding_id}` — one finding, scoped to the requested scan.
- `GET /api/v1/scans/{scan_id}/report.pdf` — generated PDF from persisted scan/findings; attachment download.

Scan status is `queued`, `running`, `completed`, `completed_with_warnings`, `failed`, or `interrupted`. Finding fields: `id`, `scan_id`, `category`, `rule_id`, `title`, `severity`, `confidence`, `classification`, `description`, `remediation`, `file_path`, `start_line`, `end_line`, `evidence`, and `source_tool`.

Finding categories are `code_quality`, `security`, `prompt_injection`, `agent_safety`, and `evaluation_testing`. Memory/privacy concerns are classified under security or agent safety to keep the database enum small. Classification is `detected_pattern`, `potential_risk`, `missing_check`, or `manual_review`; severity is `critical`, `high`, `medium`, `low`, or `info`; confidence is `high`, `medium`, or `low`.

Scans run in-process; clients poll scan detail. A process restart can mark an abandoned scan `interrupted`. No SSE or queue is used. Never return absolute server paths, archives, credentials, environment values, or unbounded tool output. The API currently has no authentication and is intended for local academic demonstration.

## Verification status

Route unit tests and the backend suite pass. PostgreSQL persistence and complete API/browser flows have not yet been verified against a live database in this environment. See [ROADMAP](ROADMAP.md) and [SESSION_CHECKPOINT](../SESSION_CHECKPOINT.md).
