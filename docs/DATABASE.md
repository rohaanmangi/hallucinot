# Database Design

**Status:** Planned. Existing schema belongs to the old product; no new schema has been applied.

Use PostgreSQL and SQLAlchemy 2 with Alembic. Keep three core entities; calculate dashboard totals from queries and category coverage from stored scan summary JSON/columns only if needed. Avoid a separate metrics table in MVP.

## Entities

### Project

- `id` UUID primary key.
- `name` (bounded string), `source_type` (`zip` or `github`), `source_reference` (sanitized repo URL or display filename), `source_revision` (optional commit SHA), `created_at`, `updated_at`.
- `language` fixed to `python` for MVP; optional detected framework names; optional `source_fingerprint` for identifying exact imported content.
- Index `created_at`; optional unique `(source_type, source_fingerprint)` only if duplicate behavior is explicitly chosen.

### Scan

- `id` UUID primary key; `project_id` FK to Project with `ON DELETE CASCADE` after retention policy is approved.
- `status`: `queued`, `running`, `completed`, `completed_with_warnings`, `failed`, `interrupted`.
- `started_at`, `completed_at`, `created_at`; `tool_versions` JSON; `coverage` JSON for tool/category/file counts; bounded `error_summary` and warning list; optional analyzer version.
- Index `(project_id, created_at DESC)`, `(status, created_at)`.

### Finding

- `id` UUID primary key; `scan_id` FK to Scan with `ON DELETE CASCADE`.
- `category`, stable `rule_id`, `title`, `severity`, `confidence`, `classification`, `description`, `remediation`.
- Optional relative `file_path`, `start_line`, `end_line`, sanitized bounded `evidence`, `source_tool`, `fingerprint`.
- Index `(scan_id, category, severity)`, `(scan_id, file_path)`, optional `(scan_id, fingerprint)` for duplicate suppression.

Use UTC timestamps, bounded fields, and database constraints for enums/statuses where portable. Do not store raw ZIP blobs or complete repository source in PostgreSQL. Dashboard metrics are derived from project/scan/finding records.

## Relationships and retention

Project 1—many Scan; Scan 1—many Finding. Deleting a project should clearly explain that its scans/findings will also be removed, then cascade in one transaction. MVP should provide explicit project deletion and configurable source staging cleanup. Define retention duration for temporary source before Phase 1; default to deleting staging after scan while retaining metadata/findings. PDF can be generated from stored scan data and need not be stored as a file.

## Migration strategy

The checkout contains an existing Alembic lineage and PostgreSQL volume for the old product. Do not reset/drop tables or volume. Add new tables through additive migrations and retain old tables/records initially. Confirm actual deployed Alembic revision and DB backup before migration. Old targets/evaluations do not map directly to Projects/Scans/Findings; preserve them untouched unless a separately reviewed migration is approved. Defer destructive retirement until new app works and data disposition is explicit.
