# Database Design

**Status:** Project/Scan/Finding ORM models and additive migration are implemented. Offline SQL generation is verified; no database migration has been applied. Preserve existing rows/tables and the `hallucinot_pgdata` volume.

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

Project 1—many Scan; Scan 1—many Finding. Deleting a project cascades its scans/findings. The current importer removes source after successful scan while retaining metadata/findings; failed scans retain staged source for retry. PDF is generated from stored scan data and is not saved as a file.

## Migration strategy

The repository retains the previous Alembic lineage and PostgreSQL volume. The new revision adds tables and preserves earlier tables/records. Offline SQL generation passed; the migration has not been applied because the Docker database was unavailable. Verify the target database and a safe backup before applying it. Do not reset/drop tables or volumes or attempt an unreviewed data mapping.
