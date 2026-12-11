# Backend Schema and API

## Persisted application data
Existing tables remain managed by the full Alembic lineage; no schema change is required for current behavior.

| Table | Main fields | Relationships |
|---|---|---|
| projects | UUID, name, source type/reference/revision, fingerprint, storage key, language, frameworks, timestamps | One project has many scans; deletion cascades through scans. |
| scans | UUID, project UUID, lifecycle status, analyzer/tool versions, coverage JSONB, warnings, error, timestamps | Belongs to a project; one active scan per project; deletion cascades to findings. |
| findings | UUID, scan UUID, category, rule, title, severity, confidence, classification, description, remediation, file/lines, evidence, source tool, fingerprint | Belongs to a scan; indexed by scan/category/severity and scan/path. |

Coverage is separate from lifecycle. Detailed checks are stored in scans.coverage; old records without details serialize as unknown.

## Source storage and retention
Extracted source is stored below PROJECT_STORAGE_ROOT under a UUID key and is treated only as data. Production requires persistent storage if projects must remain scannable across restarts. The application has no login or per-user ownership; keep it trusted/local until protected.

## LangGraph conversations
The official AsyncPostgresSaver owns its checkpoint tables and uses its idempotent setup on startup. One saver is open for the FastAPI lifespan and closed on shutdown. Checkpoints share the configured PostgreSQL database but are outside SQLAlchemy models and Alembic migrations. Threads are UUIDs and graph state records scan_id. The chat API rejects a thread tied to a different scan. Checkpoint records are independent of project/scan cascades and are not returned to the client.

## API routes
- GET /api/health: application and database health.
- GET /api/v1/dashboard/summary: persisted dashboard aggregates.
- GET /api/v1/projects?limit=&cursor=: cursor-paginated projects and actual source availability.
- POST /api/v1/projects/import/github: accepts {url, name?} for a public repository.
- GET /api/v1/projects/{project_id}: project details.
- POST /api/v1/projects/{project_id}/scans: create/start a scan.
- GET /api/v1/scans?project_id=&limit= and GET /api/v1/scans/{scan_id}: history and detail.
- GET /api/v1/scans/{scan_id}/findings?category=&severity=&limit=&offset=: bounded page; category and severity use AND. ai_agent_safety aliases prompt_injection plus agent_safety.
- GET /api/v1/scans/{scan_id}/findings/summary?category=&severity=: aggregates over matching persisted records.
- GET /api/v1/scans/{scan_id}/findings/{finding_id}: scan-owned finding.
- GET /api/v1/scans/{scan_id}/report.pdf: stored scan PDF.
- POST /api/v1/agent/chat: message, optional project_id or scan_id, optional thread_id; returns response, thread/scan IDs, status, routed agents, activity, tools, finding references, and specialist results.

Validation and application failures use structured safe errors. Provider exception text and credentials are not returned. Unauthenticated API access is a deployment blocker.
