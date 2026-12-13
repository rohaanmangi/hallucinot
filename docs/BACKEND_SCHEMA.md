# Backend Schema and API

## Persisted application data
Existing tables remain managed by the full Alembic lineage; no schema change is required for current behavior.

| Table | Main fields | Relationships |
|---|---|---|
| users | UUID, full name, normalized unique email, password hash, creation time | Owns projects and sessions; password hashes are not returned by API schemas. |
| user_sessions | UUID, user UUID, token hash, CSRF hash, expiry, creation time | Belongs to a user; raw session/CSRF tokens are held in cookies, not stored. |
| login_attempts | UUID, hashed rate-limit bucket, creation time | Used for bounded login throttling; no raw credential is stored. |
| projects | UUID, owner UUID, name, source type/reference/revision, fingerprint, storage key, language, frameworks, timestamps | Belongs to a user; one project has many scans; deletion cascades through scans. |
| scans | UUID, project UUID, owner UUID, lifecycle status, analyzer/tool versions, coverage JSONB, warnings, error, timestamps | Composite project/owner relationship prevents cross-owner association; one active scan per project; deletion cascades to findings. |
| findings | UUID, scan UUID, category, rule, title, severity, confidence, classification, description, remediation, file/lines, evidence, source tool, fingerprint | Belongs to a scan; indexed by scan/category/severity and scan/path. |

Coverage is separate from lifecycle. Detailed checks are stored in scans.coverage; old records without details serialize as unknown.

### Ownership migration caveat
The current revisions add owner fields as nullable, then require them. Run `uv run python -m app.migration_preflight` before completing the ownership migration. If the database is before `b7814d8ac019` and has projects/scans, first apply only that additive revision; then explicitly map each project to its intended user, assign its scans to the same user, and rerun the preflight. The command is read-only and checks missing owners, invalid user/project references, and project/scan owner mismatches. It does not apply migrations. Direct Alembic commands bypass it, so operators must follow this procedure.

## Source storage and retention
Extracted source is stored below PROJECT_STORAGE_ROOT under a UUID key and is treated only as data. Production requires persistent storage if projects must remain scannable across restarts. Authenticated routes derive the user from the server-validated session; project, scan, finding, report, dashboard, and reviewer lookups are owner-scoped. Production deployment and browser acceptance are not verified.

## LangGraph conversations
The primary scan lifecycle is a LangGraph workflow: the scan graph invokes the existing deterministic analyzer, persists its findings through SQLAlchemy, routes matching finding categories to the reviewer graph, and finalizes scan status. Finding records and scan rows remain the durable source of truth; the workflow state itself is not stored as a duplicate checkpoint. The official AsyncPostgresSaver owns its checkpoint tables and uses its idempotent setup on startup. One saver is open for the FastAPI lifespan and closed on shutdown. Checkpoints share the configured PostgreSQL database but are outside SQLAlchemy models and Alembic migrations. Threads are UUIDs and graph state records scan_id and user_id. The chat API rejects a thread tied to a different scan or user. Project deletion removes checkpoints associated with its scans. Checkpoint records are not returned to the client. Live restart-persistence acceptance is not claimed here.

## API routes
- GET /api/health: application and database health.
- POST /api/v1/auth/register, POST /api/v1/auth/login, GET /api/v1/auth/me, POST /api/v1/auth/logout: account and cookie-session lifecycle.
- GET /api/v1/dashboard: persisted aggregates for the authenticated user.
- GET /api/v1/projects?limit=&cursor=: cursor-paginated projects and actual source availability.
- POST /api/v1/projects/import/zip: backend ZIP compatibility route; not shown in the current frontend.
- POST /api/v1/projects/import/github: accepts {url, name?} for a public repository.
- GET /api/v1/projects/{project_id}: project details.
- POST /api/v1/projects/{project_id}/scans: create/start a scan.
- GET /api/v1/scans?project_id=&limit= and GET /api/v1/scans/{scan_id}: history and detail.
- GET /api/v1/scans/{scan_id}/findings?category=&severity=&limit=&offset=: bounded page; category and severity use AND. ai_agent_safety aliases prompt_injection plus agent_safety.
- GET /api/v1/scans/{scan_id}/findings/summary?category=&severity=: aggregates over matching persisted records.
- GET /api/v1/scans/{scan_id}/findings/{finding_id}: scan-owned finding.
- GET /api/v1/scans/{scan_id}/report.pdf: stored scan PDF.
- POST /api/v1/agent/chat: message, optional project_id or scan_id, optional thread_id; returns response, thread/scan IDs, status, routed agents, activity, tools, finding references, and specialist results.

Authentication uses HttpOnly sessions, CSRF validation for unsafe cookie-authenticated requests, expiration, and bounded login attempts. Validation and application failures use structured safe errors. Provider exception text and credentials are not returned. Production security configuration and deployment remain unverified.
