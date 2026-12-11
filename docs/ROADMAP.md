# Implementation Roadmap

**Current state:** Phase 0 is complete. Phase 1 acceptance is blocked on a safe live PostgreSQL integration run. Phases 2–4 have substantial local implementation and checks, but remain unverified as an end-to-end application. See the root [session checkpoint](../SESSION_CHECKPOINT.md).

## Phase 0 — Product reset and documentation

**State:** Complete. The clean baseline was pushed to `origin/main` at `c1823a9ceb8ce22621cb33007154393192c895a3`. Old Git history is recoverable from the verified bundle and local archive ref; pre-reset working changes are preserved in a local stash/archive.

## Phase 1 — Backend foundation

**State:** Implemented locally; database integration is blocked/unverified.

**Deliverables:** FastAPI/settings/session foundation; additive Project/Scan/Finding models and migration; health/dashboard/project/scan routes; secure ZIP and public GitHub intake; in-process bounded scan lifecycle.

**Checks completed:** import/API unit tests, Ruff, lockfile check, and offline Alembic SQL generation. No uploaded source is executed.

**Acceptance still needed:** Apply the migration to a suitable PostgreSQL instance without modifying or resetting the preserved user database; verify persistence, cascades and endpoints against that DB. Docker was unavailable and the configured Compose port was closed during this session. Do not claim database integration works until this succeeds.

## Phase 2 — Static analysis engine

**State:** Implemented locally and unit tested; end-to-end persistence awaits Phase 1 database verification.

**Deliverables:** bounded source inventory, framework hints, Python AST/custom rules, Ruff/Bandit/Semgrep adapters, dependency advisory lookup using exact public pins, secret redaction, normalized finding classifications, coverage and warnings, static testing discovery.

**Coverage:** code quality; security and privacy; prompt injection; agent architecture/tool safety; reliability/evaluation/testing. Memory/privacy checks are mapped to existing `security` and `agent_safety` categories to keep the schema small.

**Acceptance still needed:** Add broader fixture coverage for all rules, inspect false positives, verify analyzer output/rule contracts, and confirm findings persist through the scan lifecycle on PostgreSQL.

## Phase 3 — Frontend

**State:** First complete screen implementation is local; API-backed browser flow remains unverified.

**Deliverables:** HalluciNot wordmark, responsive dashboard, ZIP/GitHub import, project list/details, scan start/status/history, finding evidence/remediation, dashboard counts from aggregate API queries, and PDF download action.

**Checks completed:** ESLint, TypeScript typecheck and optimized Next.js production build.

**Acceptance still needed:** Browser review at desktop/mobile sizes and import → scan → findings workflow against the verified backend/database. Current UI combines these MVP views into one navigable dashboard for simplicity.

## Phase 4 — Reports and final verification

**State:** PDF endpoint/generator and focused PDF unit test are implemented locally. Final integration is pending.

**Deliverables:** ReportLab report with scan status, tool versions, coverage/warnings, findings, relative locations, evidence, remediation, and limits; demo fixture; security and API regression suite; complete startup/demo instructions.

**Acceptance still needed:** Validate generated PDF through the API using persisted scan data; test filters, report escaping and result consistency; run a browser end-to-end demo; verify fresh setup and all checks. No destructive DB operation is in scope.

## Workflow and safety

- Finish and verify the blocked database step before publishing dependent work. When the dependency is unavailable, continue independent analyzer/frontend/report tests locally and document the blocker.
- Make meaningful local commits for completed milestones. Push only a completed, verified phase; never force-push or publish unverified work.
- Preserve the existing additive Alembic lineage, `hallucinot_pgdata`, `.env`, local config, old history bundle and stash. Do not reset databases or Docker volumes.
- Keep the MVP a single FastAPI app, one Next.js UI and ordinary REST polling. No queues, external AI APIs, submitted code execution, auth, multi-agent orchestration, or MCP.
