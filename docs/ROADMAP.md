# Implementation Roadmap

**Status:** Phase 0 documentation is prepared. Phases 1–4 are planned and not started. Explicit approval is required before implementation and before destructive Git/data operations.

## Phase 0 — Product reset and documentation

**Deliverables:** repository/history audit; finalized product, architecture, database/API/analyzer/security/testing contracts; documentation package; cleanup and history replacement proposal.
**Dependencies:** none.
**Acceptance:** all requested docs agree; old/new status is explicit; no application code, user data, or history changed; reset steps are reviewable.
**Tests/checks:** inspect repository, Git status/branches/remotes/history and docs; review documentation consistency and diff. No application tests are run for this planning-only phase.
**Expected output:** approved plan and explicit user decision on cleanup/history/push/Phase 1.

## Phase 1 — Backend foundation

**Deliverables:** clean API/settings/database foundation; additive schema migration; Projects/Scans/Findings models and repositories; ZIP validation; public GitHub archive import; project management APIs; bounded scan lifecycle/status skeleton; health endpoint.
**Dependencies:** explicit Phase 1 approval and approved cleanup/baseline decision.
**Acceptance:** migrations apply on a fresh DB and preserve existing user data where migration path is retained; import limits and failures are clear; traversal/SSRF protections hold; project CRUD and scan status return typed real data; no imported code runs.
**Tests:** model/migration integration; ZIP traversal, bombs, symlink and limits; GitHub URL/redirect/size policy; API CRUD/errors; persistence and interrupted-scan recovery.
**Expected output:** importable projects and persisted pending/running/completed/failed scans, ready for analyzer integration.

## Phase 2 — Analysis engine

**Deliverables:** file inventory and Python AST rules; Bandit/Semgrep/Ruff/pip-audit adapters; dependency and secret checks; prompt-risk and tool-safety rules; optional framework recognition; static evaluation/testing coverage; normalized findings, coverage metrics and warnings.
**Dependencies:** Phase 1 project storage and scan lifecycle.
**Acceptance:** analyzers operate only on staged bounded files; absent/failing tools are disclosed; finding schema/classifications are consistent; evidence maps to file/line; no source execution/network; results repeat deterministically for fixed input/tool versions.
**Tests:** analyzer unit fixtures, normalization, false-positive/uncertainty cases, subprocess timeout/output caps, malicious source/archive, dependency lock formats and coverage cases.
**Expected output:** persisted scan findings across all five categories, with transparent coverage and limitations.

## Phase 3 — Frontend

**Deliverables:** dashboard, project list/detail, ZIP/GitHub import, new scan, scan progress/status, history, scan details/findings, evidence/remediation, PDF action; real typed API integration; responsive accessible UI designed with Impeccable.
**Dependencies:** stable Phase 1/2 contracts.
**Acceptance:** all displayed counts/status/findings come from API; usable loading/empty/error/partial states; import and scan flow works end-to-end; no fake statistics or unsupported claims.
**Tests:** typecheck/lint; component/API states; import/scan interaction; accessibility and responsive review.
**Expected output:** complete browser demonstration from import through finding review.

## Phase 4 — Reports and final verification

**Deliverables:** ReportLab PDF; optional scan comparison only if low risk; hardening; test and demo polish; documentation verification.
**Dependencies:** functional Phases 1–3.
**Acceptance:** PDF agrees with persisted scan and includes scope, tool versions, coverage, classifications, evidence, remediation and limits; fresh setup and complete demo succeed; tests pass; no secrets or submitted code execution.
**Tests:** PDF content/escaping, integration/security suite, frontend checks, manual end-to-end demonstration, migration and fresh setup.
**Expected output:** reproducible academic MVP and final operator/submission documentation.

## Proposed repository cleanup and GitHub reset (NOT authorized/executed)

### Audit snapshot (2026-12-11)

- Current branch: `main`; `origin/main` points to the same commit.
- Remote: `origin` → `https://github.com/rohaanmangi/hallucinot.git` (fetch/push).
- History: `030b046` docs baseline; `d23c75d` backend environment; `bde0fee` backend and target management; `cd0c5c4` end-to-end old MVP.
- Working tree is dirty: modified `backend/app/db/models/target.py`, `backend/pyproject.toml`, `backend/uv.lock`; untracked `.gemini/`, `backend/alembic/versions/f49d7b0c2e11_add_browser_selectors.py`, `frontend/README.md`, `frontend/public/`, `frontend/src/app/favicon.ico`. These are preserved and must be reviewed before cleanup. `.env` exists and was deliberately not read; `.env.example` is tracked. Never expose or remove `.env`.
- Compose defines named volume `hallucinot_pgdata`; do not down with `-v`, reset DB, or delete Docker volumes. Current checkout includes PostgreSQL migrations/model data for targets, runs/evaluations, events, results and reports. The actual volume contents were not inspected or modified.
- Only `main` and `origin/main` were observed. No other local/remote branch was listed.

### Proposed sequence after approvals

1. Capture a non-destructive inventory/backup of tracked and untracked project files, Git status, migration state, and database volume contents without reading secrets. Ask whether user data must be migrated; default is preserve data and use additive Alembic migrations. Do not assume old evaluation records map cleanly to projects/scans/findings.
2. Review each dirty/untracked item with the user. Preserve `.env`, `.env.example`, useful ignore rules, Docker Compose/Postgres data (adjust only with additive config), documentation, and any source/config the user identifies. Retain existing Alembic history if preserving DB state; add new tables and deprecate old ones later. Do not delete old tables as part of initial migration.
3. After explicit approval to replace app code, remove/replace obsolete app modules and old docs/tests in a controlled reviewed change. Keep a backup/tag/archive if requested. Do not use broad cleanup commands before path and data verification.
4. Build and review a clean baseline commit locally, with new docs and approved scaffold only. Do not commit until separately authorized.
5. If history replacement is explicitly approved, create a reviewed orphan baseline on a new branch or preserved local ref, inspect complete staged file list (ensure no `.env`, credentials, database dumps, or generated artifacts), then replace `main` only after explicit approval. Retain a recovery ref/archive according to user decision.
6. Push to the existing remote only after explicit approval. Replacing remote history requires a force push; coordinate branch protection/collaborators and verify remote target before doing so. Never force-push based on this plan alone.
7. Preserve Docker volume `hallucinot_pgdata` and migrate additively. Any destructive data cleanup or removal of old tables/volume requires a distinct explicit approval after backup and migration review.

### Candidate obsolete implementation

Proposed for eventual removal/replacement after review: `backend/app/modules/agents`, `testing`, `evaluations`, `targets`, old evaluation schemas/models/events, old evaluation/target UI and API clients, related tests, old root planning docs superseded by `docs/`, and dependencies specific to target execution/orchestration. Do not remove in Phase 0. Preserve/assess shared app/database/health/migration/report foundations and root scripts before deciding. Full file-level inventory remains subject to cleanup review.
