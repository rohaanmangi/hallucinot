# Changelog

## Unreleased — local MVP implementation (2026-12-11)

- Added FastAPI project import/management, scan lifecycle, aggregate dashboard counts, and additive Project/Scan/Finding schema migration.
- Added bounded AST/custom analysis and Ruff, Bandit, Semgrep, and pip-audit adapters, including prompt, tool-safety, privacy, dependency, and reliability checks.
- Added responsive Next.js dashboard, HalluciNot wordmark, real API data, findings/evidence/remediation, and PDF download.
- Added ReportLab PDF generation from persisted scan/finding data.
- Added a small intentionally unsafe sample agent under `examples/static_agent_sample/` for safe source-only demonstrations.
- Fixed analyzer JSON decoding and Windows Semgrep home-directory discovery.
- Verification: backend Ruff and 46 tests pass; frontend lint, typecheck, and production build pass; lockfile check passes.
- Verified Docker Desktop, existing Compose PostgreSQL container and volume, endpoint connectivity, and a full database backup before applying additive Alembic migration `6c6c8f8f1b21`. Backup is outside the repository under `%TEMP%\hallucinot-db-backups\` and its SHA-256 was verified.
- Live database workflows passed for ZIP import, public GitHub import, scan status/persistence, findings and filters, dashboard statistics, history, and PDF generation. Three integration project/scan pairs remain in the local database.
- Browser walkthrough remains unverified because the available browser automation host and native pipe were unavailable. Implementation fixes/checkpoint are local pending commit/push; no destructive database or volume operation was run.

## 2026-12-11 — product reset baseline

- Replaced the old remote `main` with a clean product/documentation baseline at `c1823a9ceb8ce22621cb33007154393192c895a3`.
- Preserved old history in a verified local bundle and archive ref; preserved pre-reset working changes in local backup/stash. `.env`, local settings, and database/volume data were not included in commits or modified.
- Finalized HalluciNot's product and implementation documentation for static Python AI-agent source analysis.
