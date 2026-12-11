# Changelog

## Unreleased — local MVP implementation (2026-12-11)

- Added FastAPI project import/management, scan lifecycle, aggregate dashboard counts, and additive Project/Scan/Finding schema migration.
- Added bounded AST/custom analysis and Ruff, Bandit, Semgrep, and pip-audit adapters, including prompt, tool-safety, privacy, dependency, and reliability checks.
- Added responsive Next.js dashboard, HalluciNot wordmark, real API data, findings/evidence/remediation, and PDF download.
- Added ReportLab PDF generation from persisted scan/finding data.
- Added a small intentionally unsafe sample agent under `examples/static_agent_sample/` for safe source-only demonstrations.
- Verification: backend Ruff and 44 tests pass; frontend lint, typecheck, and production build pass; lockfile and offline migration generation pass.
- Live PostgreSQL migration/API integration and browser end-to-end demonstration are not verified because Docker/Postgres Compose is unavailable. No database was modified. No post-baseline implementation has been pushed yet.

## 2026-12-11 — product reset baseline

- Replaced the old remote `main` with a clean product/documentation baseline at `c1823a9ceb8ce22621cb33007154393192c895a3`.
- Preserved old history in a verified local bundle and archive ref; preserved pre-reset working changes in local backup/stash. `.env`, local settings, and database/volume data were not included in commits or modified.
- Finalized HalluciNot's product and implementation documentation for static Python AI-agent source analysis.
