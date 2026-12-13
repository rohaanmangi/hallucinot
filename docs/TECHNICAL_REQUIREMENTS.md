# Technical Requirements

## Product behavior
- Import public GitHub Python repositories using validated HTTPS URLs, bounded downloads, safe extraction, and clear errors.
- Persist projects, scans, lifecycle status, coverage, findings, and history.
- Perform static analysis only. Never execute, import, install, build, or test submitted projects.
- Show actual aggregates, validated filters, bounded pagination, evidence, remediation, and PDF reports.
- Offer optional scan-grounded chat through a LangGraph Supervisor and three distinct specialists.
- Support account registration/login/logout with hashed passwords and server-managed sessions.
- Scope project, scan, finding, report, dashboard, and reviewer access to the authenticated user.
- Persist chat state in PostgreSQL and reject reuse of a thread against another scan or user.
- Provide responsive, keyboard-accessible project, scan, findings, coverage, and reviewer workflows.

## Technology requirements
- Python 3.11, FastAPI, Pydantic, SQLAlchemy, Alembic, PostgreSQL, and uv.
- Next.js 16, React 19, TypeScript, Tailwind CSS.
- Python AST, Bandit, Semgrep, Ruff, pip-audit, deterministic rules, and source-only test discovery.
- LangGraph, the compatible LangChain OpenAI adapter, and the official PostgreSQL checkpointer.
- ReportLab for PDF output.

## Reliability and security
- Bound archive size, inventory, analyzer time/output, queued scans, finding pages, tool payloads, and model output.
- Handle GitHub, analyzer, database, checkpoint, timeout, and provider rate-limit failures without false success or sensitive details.
- Use at most one SDK retry per model request; honor supported bounded Retry-After responses. Failed reviewers remain failed and incomplete.
- Redact finding text before persistence, model context, API output, and PDF output. Never send raw source or credentials to the reviewer.
- Keep finding retrieval and references scoped to the selected scan; enforce thread-to-scan association.
- Preserve existing user data and the complete Alembic lineage. Checkpointer setup uses its own supported idempotent setup, not Alembic migrations.
- Run the read-only `app.migration_preflight` command before completing ownership constraints. It blocks missing/invalid owners and project/scan mismatches without assigning or modifying records. Direct Alembic invocation bypasses this operator preflight; legacy upgrade instructions must be followed.
- Static analysis cannot prove exploitability or certify project security.

## Deployment requirement and blocker
No production deployment is configured. A safe release needs persistent managed PostgreSQL and source storage, TLS, secrets configured server-side, health checks, and verification of the account/ownership controls in the target environment. No deployment URLs, browser acceptance, or live provider reliability are verified.

## Acceptance criteria
- A real public GitHub URL imports and persists; invalid or inaccessible repositories return safe, actionable errors.
- A scan persists findings and coverage or reports warnings/failure honestly; its PDF and history match its stored records.
- Severity/category totals equal selected-scan records. Filters combine across the full result set without mutation.
- Full reviewer requests route through three specialist-specific tools; focused requests conditionally route. Failures preserve successful results and set incomplete status.
- Follow-up threads retain context and cannot be reused against another scan.
- Backend tests, Ruff, lock check, frontend lint/typecheck/build, and migration-history inspection pass before claiming release readiness.
