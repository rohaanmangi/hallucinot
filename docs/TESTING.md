# Testing Strategy

**Status:** Plan only. The current test suite exercises the old target/evaluation product and is not evidence for the new application.

## Backend

- Unit: ZIP path/size policy, GitHub URL policy, analyzer inventory/rules, normalizers, deduplication, finding contracts and report escaping.
- Security: traversal, symlinks/special entries, duplicate names, ZIP bombs/limits, SSRF/redirect/DNS rules, huge/malformed source, secret redaction, tool timeout/output caps, path and PDF injection.
- Integration: additive Alembic migration, Project/Scan/Finding persistence and cascade, import APIs, scan lifecycle/restart interruption, findings filters, report consistency.
- Mock external services/tools. Tests must not execute untrusted repository fixtures; fixtures are data only.

## Frontend

- Typed API behavior and loading/empty/error/partial states.
- ZIP and GitHub import validation, project list/detail, scan start/polling/history, finding filters/details and report download.
- Verify no fabricated metrics and no unsafe evidence rendering; responsive keyboard/accessibility review.

## End-to-end acceptance

Use a benign, local fixture ZIP and mocked GitHub archive/tool adapters. Demonstrate import → scan → persisted findings across categories/coverage → PDF. Verify unavailable tools and interrupted scans are visible. Never use a live third-party repository or execute fixture source as part of acceptance tests.

Run relevant pytest, Ruff, frontend lint/typecheck/build and migration checks only for an approved implementation phase. Record commands/results; this documentation-only phase does not run application tests.
