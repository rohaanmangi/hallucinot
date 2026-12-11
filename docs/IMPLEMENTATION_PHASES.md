# Implementation Phases

Each phase is committed and pushed separately after its acceptance criteria pass. Use ordinary fast-forward pushes only. Preserve all pre-existing working-tree edits and stage only the current phase. A phase that fails verification remains local and is documented before work continues.

## Phase 0 — Product plan and assignment mapping

**Tasks:** Update README, Codex instructions, architecture, project plan, phase plan, and rubric traceability. Separate current implementation from planned multi-agent behavior.

**Dependencies:** Repository audit and current Git/worktree review.

**Acceptance:** All Phase 0 documents agree; current features are not falsely marked implemented; every assignment requirement has an implementation location and verification; existing app/database/migrations and uncommitted Stage 2 files remain intact; documentation links resolve.

**Verification:** Review Markdown; verify links and traceability references; inspect staged file list; ensure only Phase 0 docs are staged and no `.env` or application files are included.

**Expected output / commit:** Reviewed product plan and rubric map. `docs: define multi-agent HalluciNot plan`.

## Phase 1 — Working multi-agent vertical slice (highest priority)

**Tasks:** Verify current installed APIs and compatible versions; add and lock only needed LangGraph/model adapter dependencies; define typed state; implement Supervisor plus Security, AI Risk, and Quality/Evaluation specialist nodes with conditional routing, distinct instructions and actual tool bindings. Add a Pydantic REST chat endpoint. Add a minimal branded chat view using real responses/activity. Create a safe inert demo agent project if existing examples are not suitable. The agents consume persisted redacted scan findings; existing deterministic analysis remains authoritative.

**Dependencies:** Phase 0 plan; existing project import, scans, finding/coverage persistence, API, and frontend.

**Acceptance:** Full audit routes through the Supervisor to all three specialists; focused request routes selectively; each selected specialist invokes only its own bindings; fake-model tests prove routing and responses; activity reflects actual node/tool execution; findings in response map to persisted rule IDs and locations; no LLM-created findings; missing configuration/provider failure is explicit; existing static scan and report flows still work; chat demo functions from the browser with a sample scan.

**Verification:** Backend unit/API tests, Ruff, lock check, frontend lint/typecheck/build, and browser walkthrough. No target fixture code runs.

**Expected output / commit:** First demonstrable chat-based security review. `feat: add LangGraph multi-agent audit chat`.

## Phase 2 — Persistent conversations and scan context

**Tasks:** Add the supported PostgreSQL LangGraph checkpointer using the existing database and verified psycopg driver. Initialize idempotently with narrowly scoped additive schema/table setup. Validate UUID thread IDs; restore graph state across requests; handle checkpoint database errors. Link threads to optional project and scan context. Keep only bounded redacted model context.

**Dependencies:** Phase 1 graph and chat contract; verified checkpointer package/driver compatibility.

**Acceptance:** Follow-up requests with the same thread continue prior context; a new thread is isolated; persistence survives fresh API requests and a backend restart; table setup is repeatable and does not alter application tables or existing records; failures return a safe incomplete response; no migration history is rewritten.

**Verification:** Checkpointer integration tests against the configured PostgreSQL where available, plus existing API/database suite and Alembic history/current inspection. Never reset database or Docker volume.

**Expected output / commit:** Database-backed conversations. `feat: persist agent conversations in PostgreSQL`.

## Phase 3 — Integrated frontend workflow

**Tasks:** Add project/scan selection and links from existing screens into chat; show thread history, specialist/tool events, finding references, severity/confidence/evidence/remediation, PDF access, and honest loading/error/empty states. Keep current design and responsive behavior.

**Dependencies:** Phase 1 chat API and Phase 2 persistent threads.

**Acceptance:** Browser user can import a ZIP or public GitHub project, start/reuse a scan, open its chat, ask a focused question or full audit, see genuine routing/activity, follow up in the same thread, inspect cited findings, and download the existing PDF. UI derives all displayed activity/findings/statistics from backend data.

**Verification:** Frontend lint/typecheck/build and browser walkthrough of the end-to-end flow; backend API tests confirm selected scan scoping.

**Expected output / commit:** Connected project-to-conversation workflow. `feat: connect agent chat to project and scan views`.

## Phase 4 — Final verification and submission package

**Tasks:** Verify routing, all specialists, distinct bindings, activity, errors, checkpointing, follow-ups, import, static analysis, redaction, coverage, findings, reports, frontend, and setup from a clean local start. Finalize README, architecture, development instructions, demo prompts/script, traceability and submission checklist.

**Dependencies:** Phases 1–3.

**Acceptance:** All mandatory requirements have verified status in the traceability table; complete tests pass; browser demo is repeatable; documentation matches the code; no `.env`, credentials, target project execution, database reset, migration rewrite, force-push, or unrelated files are present in the phase commit.

**Verification:** Backend suite, Ruff format/lint, lock check, frontend lint/typecheck/build, Alembic lineage/current check, and recorded browser demo checklist.

**Expected output / commit:** Submission-ready MVP evidence. `docs: finalize multi-agent demo and submission guide`.

## Existing uncommitted Stage 2 work

At plan creation, Stage 2A/2B files are already modified and uncommitted. They are deliberately excluded from the Phase 0 commit. Before implementation overlaps them, review their exact diff and tests. Preserve them and include them only in a clearly scoped later analyzer correctness commit, or keep them local and report that blocker if they cannot be safely verified. Do not reset or discard them.
