# Assignment Requirements Traceability

Status meanings: **Existing** means the capability was inspected in the current repository; **Planned** means not yet implemented; **Verified** means an acceptance test or demonstration has been completed for the multi-agent requirement. Do not mark planned rows complete based on documentation alone.

| Assignment requirement | Planned/current implementation | Files or modules | Verification | Status |
|---|---|---|---|---|
| Python AI security-audit product | Existing static project import, scanning, findings, coverage, dashboard, and PDF; planned agent explanation layer | `backend/app/projects/`, `backend/app/scans/`, `backend/app/analysis/`, `backend/app/reports/` | Existing backend/API tests and browser scan workflow | Existing; preserve |
| ZIP import | Bounded validated archive import | `backend/app/projects/importers.py`, `backend/app/projects/router.py` | ZIP safety/import API tests | Existing |
| Public GitHub import | Public URL validation and bounded download | `backend/app/projects/importers.py`, projects API | URL/SSRF/import tests | Existing |
| Static analyzer remains source of truth | Specialist tools read persisted deterministic findings; model does not create findings | `backend/app/analysis/`, planned agent tools | Assert response finding references match database records | Planned integration |
| Genuine LangGraph Supervisor | Typed graph node classifies intent, chooses specialists, aggregates and handles errors/follow-up | Planned `backend/app/agent/graph.py`, `state.py`, `supervisor.py` | Unit tests for graph execution and actual branches | Planned |
| Three genuine specialist agents | Separate LangGraph nodes with distinct prompts and responsibilities | Planned `backend/app/agent/agents/` | Each node invoked and output asserted in graph tests | Planned |
| Security Analysis Agent | Explain AST/Bandit/Semgrep/secrets/dependency findings from scan evidence | Planned `backend/app/agent/tools/security.py` | Tool invocation and finding-reference tests | Planned |
| AI Agent Risk Agent | Explain prompt, tool safety, validation, approvals, memory, and privacy findings | Planned `backend/app/agent/tools/ai_risk.py` | Tool invocation/category tests | Planned |
| Code Quality and Evaluation Agent | Explain Ruff, tests, retries, exceptions, timeouts, and evaluation coverage | Planned `backend/app/agent/tools/quality.py` | Distinct tool invocation/coverage tests | Planned |
| Distinct tool bindings | Each specialist receives different evidence retrieval functions; tool calls are logged from execution | Planned `backend/app/agent/tools/` | Assert tool names and outputs per agent | Planned |
| Conditional Supervisor routing | Full audit calls all specialists; narrow prompts select relevant nodes only | `backend/app/agent/graph.py`, `supervisor.py` | Full, focused, ambiguous, and failure routing tests | Planned |
| Typed state and graph contracts | TypedDict/Pydantic state with messages, context, routing, activities, references, errors | `backend/app/agent/state.py`, API schemas | Type checks and graph schema tests | Planned |
| Shared configurable OpenAI-compatible model | Local environment config, no embedded key; clear missing-provider error | `backend/app/core/config.py`, `.env.example`, planned model factory | Config tests and provider failure API test | Planned |
| No fabricated findings | LLM may summarize/cite only supplied persisted findings; explanations are labeled separately | Planned agent prompts/tools and response schema | Reject/check unknown finding refs and prohibit finding writes | Planned |
| FastAPI chat endpoint | `POST /api/v1/agent/chat`, Pydantic request/response, optional project/scan/thread IDs | Planned `backend/app/agent/router.py`, `schemas.py`, `app/main.py` | API validation and integration tests | Planned |
| Actual Supervisor/agent/tool activity | Activity events emitted during graph nodes and tool calls; no hardcoded status | Graph state, chat response schema, frontend | Compare activity to executed test graph events | Planned |
| Minimal chat UI and follow-ups | Existing Next.js design gains chat, thread ID continuity, real errors and events | `frontend/src/app/page.tsx`, planned agent feature components | Browser walkthrough and frontend checks | Planned |
| PostgreSQL checkpointer | Existing PostgreSQL with supported LangGraph checkpointer; isolated tables and UUID threads | Planned `backend/app/agent/checkpoint.py`, config/lifespan, optional additive migration | Repeated request and restart persistence test | Planned |
| Conversation isolation | Separate thread IDs; no auth claim for local MVP | Checkpointer and API | Two-thread state separation test | Planned |
| Existing analyzer coverage and redaction preserved | Continue output-time protection and honest per-check statuses | `backend/app/analysis/redaction.py`, `coverage.py`, API/report serializers | Regression tests for historical findings and malformed/old coverage | Existing worktree; must verify before commit |
| PDF report reuse | Existing ReportLab output continues to show stored findings and coverage | `backend/app/reports/router.py` | Existing PDF tests and browser download | Existing |
| No submitted project execution | Imports/analyzer read as data only; model sees findings, not source | Importers, analysis engine, agent context loader | Marker-file safety tests and code review | Existing invariant |
| Security/privacy and secrets | Bounded context, redacted data, no prompt/secret logging, environment keys only | Redaction, config, model adapter, middleware | Synthetic secret leakage tests and log/error tests | Existing partial; model boundary planned |
| Complete demonstration | Import/scan/sample/chat/follow-up/findings/PDF walkthrough | `examples/`, frontend, backend | Documented browser demo checklist and acceptance run | Planned |
| Public setup and submission documentation | README, project/phase/architecture/traceability docs and demo script | `README.md`, `docs/` | Link check and review against implementation | Phase 0 docs in progress |

## Rubric checkpoint

Current repository has a functional static analyzer product, not the required LangGraph chat. No multi-agent criterion is complete until actual graph nodes, distinct bound tools, conditional routing, API integration, visible real activity, and persistent checkpoint behavior are verified. Phase 1 establishes the working graph/API/UI vertical slice; Phase 2 completes persistent memory; Phases 3–4 complete and verify the submission workflow.
