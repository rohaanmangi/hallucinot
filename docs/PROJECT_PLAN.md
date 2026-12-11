# HalluciNot Project Plan

## Product vision

HalluciNot is a multi-agent AI security auditor for Python agent projects. It combines the existing deterministic static analyzer with a LangGraph Supervisor and three specialist agents that explain scan evidence and answer follow-up questions.

## Problem and users

Developers and academic reviewers need a clear view of conventional code/security issues alongside prompt, tool, memory, and evaluation risks in AI-agent repositories. Static tools produce evidence but can be difficult to interpret. HalluciNot keeps rule-based findings traceable while using specialized agents to organize explanations.

## Core workflow

1. Import a Python project through the existing ZIP or public GitHub flow.
2. Start a scan; the existing analyzer runs without executing the submitted code.
3. Open a completed scan in the agent chat.
4. Ask for a complete audit or a focused explanation.
5. Supervisor conditionally routes to relevant specialists and returns actual activity, evidence references, and a combined explanation.
6. Continue the same thread and download the existing PDF report.

## Functional requirements

- Preserve project import, scan lifecycle, stored findings/coverage, dashboard, findings filters, and PDF reporting.
- Implement one real LangGraph Supervisor and three real specialist nodes with typed state and conditional routing.
- Use a shared configurable model with separate specialist instructions and distinct tool bindings.
- Let specialists retrieve only redacted persisted findings and coverage for the chosen scan; return finding references and never fabricate rule IDs, source locations, or evidence.
- Support full-audit routing to all specialists and narrower routing to relevant specialists.
- Expose a validated FastAPI chat request/response with optional project ID, scan ID, and conversation/thread ID.
- Display actual node/tool activity and complete/failed states in the frontend; support follow-up messages.
- Persist conversation state with a PostgreSQL-backed LangGraph checkpointer after the first working vertical slice.
- If provider configuration is missing or a provider call fails, return an honest setup/incomplete error. Existing scan results remain accessible.

## Non-functional requirements

- Python 3.11, compatible locked dependencies, Next.js/TypeScript, PostgreSQL, and existing deployment conventions.
- Beginner-readable synchronous HTTP design where practical. No queue, microservices, external agent execution, or model-provider proliferation.
- Bound model context and requests; redact data before model input; do not log prompts or secrets.
- Keep database changes additive and idempotent; preserve migration history, user data, and Docker volume.
- Keep UI minimal, responsive, and consistent with existing branding.
- Tests verify routing, tool invocation, error handling, persistence, grounded finding references, and UI/API contracts.

## Scope boundaries

Included: Python ZIP/GitHub import, existing static analysis, three specialists, Supervisor routing, chat and follow-ups, persisted conversation state, existing finding and coverage views, PDF report reuse.

Excluded: submitted project execution, dependency installation, LLM-generated vulnerability findings, multi-provider management UI, authentication/authorization platform, streaming requirement, queue/workers, MCP, multi-language scanning, new unrelated analyzer rules, and frontend redesign.

## Technology stack

Current: Python 3.11, FastAPI, Pydantic, SQLAlchemy, PostgreSQL, Alembic, uv; Python AST, Bandit, Semgrep, Ruff, pip-audit; ReportLab; Next.js, React, TypeScript, Tailwind.

Planned additions: LangGraph, one OpenAI-compatible chat adapter, and a PostgreSQL graph checkpointer. None is currently installed. Phase 1 must verify Python/library/driver compatibility and lock exact versions before implementing against a specific API. Avoid adding a second ORM or a separate database.

## System architecture and agent responsibilities

The existing API handles project/scan data and deterministic analysis. The planned `/api/v1/agent/chat` flow loads a bounded redacted scan context, runs the typed LangGraph, and persists conversation state. See [Architecture](ARCHITECTURE.md) for the diagram, graph state, routing and persistence boundaries.

- **Supervisor:** intent classification, conditional routing, error handling, aggregation, follow-up context.
- **Security Analysis Agent:** conventional Python and dependency finding explanations; distinct retrieval tools for AST/Bandit/Semgrep/secret/dependency findings.
- **AI Agent Risk Agent:** prompt injection, tool capability, argument validation, approvals, memory/privacy and sensitive output; distinct tools over matching categories.
- **Code Quality and Evaluation Agent:** Ruff, test/evaluation discovery, reliability, errors, retries and timeouts; distinct tools over quality/evaluation categories.

Each tool reads actual stored results and coverage. No agent may create unsupported findings. Full audit routes to all specialists; focused requests use conditional selection.

## Database and conversation persistence

Current entities are Project → Scan → Finding. Detailed scan coverage uses the existing JSONB field. Phase 2 adds only LangGraph checkpoint tables with the supported PostgreSQL checkpointer setup; current Alembic history remains unchanged. Prefer an additive migration if required by the selected package; otherwise document and test its idempotent setup method. Checkpointer initialization must not reset or delete any existing data. Threads use UUID IDs and store only bounded, redacted graph state.

## API design

Existing APIs remain compatible. Planned chat request: `{message, project_id?, scan_id?, thread_id?}`. Planned response: `{response, thread_id, status, routed_agents[], activity[], finding_refs[], tools_invoked[]}`. Activity entries include node/tool name, actual status, and a short safe message. Errors are typed and never include provider credentials or raw provider bodies. Full schema and status semantics will be finalized with implementation in Phase 1.

## Frontend pages

Keep current dashboard, project import/list/detail, scan history/detail, findings, coverage, and PDF download. Phase 1 adds a minimal chat view in the current app for a selected completed scan. Phase 3 adds useful conversation history and selection/linking among existing project and scan screens. All statistics and activities come from backend responses.

## Security and privacy

- Keep all current ZIP/GitHub validation, SSRF controls, size limits, redaction, bounded analyzers, and coverage honesty.
- Never run, import, build, or install a submitted project.
- Never send source archives, raw source, unredacted findings, credentials, or raw tool output to an LLM.
- Restrict prompt context to bounded redacted finding fields and coverage explanations.
- Treat model responses as untrusted display text; escape/render as text and do not convert them into stored findings.
- Keep API keys only in local environment configuration; `.env.example` uses placeholders.
- No authentication exists in the MVP; keep it on localhost and treat thread IDs as references, not authorization.
- Apply request timeouts and context limits. Avoid logging prompts, model output containing user data, or secrets.

## Testing strategy

Use deterministic unit/integration tests with fake chat models for Supervisor routing, each specialist's distinct tool calls, no fabricated findings, activity accuracy, provider errors, and follow-up state. Test PostgreSQL checkpoint persistence against the existing database without destructive setup. Preserve all current backend analyzer/import/report/coverage tests. Run backend pytest/Ruff/lock checks and frontend lint/typecheck/build. Perform a browser demonstration only after the API and UI are complete.

## Deliverables

- Four-node LangGraph workflow with typed state and conditional edges.
- Three specialist agents with distinct instructions and tools.
- REST chat API and minimal integrated chat screen with real activity.
- PostgreSQL-backed thread persistence and follow-up continuity.
- Existing static analysis, finding coverage, import, and PDF flows preserved.
- Tests, locked dependencies, complete setup docs, demo script, prompts, and rubric traceability.

## Known limitations

Static analysis cannot prove runtime exploitability or security. Framework analysis is heuristic. The LLM may omit or mis-explain context; its output is explanatory only. Provider availability and costs are external. The MVP has no authentication and is intended for local academic demonstrations.
