# Architecture

This document separates the working static-audit system from the planned multi-agent layer. The static scanner remains deterministic and authoritative for findings. LangGraph will orchestrate access to existing scan evidence and explain it; it will not replace the analyzer.

## Current application

```mermaid
flowchart LR
  U[Browser] --> F[Next.js app]
  F --> A[FastAPI]
  A --> P[Project import]
  A --> S[Scan service]
  S --> E[AST and static tools]
  A --> D[(PostgreSQL)]
  E --> D
  A --> R[ReportLab PDF]
```

The backend has project, scan, finding, dashboard, health, import, analyzer, and PDF modules. The frontend currently uses a single Next.js app route for dashboard, projects, import, scans, findings, coverage, and report downloads. PostgreSQL stores projects, scans, findings, and per-scan coverage JSON. Existing Alembic revisions form a required lineage and must remain intact.

ZIP/GitHub imports are bounded and validated. The analyzer reads source without executing it, runs AST rules plus installed Ruff, Bandit, Semgrep and supported pip-audit checks, then persists normalized findings. Scan coverage records completed, skipped, failed, and not-applicable checks. Reports are rendered from stored data.

## Planned LangGraph application

```mermaid
flowchart TD
  C[Chat request] --> V[Validate message and scan context]
  V --> M[Load redacted findings and coverage]
  M --> SUP[Supervisor node]
  SUP -->|full audit| SEC[Security Analysis Agent]
  SUP -->|prompt, tools, memory| AIR[AI Agent Risk Agent]
  SUP -->|quality, tests, reliability| QUA[Code Quality and Evaluation Agent]
  SUP -->|conditional edges| END[Aggregate grounded responses]
  SEC --> SUP
  AIR --> SUP
  QUA --> SUP
  END --> CP[(PostgreSQL checkpointer)]
  END --> API[FastAPI response]
  API --> UI[Next.js chat and activity]
```

The graph uses typed state containing conversation messages, optional project/scan IDs, selected specialist IDs, bounded redacted finding context, specialist summaries, actual activity events, tool names, error/incomplete status, and the final response. A model-backed Supervisor classifies the request into a validated routing decision. Conditional graph edges enforce that decision: a complete audit selects all three specialists; a narrow finding question can select one or two relevant specialists. Each specialist is a model-backed LangGraph node with a separate prompt and bound evidence tools; tool-call edges loop through actual tool execution before that specialist returns its summary. Results return to the Supervisor for evidence-grounded aggregation.

### Specialist boundaries and tools

| Node | Responsibility | Planned tool bindings |
|---|---|---|
| Supervisor | Classify intent, select relevant specialists, aggregate outputs and handle follow-ups | Read scan context and coverage; route by conditional edges |
| Security Analysis Agent | Explain conventional Python security and dependency findings | Bound tools retrieve the persisted AST security, Bandit, Semgrep, secret-pattern, and pip-audit outputs for the selected scan |
| AI Agent Risk Agent | Explain prompt, tool, authorization, memory, and privacy findings | Bound tools retrieve prompt-injection and agent-safety findings and their redacted evidence |
| Code Quality and Evaluation Agent | Explain Ruff, testing discovery, error, retry, and timeout concerns | Bound tools retrieve Ruff/code-quality findings and evaluation/reliability findings and coverage checks |

The existing scan pipeline runs the static analyzers once before chat. Agent tools retrieve those persisted per-tool results; they do not rerun or replace the deterministic analyzer. Tool results must be derived from the selected scan's records. They cannot add fabricated rule IDs, locations, or evidence. Missing evidence is described as unavailable or requiring manual review. Specialist outputs cite finding IDs/rule IDs so aggregation can be traced back to records.

### Model and error handling

The model adapter is shared but each node has its own system instructions and distinct tool list. Provider URL, model, secret key, and timeout come from environment configuration. No secret is written to graph state, logs, traces, or API results. If the provider is not configured or fails, the API returns an explicit error/incomplete result and preserves the deterministic scan. The model receives only a bounded set of redacted finding fields, never raw project source or raw tool output.

## API and frontend integration

The existing `/api/v1/projects`, `/api/v1/scans`, findings, dashboard, health, and PDF endpoints remain the source of project and scan data. Phase 1 adds a versioned agent chat endpoint following the existing route style, planned as `POST /api/v1/agent/chat`. Pydantic request/response models validate message, optional project/scan ID, and thread ID; response contains assistant text, thread ID, routed specialists, actual node/tool activity, finding references, and completion/error state.

The first UI adds a small chat view to the existing Next.js app. It must use a selected persisted scan, render returned activity events (not simulated status), permit follow-up requests, and keep existing project/scan/report paths usable. Phase 3 expands this into conversation history, project/scan selection, finding context, and responsive states without redesigning the app.

## Conversation persistence

Phase 1 may use an ephemeral graph thread for the first vertical slice, with an explicit temporary in-memory checkpointer or conversation state. Phase 2 adds a PostgreSQL LangGraph checkpointer after verifying package and installed psycopg compatibility. It must use a dedicated table namespace or clearly named additive tables, initialize idempotently, and never modify existing project/scan/finding tables. Thread IDs are unguessable UUIDs and become the checkpointer thread key. Database errors produce a clear incomplete response; scan records remain intact. Persistence is verified across separate requests and, where practical, process restart.

The MVP has no authentication, so thread IDs are not a production access-control boundary. Keep the application local. Do not expose conversation state or full scan data by guessing another thread ID.

## Limits

The LLM explains analyzer output and can still phrase explanations imperfectly. The API must label deterministic findings as findings and model text as explanation. The app does not execute target agents, run submitted tests, install target dependencies, or prove security. The existing scan runner is in-process; no new queue is planned for this assignment.
