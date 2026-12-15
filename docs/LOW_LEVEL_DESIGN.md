# Low-Level Design

This document maps the current implementation’s API routes, Python modules, graph states, validation schemas, tools, and persistence boundaries.

## Module, endpoint, state, and model map

```mermaid
flowchart TB
  subgraph Browser[Next.js client]
    UI[Routes: /, /login, /signup, /dashboard, /account]
    ClientAPI[src/lib/api.ts<br/>fetch same-origin /api/*]
  end

  subgraph HTTP[FastAPI app.main:create_app]
    AuthAPI[auth.router<br/>POST /api/v1/auth/register<br/>POST /api/v1/auth/login<br/>GET /api/v1/auth/me<br/>POST /api/v1/auth/logout]
    ProjectAPI[projects.router<br/>GET /api/v1/projects<br/>POST /api/v1/projects/import/github<br/>POST /api/v1/projects/import/zip<br/>POST /api/v1/projects/{id}/scans]
    ScanAPI[scans.router<br/>GET /api/v1/scans<br/>GET /api/v1/scans/{id}<br/>GET /api/v1/scans/{id}/activity]
    FindingsAPI[scans.findings<br/>GET findings, summary, finding by id]
    ChatAPI[agent.router<br/>POST /api/v1/agent/chat]
    DashboardAPI[modules.dashboard<br/>GET /api/v1/dashboard]
    ReportAPI[reports.router<br/>GET /api/v1/scans/{id}/report.pdf]
    AuthDep[require_authenticated<br/>session, CSRF, owner checks]
  end

  subgraph ScanGraph[scans.service: StateGraph ScanWorkflowState]
    Init[supervisor_initialize]
    ScanNode[python_scan_and_persist]
    Route[supervisor_route_review]
    SpecialistRun[run_specialist_review]
    Final[persist_final_status]
    Init --> ScanNode --> Route --> SpecialistRun --> Final
    ScanNode -. analysis failure .-> Final
    Route -. no eligible review .-> Final
  end

  subgraph Analyzer[analysis.engine: analyze_project]
    Inventory[inventory and source limits]
    AST[Python AST rules]
    Static[Bandit, Semgrep, Ruff, pip-audit tools]
    Normalize[normalization, deduplication, redaction, coverage]
    Inventory --> AST --> Normalize
    Inventory --> Static --> Normalize
  end

  subgraph ReviewGraph[agent.graph: StateGraph ChatGraphState]
    Supervisor[Reviewer Supervisor<br/>RoutingDecision]
    Sec[SecurityAnalysis specialist subgraph]
    Risk[AIAgentRisk specialist subgraph]
    Quality[QualityEvaluation specialist subgraph]
    ToolNode[LangGraph ToolNode<br/>read_scan_findings(question: str = '')]
    Context[FindingContextEnvelope<br/>ranked, redacted JSON under byte budget]
    Output[SpecialistAnalysis<br/>EvidenceObservation finding_id: UUID<br/>explanation, practical_impact,<br/>recommendations, uncertainty<br/>general_recommendations, limitations]
    Validate[Strict Pydantic and finding-ID validation]
    Synth[SupervisorSynthesis<br/>finding_order UUIDs and recommendations]
    Supervisor --> Sec
    Supervisor --> Risk
    Supervisor --> Quality
    Sec --> ToolNode
    Risk --> ToolNode
    Quality --> ToolNode
    ToolNode --> Context --> LLM[ChatOpenAI<br/>OpenAI-compatible provider]
    LLM --> Output --> Validate --> Supervisor
    Supervisor --> Synth
  end

  subgraph Persistence[Database and saver]
    User[(User, UserSession, LoginAttempt)]
    Project[(Project)]
    Scan[(Scan)]
    Finding[(Finding)]
    PG[(PostgreSQL)]
    Saver[(AsyncPostgresSaver checkpoint tables)]
    User --> PG
    Project --> PG
    Scan --> PG
    Finding --> PG
    Saver --> PG
  end

  UI --> ClientAPI --> AuthAPI
  ClientAPI --> ProjectAPI
  ClientAPI --> ScanAPI
  ClientAPI --> FindingsAPI
  ClientAPI --> ChatAPI
  ClientAPI --> DashboardAPI
  ClientAPI --> ReportAPI
  AuthAPI --> AuthDep
  ProjectAPI --> AuthDep
  ScanAPI --> AuthDep
  FindingsAPI --> AuthDep
  ChatAPI --> AuthDep
  ProjectAPI --> Project
  ProjectAPI --> ScanGraph
  ScanGraph --> Analyzer
  Analyzer --> ScanGraph
  ScanGraph --> ReviewGraph
  ScanGraph --> Scan
  ScanGraph --> Finding
  ReviewGraph --> Saver
  ChatAPI --> ReviewGraph
  FindingsAPI --> Finding
  ReportAPI --> Finding
  ReportAPI --> PDF[ReportLab BytesIO response]
```

## API surface

| Router | Endpoints | Purpose |
|---|---|---|
| `app.modules.health.router` | `GET /api/health` | Database connectivity health check. |
| `app.auth.router` | `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `GET /api/v1/auth/me`, `POST /api/v1/auth/logout` | Account, opaque DB-backed session, current user, and logout. |
| `app.modules.dashboard.router` | `GET /api/v1/dashboard` | Authenticated current-user summary. |
| `app.projects.router` | `GET /api/v1/projects`, `POST /api/v1/projects/import/github`, `POST /api/v1/projects/import/zip`, `GET /api/v1/projects/{project_id}`, `DELETE /api/v1/projects/{project_id}`, `POST /api/v1/projects/{project_id}/scans` | Owner-scoped project/import/scan lifecycle. |
| `app.scans.router` | `GET /api/v1/scans`, `GET /api/v1/scans/{scan_id}`, `GET /api/v1/scans/{scan_id}/activity?after={cursor}&limit={n}` | Scan history, status/review snapshot, and persisted activity pagination. |
| `app.scans.findings` | `GET /api/v1/scans/{scan_id}/findings`, `/findings/summary`, `/findings/{finding_id}` | Owner-scoped filters, summaries, and finding details. |
| `app.agent.router` | `POST /api/v1/agent/chat` | Reviewer question and same-thread follow-up. |
| `app.reports.router` | `GET /api/v1/scans/{scan_id}/report.pdf` | Authorized PDF report generated from saved scan data. |

Project, scan, finding, dashboard, chat, and report endpoints require a verified server-side session and enforce ownership. Registration and login are public but validate the request origin. Authenticated write requests also validate the origin and CSRF cookie/header. `GET /api/health` is public.

## Request and response contracts

- `AgentChatRequest`: `message` (1–4000 chars), optional `project_id`, `scan_id`, and `thread_id` UUIDs. The API resolves an owned completed scan, loads up to 300 stored findings, redacts the message, and validates an existing thread against both scan and user IDs.
- `AgentChatResponse`: returned response, thread and scan identifiers, completed/incomplete state, actual activity/tool traces, specialist result/context summaries, and stored finding references. Provider exception bodies are not returned.
- `ProjectOut` / `ProjectPage`: project metadata, source-availability flag, and cursor-paged project list.
- `ScanOut`: scan status/timestamps, coverage, warnings, error summary, and automatic review snapshot if available.
- `ScanActivityOut`: scan/review statuses, chronological `ScanActivityEventOut` entries, cursor, `has_more`, and truncation indicator.
- Findings endpoints return persisted finding IDs, category, severity, classification, rule/title, description, evidence, location, remediation, and source tool; filtered summaries are computed from database rows.

## State and data models

### LangGraph state

- `ScanWorkflowState` (`app.agent.state`): scan/thread/user/project IDs; repository metadata; deterministic findings, summary, coverage, and warnings; selected specialist route, specialist statuses/outputs; final review, workflow status, error, and activity. It is in-process workflow state, not a database model.
- `ChatGraphState`: message history reducer, scan/user IDs, preselected and selected `AgentName` values, summaries and validated analyses, context counts, activity, invoked tool names, finding references, response, and completed/incomplete status.
- `SpecialistState`: graph messages, serialized evidence context, and question.
- `ToolTrace`: specialist activity, invoked tools and finding refs plus context/candidate/provider metadata.
- `ScanActivityState`: event-append state for the persisted activity graph. Activity uses the existing PostgreSQL LangGraph saver with scan/user/thread checks.

### SQLAlchemy entities

- `User`: full name, normalized unique email, Argon2 password hash, creation time.
- `UserSession`: user ID, hashed opaque session/CSRF tokens, expiry, creation time.
- `LoginAttempt`: hashed rate-limit bucket and timestamp.
- `Project`: owner, source type/reference/revision/fingerprint, language/framework metadata, nullable storage key, timestamps. Imported source files are temporary and deleted after deterministic scan persistence.
- `Scan`: project and owner IDs, lifecycle timestamps/status, analyzer/tool versions, coverage, warnings, error summary.
- `Finding`: scan ID, category, deterministic severity/confidence/classification, rule and source tool, title, description, evidence, remediation, file/line location, fingerprint.
- LangGraph saver-owned checkpoint tables: graph checkpoints/writes/blobs keyed by thread; the scan UUID is the automatic-review thread. They are initialized by `AsyncPostgresSaver.setup()` at app startup and are not Alembic model tables.

## Tool schema and validation

Each specialist binds exactly one role-specific LangChain retrieval tool in a LangGraph `ToolNode`:

| Specialist | Tool | Selection boundary |
|---|---|---|
| Security Analysis | `get_security_findings(question: str = "") -> str` | `security` plus dependency rules. |
| AI Agent Risk | `get_ai_agent_risk_findings(question: str = "") -> str` | `prompt_injection`, `agent_safety`, and privacy rules. |
| Quality Evaluation | `get_quality_and_reliability_findings(question: str = "") -> str` | `code_quality` and `evaluation_testing`. |

The API supplies only findings for the authorized scan. The tool applies question-aware ranking, per-field limits, redaction, and the UTF-8 serialized-context budget. Its JSON envelope states included, omitted, and truncated counts. The model returns `SpecialistAnalysis` (`observations[]`, general recommendations, limitations); each observation contains a UUID `finding_id`, explanation, practical impact, recommendations, and uncertainty. Strict local Pydantic validation rejects duplicate IDs and observations that reference findings outside retrieved evidence. Deterministic severity/source data remain authoritative.

## Primary scan execution sequence

```mermaid
sequenceDiagram
  actor User
  participant UI as Next.js
  participant API as projects.router
  participant DB as PostgreSQL via SQLAlchemy
  participant SG as scans.service LangGraph
  participant Engine as analysis.engine
  participant RG as agent.graph reviewer Supervisor
  participant TN as specialist ToolNode
  participant Model as configured model
  participant CP as PostgreSQL checkpointer

  User->>UI: Start audit
  UI->>API: POST /api/v1/projects/{id}/scans
  API->>DB: Check owner and source, then insert queued Scan
  API-->>UI: 202 ScanOut
  API->>SG: enqueue_scan(scan_id)
  SG->>SG: supervisor_initialize
  SG->>SG: python_scan_and_persist
  SG->>Engine: analyze_project(source_root, settings)
  Engine-->>SG: normalized findings, coverage, tool versions
  SG->>DB: Commit Finding rows and scan coverage
  SG->>SG: supervisor_route_review from stored categories
  SG->>RG: Invoke nested review with scan state
  RG->>RG: Select matching specialists and skip empty categories
  loop Selected specialists, sequentially
    RG->>TN: read_scan_findings(question)
    TN-->>RG: bounded scan-specific context JSON
    RG->>Model: Request structured specialist analysis
    Model-->>RG: Candidate SpecialistAnalysis
    RG->>RG: Validate schema and finding references
  end
  RG->>CP: Persist review conversation and activity
  SG->>DB: Persist final scan and review status
  UI->>API: Poll GET scan and GET activity with cursor
  API-->>UI: Persisted status, events, and results
```

On deterministic scanner failure, specialist execution is skipped and the scan is finalized as failed/interrupted. On provider or validation failure, that specialist remains failed/incomplete, successful specialist results and deterministic findings are preserved, and the review is marked partial/incomplete. Empty category matches skip that specialist; no model call is made for it.

## Reviewer Chat follow-up

`POST /api/v1/agent/chat` does not call `analyze_project`. It loads stored findings, checks scan ownership, verifies that a supplied checkpoint's `scan_id` and `user_id` match, then invokes `build_chat_graph` with the same `thread_id`. A new conversation gets a UUID thread; the automatic scan review uses the scan UUID. The asynchronous PostgreSQL saver is opened once in FastAPI lifespan, runs idempotent setup at startup, and closes at shutdown. Checkpoint persistence across an actual PostgreSQL restart is an integration concern; mocked graph tests alone do not verify it.

## Deployment and operational limitations

Source files are not retained after a successful deterministic scan; stored findings support later review. Scan task scheduling and semaphore state are process-local (`asyncio.create_task`), so a backend restart can interrupt in-flight work. Reports are generated in memory. The current public Vercel URL is `https://hallucinot-t.vercel.app/`; an auth POST 404 through the Vercel proxy has been reported even though the public Railway OpenAPI lists the routes. The deployment request path/deployed service mapping remains unconfirmed.
