# HalluciNot

**Don't Trust the Output. Test the Code.**

**Live application:** [hallucinot-t.vercel.app](https://hallucinot-t.vercel.app/)

HalluciNot statically reviews Python repositories for security patterns, AI-agent safety concerns, code quality, reliability, and missing testing or evaluation practices. Deterministic scanner output is authoritative; LangGraph specialists explain saved findings. Submitted code is treated as untrusted data and is never executed, imported, installed, or built.

## Why this project exists

AI-agent projects can combine ordinary Python defects with model-specific risks such as unsafe tool boundaries and prompt-injection exposure. Scanner output can be difficult to interpret and may overstate what a pattern proves. HalluciNot aims to give developers and students traceable findings, plain-language context, coverage limits, and practical next steps without claiming that static analysis proves exploitability or safety.

## Features

- Account registration, login, logout, session cookies, and per-user project/scan ownership.
- Import from public GitHub repositories in the web UI; a ZIP import API is also implemented.
- LangGraph primary scan workflow: deterministic analysis, persisted findings, category-based review routing, specialist review, and final scan status.
- Searchable, filterable, paginated findings with severity/category totals, evidence, location, and remediation.
- Persisted scan-activity history, automatic review results, scan-specific Reviewer Chat, and PDF reports.
- Responsive Next.js interface with light and dark themes.

## Technology

Next.js 16, React 19, TypeScript, FastAPI, Python 3.11, Pydantic, SQLAlchemy async, Alembic, PostgreSQL, LangGraph, LangChain ChatOpenAI (OpenAI-compatible provider), PostgreSQL checkpoint saver, Bandit, Semgrep, Ruff, pip-audit, Python AST analysis, and ReportLab.

## Architecture and workflow

The diagrams below summarize the current implementation. See the [High-Level Design](docs/HIGH_LEVEL_DESIGN.md), [Low-Level Design](docs/LOW_LEVEL_DESIGN.md), [database schema](docs/BACKEND_SCHEMA.md), and [architecture notes](docs/architecture.md) for detail.

### High-level design (HLD)

This view shows the main components and how a project moves from the browser through analysis, specialist review, persistence, and reporting.

```mermaid
flowchart LR
  User[User] --> Browser[Next.js browser client]
  Browser -->|same-origin /api/*| Proxy[Next.js rewrite]
  Proxy -->|BACKEND_URL + /api/*| API[FastAPI API]
  Browser -->|session cookie and CSRF header| API

  API --> Auth[Auth and ownership checks]
  API --> Projects[Projects API<br/>ZIP and public GitHub import]
  Projects --> Source[(Temporary imported source<br/>PROJECT_STORAGE_ROOT)]
  API --> ScanAPI[Projects scan endpoint]
  ScanAPI --> Primary[LangGraph primary scan workflow]
  Primary --> Supervisor[Scan Supervisor]
  Supervisor --> AnalyzerNode[Python scan and persistence node]
  AnalyzerNode --> Analyze[analyze_project<br/>AST and static tools]
  Analyze --> Findings[(PostgreSQL<br/>projects, scans, findings, users)]
  AnalyzerNode -->|saved finding categories| Supervisor

  Supervisor -->|conditional category routing| Review[Reviewer graph / Supervisor]
  Review --> Sec[Security Analysis specialist]
  Review --> Risk[AI Agent Risk specialist]
  Review --> Quality[Quality Evaluation specialist]
  Sec --> SecTool[get_security_findings<br/>ToolNode]
  Risk --> RiskTool[get_ai_agent_risk_findings<br/>ToolNode]
  Quality --> QualityTool[get_quality_and_reliability_findings<br/>ToolNode]
  SecTool -->|authorized scan findings in graph state| Context[Redacted, ranked,<br/>bounded context]
  RiskTool --> Context
  QualityTool --> Context
  Context --> Model[Configured OpenAI-compatible LLM]
  Model -->|validated evidence-linked output| Review
  Review -->|complete or partial result| Findings

  Browser -->|reviewer chat and activity reads| API
  API --> Checkpoints[(PostgreSQL<br/>LangGraph checkpoints/activity)]
  Review <--> Checkpoints
  Findings --> Report[ReportLab PDF response]
  Report --> Browser
  API --> Browser
```

### Low-level design (LLD)

This module and state map shows the API routes, primary scan graph, analyzer, reviewer graph, role-specific tools, validation, and persistence boundaries. The detailed request-by-request sequence follows below.

```mermaid
flowchart TB
  subgraph Frontend["Next.js frontend"]
    Browser["Browser UI"]
    ApiClient["src/lib/api.ts"]
  end

  subgraph Backend["FastAPI application"]
    AuthRouter["auth.router<br/>register, login, me, logout"]
    ProjectRouter["projects.router<br/>list, import, start scan"]
    ScanRouter["scans.router<br/>history, scan, activity, findings"]
    AgentRouter["agent.router<br/>POST /api/v1/agent/chat"]
    ReportRouter["reports.router<br/>GET scan report PDF"]
    AuthCheck["Session, CSRF, and ownership checks"]
  end

  subgraph ScanGraph["Primary scan graph: ScanWorkflowState"]
    Initialize["supervisor_initialize"]
    ScanNode["python_scan_and_persist"]
    Engine["analysis.engine: analyze_project"]
    SavedFindings["Persist deterministic findings and coverage"]
    Route["supervisor_route_review"]
    SpecialistRun["run_specialist_review"]
    Finalize["persist_final_status"]
    Initialize --> ScanNode --> Engine --> SavedFindings --> Route --> SpecialistRun --> Finalize
  end

  subgraph ReviewGraph["Reviewer graph: ChatGraphState"]
    Supervisor["Reviewer Supervisor and routing decision"]
    Security["Security Analysis specialist"]
    AgentRisk["AI Agent Risk specialist"]
    Quality["Quality Evaluation specialist"]
    SecurityTool["get_security_findings ToolNode<br/>question: str"]
    RiskTool["get_ai_agent_risk_findings ToolNode<br/>question: str"]
    QualityTool["get_quality_and_reliability_findings ToolNode<br/>question: str"]
    Context["Ranked, redacted context within byte budget"]
    Model["ChatOpenAI provider"]
    Validate["SpecialistAnalysis and finding reference validation"]
    Synthesis["Supervisor synthesis or partial result"]
    Supervisor -->|when category matches| Security
    Supervisor -->|when category matches| AgentRisk
    Supervisor -->|when category matches| Quality
    Security --> SecurityTool --> Context
    AgentRisk --> RiskTool --> Context
    Quality --> QualityTool --> Context
    Context --> Model --> Validate --> Synthesis
  end

  subgraph Storage["PostgreSQL persistence"]
    AppData["Users, sessions, projects, scans, findings"]
    Activity["Scan activity"]
    Checkpoints["LangGraph checkpoints and writes"]
  end

  Browser --> ApiClient
  ApiClient --> AuthRouter
  ApiClient --> ProjectRouter
  ApiClient --> ScanRouter
  ApiClient --> AgentRouter
  ApiClient --> ReportRouter
  AuthRouter --> AuthCheck
  ProjectRouter --> AuthCheck
  ScanRouter --> AuthCheck
  AgentRouter --> AuthCheck
  ReportRouter --> AuthCheck
  ProjectRouter --> ScanGraph
  ScanGraph --> ReviewGraph
  ScanGraph --> AppData
  ScanGraph --> Activity
  ReviewGraph --> Checkpoints
  AgentRouter --> ReviewGraph
  ReportRouter --> AppData
```

The primary graph always runs deterministic analysis for a valid, non-empty imported source before AI routing. Findings remain stored even when model review is unavailable or partial. The Supervisor chooses only specialists applicable to saved categories. Specialist calls are isolated: valid completed results remain available when another specialist fails. No synthesis is presented as complete if the necessary specialist results are missing.

### The three specialists

Each specialist has a distinct prompt and a dedicated LangChain retrieval tool in its `ToolNode` subgraph. The tool returns only category-matched, redacted scan findings within a bounded UTF-8 context budget. The LLM interprets that context; strict Pydantic validation and scan finding-reference validation run locally.

| Specialist | Scope | Bound retrieval tool |
|---|---|---|
| Security Analysis | Security, secrets, and dependency findings | `get_security_findings` |
| AI Agent Risk | Prompt-injection, agent-safety, and privacy findings | `get_ai_agent_risk_findings` |
| Quality Evaluation | Code quality, evaluation, and reliability/testing findings | `get_quality_and_reliability_findings` |

The tool returns bounded serialized findings; it does not execute submitted code. Category routing and specialist execution are represented in persisted activity. See [architecture](docs/architecture.md) for state, checkpoint, and failure behavior.

### Findings and reports

Every finding originates from deterministic analysis and has a stored ID, category, severity, rule/source, location, evidence, and remediation where available. Severity and category totals are calculated from stored records. Severity groups include Critical, High, Medium, Low, and Informational. Filters and pagination do not remove or alter stored results. PDF generation includes saved scan findings and available review status; it distinguishes pattern detections from confirmed vulnerabilities.

### Reviewer Chat

Reviewer Chat validates scan ownership and uses stored findings without rescanning the repository. It uses the scan's checkpoint thread for automatic review/follow-up continuity, preserves user and scan identity in checkpoint state, and refuses thread reuse across scans or users. Model/provider errors can produce partial answers; deterministic findings remain available.

### Low-Level Design

This diagram connects the actual API contracts, graph state, specialist tool schema, persistence models, and request sequence. The specialist retrieval tools accept a `question` string and operate on authorized scan findings already loaded by the API; they do not independently query arbitrary database records.

```mermaid
sequenceDiagram
  actor User
  participant UI as Next.js client
  participant API as FastAPI routers
  participant Auth as require_authenticated
  participant DB as SQLAlchemy / PostgreSQL
  participant Scan as scans.service graph
  participant Review as agent.graph Supervisor
  participant Tool as role ToolNode
  participant LLM as ChatOpenAI provider
  participant CP as AsyncPostgresSaver
  participant PDF as ReportLab

  User->>UI: Start scan for project
  UI->>API: POST /api/v1/projects/{project_id}/scans
  API->>Auth: Verify session, CSRF, and owner
  API->>DB: Create Scan(status=queued)
  API-->>UI: ScanOut
  API->>Scan: enqueue_scan(scan_id)
  Scan->>DB: Load Project and Scan
  Scan->>Scan: supervisor_initialize
  Scan->>Scan: python_scan_and_persist
  Scan->>Scan: analyze_project(source_root, Settings)
  Scan->>DB: Persist deterministic Finding rows and coverage
  Scan->>Scan: supervisor_route_review(categories)
  Scan->>Review: Invoke with ScanWorkflowState and stored findings
  Review->>Review: route eligible AgentName values
  loop Selected specialist only
    Review->>Tool: read_scan_findings(question: str)
    Tool-->>Review: FindingContextEnvelope JSON and context counts
    Review->>LLM: Structured SpecialistAnalysis request
    LLM-->>Review: observations, recommendations, limitations
    Review->>Review: UUID and retrieved-finding reference validation
  end
  Review->>CP: Save scan-thread state and activity
  Scan->>DB: Persist final scan/review status
  UI->>API: GET /api/v1/scans/{scan_id} and /activity?after=cursor
  API->>DB: Read owner-scoped scan/findings
  API->>CP: Read owner/scan-matched activity or review checkpoint
  API-->>UI: ScanOut, activity events, statuses
  User->>UI: Ask follow-up
  UI->>API: POST /api/v1/agent/chat (AgentChatRequest)
  API->>Auth: Verify account and scan ownership
  API->>CP: Validate and resume same thread_id
  API->>Review: Invoke reviewer graph without rescanning the repository
  API-->>UI: AgentChatResponse (completed or incomplete)
  User->>UI: Download report
  UI->>API: GET /api/v1/scans/{scan_id}/report.pdf
  API->>DB: Load authorized saved findings
  API->>PDF: Render report bytes
  PDF-->>UI: application/pdf
```

The API and state/schema inventory is documented in [LOW_LEVEL_DESIGN.md](docs/LOW_LEVEL_DESIGN.md). Product scope and user stories are in the [Product Requirements](docs/PRODUCT_REQUIREMENTS.md); screen hierarchy and wireframe notes are in the [UI/UX Brief](docs/UI_UX_BRIEF.md).

## Product and UI documentation

- [Product Requirements](docs/PRODUCT_REQUIREMENTS.md): target users, user stories, core scope, and end-to-end flows.
- [UI/UX Brief](docs/UI_UX_BRIEF.md): navigation, key screen layouts, responsive notes, and accessibility behavior.
- [High-Level Design](docs/HIGH_LEVEL_DESIGN.md): major components and their data flows.
- [Low-Level Design](docs/LOW_LEVEL_DESIGN.md): API routes, graph state, tools, data models, and execution sequence.
- [Backend Schema](docs/BACKEND_SCHEMA.md): persisted entities and API behavior.

## Project layout

```text
backend/app/analysis/    deterministic analyzer, rules, coverage, redaction
backend/app/agent/       LangGraph reviewer, tools, schemas, provider, checkpointer
backend/app/scans/       scan graph/service, activity, findings API
backend/app/projects/    safe ZIP/GitHub import and project API
backend/app/auth/        registration, sessions, authentication
backend/app/reports/     authorized PDF report generation
backend/alembic/         versioned database migrations
backend/tests/           backend tests
frontend/src/app/        Next.js routes and application UI
docs/                    design and architecture documentation
```

## Local setup (Windows PowerShell)

Prerequisites: Python 3.11, [uv](https://docs.astral.sh/uv/), Node.js 20.9+ with npm, and Docker Desktop/Compose or a compatible PostgreSQL 16 instance.

From the repository root:

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
docker compose up -d --wait postgres
Push-Location backend
uv sync --locked
uv run python -m app.migration_preflight
uv run alembic upgrade head
Pop-Location
Push-Location frontend
npm ci
Pop-Location
npm run dev
```

The root `npm run dev` launcher starts the backend and frontend for local development. Open `http://localhost:3000`; FastAPI's local API documentation is at `http://127.0.0.1:8000/docs`, and the health endpoint is `http://127.0.0.1:8000/api/health`.

For separate terminals after database/dependencies are ready:

```powershell
# Terminal 1
Set-Location backend
uv run --locked python -m app
```

```powershell
# Terminal 2
Set-Location frontend
$env:BACKEND_URL = "http://127.0.0.1:8000"
npm run dev
```

The Next.js rewrite forwards `/api/*` to `BACKEND_URL`. The backend needs PostgreSQL reachable at startup because it initializes the official LangGraph PostgreSQL checkpointer. Copy `.env.example` only if `.env` does not already exist. Set a strong local database password before using the Compose database. Never commit `.env` or place server secrets in frontend `NEXT_PUBLIC_*` variables.

The checked-in `app.migration_preflight` is read-only and detects legacy ownerless or mismatched records before the ownership revision. For an existing database, follow its explicit mapping guidance; do not assign legacy records arbitrarily. Never run migrations against a database you have not identified and backed up.

Important configuration names from `.env.example`: `DATABASE_URL`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_DB`, `POSTGRES_PORT`, `CORS_ORIGINS`, `PROJECT_STORAGE_ROOT`, import/analysis size and timeout limits, `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`, `LLM_TIMEOUT_SECONDS`, `LLM_MAX_OUTPUT_TOKENS`, `AGENT_FINDING_CONTEXT_MAX_BYTES`, and `BACKEND_URL`. LLM settings are optional for deterministic scans and PDF reports; provider-backed review requires a supported configured provider.

## Import and run a scan

1. Register/sign in.
2. Import a public GitHub repository through the project page, or use the backend ZIP import API.
3. Start analysis from the project. Scan work runs as a background task in the backend process; the UI polls scan status and persisted graph activity.
4. Open results to see the deterministic summary, coverage, automatic review statuses, findings, and PDF action.
5. Ask Reviewer Chat about the same scan when model configuration is available. It uses persisted findings and the existing scan thread; it does not rescan.

The imported source directory is removed after deterministic findings are persisted. Stored finding evidence and metadata remain; a new scan requires reimporting the source.

## Current deployment note

The frontend is available at the live URL above. At the latest reported production check, login/register POSTs through the Vercel proxy returned 404 while the Railway OpenAPI document listed those routes. The deployed request path is still being diagnosed; production authentication should not be considered verified yet.

## Verification commands

Backend, from `backend/`:

```powershell
uv run --locked pytest -q
uv run --locked ruff format --check .
uv run --locked ruff check .
uv lock --check
```

Frontend, from `frontend/`:

```powershell
npm run lint
npx tsc --noEmit
npm run build
```

The optional PostgreSQL restart-persistence test requires `HALLUCINOT_TEST_DATABASE_URL` to point to a separate disposable database, never the application database.

## Screenshots

No screenshots are currently included in this repository.

## Repository

[https://github.com/rohaanmangi/hallucinot](https://github.com/rohaanmangi/hallucinot)
