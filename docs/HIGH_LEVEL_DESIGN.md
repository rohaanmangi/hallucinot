# High-Level Design

## Purpose and boundaries

HalluciNot is a browser-based Python repository auditor. The deterministic analysis engine creates the authoritative findings. LangGraph routes saved findings to specialist agents for interpretation; model output cannot create, remove, or change deterministic findings. Imported repositories are untrusted input and are inspected without executing, importing, installing, or building their code.

## System architecture

```mermaid
flowchart LR
  User[User] --> Client[Next.js client]
  Client -->|same-origin /api/*| Rewrite[Next.js rewrite]
  Rewrite -->|BACKEND_URL + original /api path| API[FastAPI]
  Client -->|opaque session cookie and CSRF header on writes| API

  API --> Auth[Authentication and ownership dependencies]
  API --> Import[Project import API<br/>ZIP or public GitHub]
  Import --> Files[(PROJECT_STORAGE_ROOT<br/>temporary imported source)]
  API --> ScanAPI[Start scan endpoint]
  ScanAPI --> Graph[LangGraph primary scan workflow]
  Graph --> ScanSupervisor[Scan Supervisor]
  ScanSupervisor --> AnalyzeNode[Deterministic scan node]
  AnalyzeNode --> Engine[analyze_project<br/>inventory, AST and bounded tools]
  Engine --> Persist[Finding and coverage persistence]
  Persist --> DB[(PostgreSQL application data)]
  Persist -->|saved finding categories| ScanSupervisor

  ScanSupervisor -->|category-based selection| Reviewer[LangGraph reviewer Supervisor]
  Reviewer --> Security[Security Analysis]
  Reviewer --> AIRisk[AI Agent Risk]
  Reviewer --> Quality[Quality Evaluation]
  Security --> SecurityTool[get_security_findings ToolNode]
  AIRisk --> AIRiskTool[get_ai_agent_risk_findings ToolNode]
  Quality --> QualityTool[get_quality_and_reliability_findings ToolNode]
  SecurityTool --> Evidence[Authorized scan findings<br/>ranked, redacted, bounded]
  AIRiskTool --> Evidence
  QualityTool --> Evidence
  Evidence --> LLM[Configured OpenAI-compatible model]
  LLM -->|structured analysis| Reviewer
  Reviewer -->|validated complete or partial result| Graph
  Graph --> DB

  Client -->|scan activity, findings, chat| API
  API --> DB
  API --> Checkpointer[(PostgreSQL LangGraph checkpoints<br/>conversation and activity state)]
  Reviewer <--> Checkpointer
  API --> PDF[ReportLab PDF generation]
  DB --> PDF
  PDF --> Client
```

## Components and responsibilities

- **Next.js client:** public landing and authentication routes, project/scan UI, findings, persisted activity, Reviewer Chat, and PDF download. The API helper calls same-origin `/api/...`; Next.js proxies that path using the server-side `BACKEND_URL` rewrite.
- **FastAPI:** authenticates requests, enforces user ownership, validates inputs, imports projects, creates scan records, exposes scan/findings/activity/chat APIs, reads persisted state, and renders reports.
- **Project importer:** supports public GitHub ZIP downloads and uploaded ZIP archives. It validates inputs and extracts files under `PROJECT_STORAGE_ROOT`. Source is removed after deterministic findings are committed; rescanning requires reimport.
- **Primary LangGraph scan workflow (`app.scans.service`):** initializes typed scan state, invokes the deterministic analyzer and persistence node, routes saved categories to review, and persists final scan/review status.
- **Analysis engine (`app.analysis`):** creates normalized and deduplicated findings, coverage, and tool metadata using Python AST checks and configured static-analysis tools. Submitted code is not executed.
- **Reviewer Supervisor and specialists (`app.agent.graph`):** choose eligible specialists, invoke their fixed role-specific retrieval ToolNodes, validate structured analysis and finding references, and retain honest incomplete status on failure.
- **PostgreSQL:** stores users, sessions, projects, scans, findings, coverage, and login-attempt data. The official LangGraph PostgreSQL saver owns its checkpoint tables and stores scan-thread conversations and persisted activity.
- **ReportLab:** builds authorized scan PDF responses from saved findings and available review status. The PDF is rendered in memory rather than stored as a report file.

## Supervisor and specialist responsibilities

The primary scan graph always runs deterministic analysis and persists its results before optional model work. The scan Supervisor routes using the actual saved finding categories. Applicable specialists run sequentially; a specialist without matching findings is skipped. Specialist failures do not discard deterministic findings or other successful specialist results. Synthesis is not reported complete when required analysis failed.

| Specialist | Responsibilities | Bound retrieval tool |
|---|---|---|
| Security Analysis | Security, secret, dependency findings and evidence-grounded risk interpretation | `get_security_findings` |
| AI Agent Risk | Prompt-injection, agent-safety, and privacy findings | `get_ai_agent_risk_findings` |
| Quality Evaluation | Code quality, reliability, evaluation, and testing findings | `get_quality_and_reliability_findings` |

The tools operate only over findings already loaded for the authorized scan and passed into the graph. They select their own categories, rank by the question, redact and bound context, and return a JSON context envelope. Local Pydantic and finding-ID validation run after model output.

## Main data flows

### Scan

Authenticated project import → project and temporary source storage → scan record → LangGraph initialization → `analyze_project` → deterministic finding persistence → Supervisor category routing → relevant specialist ToolNodes and model explanations → validated partial/complete review → final scan status → UI activity/findings and PDF.

### Reviewer Chat

Authenticated question → API verifies user and scan ownership → API loads stored findings → graph uses the same scan UUID thread/checkpointer → Supervisor routes to relevant specialists → validated response and actual activity returned. Follow-up questions continue the same thread and do not rescan the repository.

### Error handling

Provider or specialist errors keep that specialist failed/incomplete; successful results and deterministic findings are preserved. Provider details are sanitized. Database and checkpoint access are required for application startup and durable conversation state. The primary scan execution task itself is process-local, so backend restarts can interrupt in-flight scans.

## Deployment context

The public frontend URL is [hallucinot-t.vercel.app](https://hallucinot-t.vercel.app/); the backend has been configured on Railway with Neon PostgreSQL according to the project deployment setup. At the latest reported production check, a browser login request through Vercel returned 404 while Railway's public OpenAPI listed the auth routes. The proxy path/deployed request target remains under investigation, so this is not a claim that production authentication is verified.
