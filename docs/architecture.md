# HalluciNot architecture

This document follows the current application modules. The deterministic analyzer owns persisted findings; the model layer interprets only retrieved scan findings.

For component-level design and API/state/schema detail, see [High-Level Design](HIGH_LEVEL_DESIGN.md) and [Low-Level Design](LOW_LEVEL_DESIGN.md). Both diagrams are embedded in the root [README](../README.md).

## High-level system

```mermaid
flowchart LR
  U[User] --> FE[Next.js frontend]
  FE -->|same-origin /api rewrite| API[FastAPI]
  API --> AUTH[Authentication and ownership checks]
  API -->|ZIP or public GitHub archive| IMPORT[Project import API]
  IMPORT --> FS[Bounded local project storage]
  API -->|create scan and enqueue| SG[LangGraph primary scan workflow]
  SG --> ANA[Existing deterministic Python analyzer]
  ANA -->|normalized findings| DB[(PostgreSQL application tables)]
  SG --> SUP[Reviewer Supervisor subgraph]
  SUP --> SEC[Security Analysis specialist]
  SUP --> AIR[AI Agent Risk specialist]
  SUP --> QEV[Quality Evaluation specialist]
  SEC --> ST[Security retrieval ToolNode]
  AIR --> AT[AI-risk retrieval ToolNode]
  QEV --> QT[Quality retrieval ToolNode]
  DB -->|authorized scan findings loaded by API| EVIDENCE[Scan-scoped graph state]
  EVIDENCE --> ST
  EVIDENCE --> AT
  EVIDENCE --> QT
  SEC --> LLM[Configured OpenAI-compatible model]
  AIR --> LLM
  QEV --> LLM
  SUP -->|saved automatic review state| CP[(PostgreSQL LangGraph checkpoints)]
  SG -->|bounded scan-activity snapshot| CP
  FE -->|review follow-up, no rescan| API
  API -->|scan UUID thread| CP
  API -->|authorized scan findings| DB
  API --> PDF[ReportLab PDF endpoint]
  API -->|status and activity polling| FE
```

The frontend calls same-origin `/api/*`; Next.js rewrites these requests to the FastAPI URL from `BACKEND_URL`. FastAPI checks the authenticated session and ownership in project, scan, finding, report, and reviewer routes. PostgreSQL stores users/sessions, projects, scans, and findings. The official LangGraph PostgreSQL saver owns its checkpoint tables and initializes them during backend startup.

## Primary scan workflow

```mermaid
flowchart TD
  A[Scan requested by authenticated owner] --> B[Enqueue guarded scan task]
  B --> C[supervisor_initialize]
  C --> D[python_scan_and_persist]
  D --> E{Analysis and finding save succeeded?}
  E -->|No| F[persist failed status and activity]
  F --> Z[END]
  E -->|Yes| G[supervisor_route_review]
  G --> H{Findings and model available?}
  H -->|No applicable findings or no model| I[Record skipped review]
  I --> K[persist_final_status]
  H -->|Applicable categories| J[specialist_review: invoke reviewer Supervisor graph]
  J --> K[persist_final_status]
  K --> Z
```

Inside the nested reviewer graph, the Supervisor determines eligible specialists from persisted finding categories, applies a request-level routing decision, and records selected agents. Specialists run in the graph's configured sequential path; they are not represented as concurrent work. Final synthesis runs only when its required specialist results are available. Partial specialist failures preserve the deterministic findings and successful specialist outputs and produce an incomplete review status.

```mermaid
flowchart TD
  R[Reviewer Supervisor] --> RR[route_request]
  RR -->|security findings| S[Security Analysis subgraph]
  RR -->|agent safety or privacy findings| A[AI Agent Risk subgraph]
  RR -->|quality/reliability findings| Q[Quality Evaluation subgraph]
  RR -->|no eligible specialist| F[finalize without model review]
  S --> S1[get_security_findings ToolNode]
  A --> A1[get_ai_agent_risk_findings ToolNode]
  Q --> Q1[get_quality_and_reliability_findings ToolNode]
  S1 --> SV[Strict SpecialistAnalysis validation and finding-reference validation]
  A1 --> SV
  Q1 --> SV
  SV -->|all required outputs available| SYN[Supervisor synthesis]
  SV -->|one or more failed/incomplete| PART[Partial result; preserve valid notes and refs]
  SYN --> END[Save response and status]
  PART --> END
  F --> END
```

## Routing and specialist tools

The scan Supervisor first receives the real scan summary and eligible categories. Security Analysis receives `security` findings and dependency rules through `get_security_findings`. AI Agent Risk receives `prompt_injection`, `agent_safety`, and `privacy.*` findings through `get_ai_agent_risk_findings`. Quality Evaluation receives `code_quality` and `evaluation_testing` findings through `get_quality_and_reliability_findings`. These are actual LangChain tools bound to role-specific `ToolNode` specialist subgraphs. The authenticated API loads scan-owned findings and passes them into the graph; each bound tool filters its specialist category, then serializes a prioritized, redacted subset under the configured UTF-8 context budget.

The stored finding set is never reduced to fit model context. Specialist output is validated against Pydantic schemas and retrieved finding IDs before aggregation. Deterministic severity, source location, and evidence stay authoritative. Routing/provider/validation failures are represented as incomplete or failed, not as successful analysis.

## State, persistence, and Reviewer Chat

`ScanWorkflowState` carries scan, project, and user identifiers; repository metadata; deterministic findings and summary; coverage and warnings; route selection; specialist statuses/outputs; final review; and workflow status. The primary scan graph is invoked from `app.scans.service` after the authenticated scan endpoint creates the record. The existing analyzer runs as a worker thread; findings are normalized and persisted before the reviewer graph is called. Imported source is removed after deterministic findings are committed, while stored finding evidence remains.

The application creates a process-wide checkpointer during FastAPI lifespan startup and closes it at shutdown. Automatic reviewer state and its scan activity use separate LangGraph threads: the reviewer thread ID is the scan UUID; activity uses `scan-activity:<scan UUID>` and stores a bounded (100 event) event snapshot. The activity endpoint checks scan ownership and verifies checkpoint scan/user identity, returns chronological events with an integer cursor, and reports current scan/review status. It does not start work. Reviewer Chat loads the selected scan's saved findings, associates a new or existing thread with that scan and authenticated user, and calls only the reviewer graph—not the scanner. Checkpoint state is validated on reuse to prevent cross-user or cross-scan thread reuse.

## Error handling and status distinctions

Deterministic scan status, automatic AI review status, and a Reviewer Chat response status are separate. Provider exceptions are classified and logged using safe metadata; raw exception strings, prompts, source, evidence, credentials, and provider bodies are excluded. HTTP 429 has bounded retry handling; HTTP 400 is not retried. Output truncation and malformed/invalid structured output remain incomplete specialist outcomes. A scan can therefore finish with saved findings and a partial automatic review. A later chat response does not change that automatic-review status.

If a backend restarts during a process-local scan task, queued/running scans without a live task are marked interrupted when read. The task runner is process-local, so a durable job queue is not currently implemented. PostgreSQL checkpoints persist across backend restarts, provided the configured database itself is persistent and available.

## API and reporting

- Authentication: `/api/v1/auth/register`, `/login`, `/me`, `/logout`.
- Projects: `/api/v1/projects`, `/import/github`, `/import/zip`, project details, deletion, and project scan creation.
- Scans: `/api/v1/scans`, scan details, and `/api/v1/scans/{scan_id}/activity?after=<event-id>&limit=<1..100>`.
- Findings: scan summary, paginated/filterable findings, and finding detail under `/api/v1/scans/{scan_id}/findings`.
- Reviewer Chat: `/api/v1/agent/chat`.
- PDF: `/api/v1/scans/{scan_id}/report.pdf`.
- Health: `/api/health`; interactive FastAPI docs are `/docs` in local development.

All scan-specific APIs require authentication and enforce scan/project ownership. The PDF is rendered from saved scan findings and the saved automatic review state, not by rerunning analysis.
