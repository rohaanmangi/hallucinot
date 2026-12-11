# Low-Level Design

## Backend modules
- app.projects: GitHub URL/host validation, bounded download, safe archive extraction, project storage, and import endpoints.
- app.scans: scan lifecycle, findings filters/pages, and aggregate queries.
- app.analysis: inventory, AST rules, bounded static tools, coverage, finding contracts, redaction, and deterministic deduplication.
- app.reports: ReportLab output from scan-owned persisted records.
- app.agent: model setup, graph, state, scan-specific tools, chat endpoint, and PostgreSQL checkpointer.
- app.core: settings, database/session, request limits, and FastAPI lifespan.

## Supervisor state and conditional routing
ChatGraphState carries messages, scan_id, selected_agents, agent_summaries, activity, tools_invoked, finding_refs, response, and completed/incomplete status. The Supervisor requests a validated RoutingDecision from the model. Conditional edges invoke only selected specialists in stable order. Full audit requests select all three; focused questions can select fewer. If routing fails, all three are selected as a fallback while the status remains incomplete.

## Specialist tools and execution
| Specialist | Dedicated tool | Finding scope |
|---|---|---|
| Security Analysis | get_security_findings | security and dependency findings |
| AI Agent Risk | get_ai_agent_risk_findings | prompt_injection, agent_safety, and privacy findings |
| Code Quality and Evaluation | get_quality_and_reliability_findings | code_quality and evaluation_testing |

Each selected specialist is a compiled LangGraph subgraph: its retrieval node runs its one dedicated deterministic tool, then its model node makes one explanation request using the redacted results. The model does not choose a tool, avoiding a second model round-trip and tool-call loop. A full audit therefore uses one Supervisor routing call, up to three specialist calls, and one final synthesis call. The SDK allows one bounded retry and honors supported Retry-After headers within the SDK limit; provider quota/rate limits can still cause an incomplete result.

A specialist completes only if retrieval and explanation succeed. An empty retrieval may complete and is never described as proof of safety. If explanation fails, actual retrieved references are retained while the specialist remains failed. Successful specialists are preserved. Supervisor synthesis is skipped when a specialist fails, and the response communicates partial status.

```mermaid
flowchart TD
  Request[Scan-specific question] --> Supervisor[LangGraph Supervisor]
  Supervisor -->|conditional selection| Security[Security Analysis Agent]
  Supervisor -->|conditional selection| Risk[AI Agent Risk Agent]
  Supervisor -->|conditional selection| Quality[Code Quality and Evaluation Agent]
  Security --> SecTool[get_security_findings]
  Risk --> RiskTool[get_ai_agent_risk_findings]
  Quality --> QualityTool[get_quality_and_reliability_findings]
  SecTool --> Findings[(Selected scan stored findings)]
  RiskTool --> Findings
  QualityTool --> Findings
  Findings --> Security
  Findings --> Risk
  Findings --> Quality
  Security -->|summary or failed status| Supervisor
  Risk -->|summary or failed status| Supervisor
  Quality -->|summary or failed status| Supervisor
  Supervisor -->|combine successful summaries| Response[Completed or partial response]
```

The specialist edges are conditional: only selected agents execute. Tool results are actual scan-specific records; an agent failure remains visible even when its tool ran successfully.

## Findings and evidence integrity
The API loads at most 300 findings for one completed scan and each dedicated tool selects its category. Tool payloads and messages are redacted. IDs, paths, and lines in references come from stored rows only. The final Supervisor receives specialist summaries rather than all references. The analyzer is the only component that creates findings; LLM output cannot change scan records, counts, or coverage.

## Detailed audit workflow

```mermaid
sequenceDiagram
  actor User
  participant UI as Next.js
  participant API as FastAPI
  participant DB as PostgreSQL
  participant Supervisor as Supervisor
  participant Specialists as Selected specialists and tools
  participant Model as Provider
  User->>UI: Ask about selected scan
  UI->>API: POST message, scan_id, optional thread_id
  API->>DB: Validate scan and load its findings
  API->>Supervisor: Invoke graph with conversation context
  Supervisor->>Model: Select relevant specialists
  loop Selected agents only
    Supervisor->>Specialists: Execute dedicated retrieval tool
    Specialists->>DB: Read selected-scan findings
    Specialists->>Model: Explain bounded redacted findings
    Specialists-->>Supervisor: Summary and actual status
  end
  Supervisor->>Model: Synthesize when all selected specialists succeed
  Supervisor-->>API: Answer, activity, references, status
  API-->>UI: Safe response; no raw checkpoint
```

## Conversation follow-up and checkpoint lifecycle

```mermaid
sequenceDiagram
  actor User
  participant UI as Next.js
  participant API as FastAPI
  participant Saver as PostgreSQL checkpointer
  participant Graph as LangGraph
  User->>UI: Ask first question for a scan
  UI->>API: POST scan_id without thread_id
  API->>Graph: Start graph using new thread UUID
  Graph->>Saver: Save graph state with thread_id and scan_id
  Graph-->>API: Return thread_id and answer
  API-->>UI: Display response and save thread_id
  User->>UI: Ask a follow-up
  UI->>API: POST same scan_id and thread_id
  API->>Saver: Read existing checkpoint
  API->>API: Reject if stored scan_id differs
  API->>Graph: Continue existing thread
  Graph->>Saver: Persist next turn
  Graph-->>API: Return answer and same thread_id
  API-->>UI: Display follow-up; do not expose checkpoint rows
```

At application startup the official async saver runs its idempotent setup. It is held for the app lifespan and closed on shutdown. Checkpointer tables are saver-owned and are not Alembic revisions.

## Error behavior
Provider/checkpoint exception bodies are not exposed. Safe diagnostic logs retain stage, exception class chain, status code, and bounded retry metadata, without messages, prompts, or credentials. Tool, model, route, or synthesis failures remain visible in activity and result status. Database/checkpointer failures produce sanitized service errors.
