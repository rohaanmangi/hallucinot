# Low-Level Design

## Backend modules
- app.projects: GitHub URL/host validation, bounded download, safe archive extraction, project storage, and import endpoints.
- app.scans: LangGraph scan workflow nodes, scan-scoped persistence, lifecycle finalization, checkpoint-backed review retrieval, findings filters/pages, and aggregate queries.
- app.analysis: inventory, AST rules, bounded static tools, coverage, finding contracts, redaction, and deterministic deduplication.
- app.reports: ReportLab output from scan-owned persisted records.
- app.agent: model setup, graph, state, scan-specific tools, chat endpoint, and PostgreSQL checkpointer.
- app.core: settings, database/session, request limits, and FastAPI lifespan.

## Primary scan graph
`ScanWorkflowState` carries scan/thread, user/project, repository metadata, deterministic findings and their summary, coverage, specialist route/status/output fields, final review status, and workflow activity. The LangGraph workflow starts with a Supervisor node, calls the Python scan-and-persist node, then routes based on the stored finding categories. That node is the only scan-service path that calls `analyze_project`; it reuses the existing bounded static engine, persists its findings, and retains the existing source cleanup behavior. The workflow then invokes the reviewer graph and finalizes the scan record. Deterministic scan failure ends the workflow without overwriting that failure status. Duplicate enqueue for an already-running scan ID is ignored.

## Reviewer Supervisor state and conditional routing
`ChatGraphState` carries messages, scan_id, user_id, optional preselected specialists for automatic reviews, selected_agents, agent_summaries, activity, tools_invoked, finding_refs, response, and completed/incomplete status. For automatic reviews, the scan Supervisor passes only specialists whose dedicated finding selectors match the persisted findings. For interactive Reviewer Chat, the Supervisor requests a validated RoutingDecision and intersects it with specialists that have matching stored findings. Conditional edges run selected specialists sequentially. If interactive routing fails, eligible specialists are used as fallback and status remains incomplete. An empty finding set makes no provider calls.

## Specialist tools and execution
| Specialist | Dedicated tool | Finding scope |
|---|---|---|
| Security Analysis | get_security_findings | security and dependency findings |
| AI Agent Risk | get_ai_agent_risk_findings | prompt_injection, agent_safety, and privacy findings |
| Code Quality and Evaluation | get_quality_and_reliability_findings | code_quality and evaluation_testing |

Each selected specialist is a compiled LangGraph subgraph. It creates a fixed tool call for its one authorized LangChain retrieval tool, executes that tool in LangGraph `ToolNode`, captures the returned evidence, then makes one structured explanation request. This prevents a specialist from invoking tools outside its role and avoids a second model round-trip for tool choice. Retrieval ranks exact finding IDs, rule IDs, paths/lines, and title matches from the specialist's category before severity and stable source order. The model receives a compact projection, with field truncation markers, within the configurable `AGENT_FINDING_CONTEXT_MAX_BYTES` UTF-8 budget (default 8 KiB, maximum 32 KiB). The budget applies to serialized finding context and leaves headroom for instructions and the structured-output schema; it is not a guarantee against every provider's total request limit. Complete stored findings and UI references are kept separate from this model context. Responses expose included/omitted/truncated counts and mark context-limited explanations. If an explicitly requested finding cannot fit, that specialist is marked incomplete and no explanation call is made.

```mermaid
flowchart TD
  Start[New scan request] --> ScanSupervisor[LangGraph scan Supervisor]
  ScanSupervisor -->|always run first| ScanNode[Python analyzer and finding persistence node]
  ScanNode -->|AST and configured static tools; never execute project code| Findings[(Persisted deterministic findings)]
  Findings --> Route[Supervisor selects specialists by matching categories]
  Route -->|eligible findings only| ReviewerGraph[Reviewer Supervisor graph]
  ReviewerGraph -->|conditional edges| Specialists[Security · AI Agent Risk · Quality]
  Specialists -->|fixed role-specific ToolNode retrieval| Findings
  Specialists -->|validated structured outputs| ReviewerGraph
  ReviewerGraph -->|synthesis only when eligible results suffice| Review[Complete or partial review]
  Review --> Finalize[Persist scan lifecycle status]
```

The scan workflow state is in-process and is not checkpointed with raw source or finding evidence. The database is authoritative for the scan and finding records; the existing PostgreSQL checkpointer stores the reviewer conversation under the scan UUID. FastAPI submits a scan only once per active scan ID. An empty scan or a scan without a matching specialist category skips model calls.

Automatic scan review uses up to three specialist calls and one synthesis call; its scan Supervisor has already selected relevant agents. Reviewer Chat uses one model-based route call, up to three specialist calls, and one synthesis call. The scan UUID is the initial review thread ID, and the checkpointer stores the reviewer graph state; the scan detail API returns a validated snapshot only when its checkpoint matches that scan and owner. Reviewer Chat can continue that thread without rescanning. Scans with no findings or no applicable specialist category skip provider calls, and scans without configured model credentials keep their deterministic results and report that no AI review ran. The SDK client retry count is zero; HalluciNot permits one bounded 429 retry and honors Retry-After only up to its supported wait. Provider quota/rate limits can still cause an incomplete result.

A specialist completes only if retrieval and explanation succeed. An empty retrieval may complete and is never described as proof of safety. If explanation fails, actual retrieved references are retained while the specialist remains failed. Successful specialists are preserved. Supervisor synthesis is skipped when a specialist fails, and the response communicates partial status.

```mermaid
flowchart TD
  Request[Scan-specific question] --> Supervisor[Reviewer LangGraph Supervisor]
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
  Supervisor -->|synthesize only if no specialist failed| Response[Completed or partial response]
```

The specialist edges are conditional: only category-eligible specialists selected for the request execute. Tool results are actual scan-specific records; an agent failure remains visible even when its tool ran successfully.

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

At application startup the official async saver runs its idempotent setup. It is held for the app lifespan and closed on shutdown. Checkpointer tables are saver-owned and are not Alembic revisions. API thread validation checks both scan_id and user_id. Project deletion removes threads associated with its scans. Actual restart-persistence acceptance requires a disposable PostgreSQL integration test and is not claimed by this document.

## Reliability and evaluation
The OpenAI-compatible client has a configured request timeout and SDK retries disabled. HalluciNot handles at most one retry for 429 with bounded wait and supported `Retry-After` parsing. Chat routing failure selects only eligible specialists but keeps the turn incomplete. Specialist or synthesis failures preserve available stored finding references and validated notes while keeping the final status incomplete. Safe logs record stage, exception class names, HTTP status, and bounded allowlisted provider metadata without exception bodies. API checkpoint/graph failures also log exception class names only.

The inert corpus at `backend/tests/fixtures/analyzer_benchmark` is scanned by the production analysis pipeline, never executed. Its test checks 16 expected finding locations, classifications, and severities plus eight explicit positive/negative rule pairs; the current pair result is 8 true positives, 0 false positives, 0 false negatives, and 8 true negatives. This is a small regression benchmark, not general precision/recall. Reviewer tests use mocked LLM outputs. Live provider evaluation and PostgreSQL restart persistence remain unverified unless their separately configured integration checks are run.

## Error behavior
Provider/checkpoint exception bodies are not exposed. Safe diagnostic logs retain stage, exception class chain, status code, and bounded retry metadata, without messages, prompts, or credentials. Tool, model, route, or synthesis failures remain visible in activity and result status. Database/checkpointer failures produce sanitized service errors.
