# High-Level Design

## System architecture

```mermaid
flowchart LR
  User[User] --> Web[Next.js frontend]
  Web -->|same-origin API| API[FastAPI]
  Web -->|session cookie + CSRF token| API
  GitHub[Public GitHub] -->|validated bounded download| API
  API --> DB[(PostgreSQL application tables)]
  API --> Workflow[LangGraph scan workflow]
  Workflow --> ScanSupervisor[Scan Supervisor]
  ScanSupervisor -->|every queued scan| Analyzer[Python scan and persistence node]
  Analyzer --> Engines[AST Bandit Semgrep Ruff pip-audit]
  Engines --> Analyzer
  Analyzer --> DB
  Analyzer -->|saved finding categories| ScanSupervisor
  API -->|Reviewer Chat follow-up| ReviewGraph[LangGraph reviewer graph]
  ScanSupervisor --> ReviewGraph
  ReviewGraph -->|conditional category routing| Security[Security Analysis Agent]
  ReviewGraph -->|conditional category routing| Risk[AI Agent Risk Agent]
  ReviewGraph -->|conditional category routing| Quality[Code Quality and Evaluation Agent]
  Security --> SecTool[get_security_findings ToolNode]
  Risk --> RiskTool[get_ai_agent_risk_findings ToolNode]
  Quality --> QualityTool[get_quality_and_reliability_findings ToolNode]
  SecTool -->|selected scan findings in graph state| Security
  RiskTool -->|selected scan findings in graph state| Risk
  QualityTool -->|selected scan findings in graph state| Quality
  API -->|authorized scan-scoped reads| DB
  ReviewGraph --> Provider[Configured OpenAI-compatible model]
  ReviewGraph --> Checkpoints[(PostgreSQL checkpoint tables)]
  API --> PDF[ReportLab]
  DB --> Web
  PDF --> Web
```

## Responsibilities
- Frontend: public URL import, scan actions/history, persisted summaries, filters/pages, details, themes, PDF, and reviewer conversation.
- FastAPI: validation, safe import, graph launch, database queries, redaction, conversation isolation, and API errors.
- Analyzer: source inventory, deterministic rules and tools, finding normalization, coverage, and persistence.
- PostgreSQL: users, hashed sessions, projects, scans, findings, coverage, and separately managed graph checkpoints.
- LangGraph: owns the primary scan lifecycle. Its scanning node calls the deterministic analyzer and persists its output before the Supervisor routes matching findings to specialists. Reviewer Chat continues the scan's checkpoint thread without rescanning. The model cannot create analyzer findings.
- ReportLab: PDF from persisted redacted records.

## Data flows
### Import and analysis
GitHub URL → SSRF and canonical URL validation → bounded metadata/archive fetch → safe extraction → project row → scan row → LangGraph Supervisor → deterministic Python scanning node → finding and coverage persistence → Supervisor category routing → applicable specialist subgraphs → partial or complete synthesis → scan lifecycle finalization → dashboard and report. Provider failure leaves deterministic findings intact and marks the review/scan with warnings.
### Reviewer
Completed scan → Supervisor route → category-specific retrieval tools → specialist model explanations → Supervisor aggregation → review/activity saved under the scan UUID in the PostgreSQL checkpointer. An authenticated follow-up validates scan and owner against that checkpoint, continues it, and returns the same real activity and evidence-linked results.
### Deployment boundary
Local development uses PostgreSQL Compose with a named persistent volume. Account authentication and per-user ownership are in the local implementation. There is no production configuration or verified public URL; persistent source storage and production security configuration still require deployment work.
