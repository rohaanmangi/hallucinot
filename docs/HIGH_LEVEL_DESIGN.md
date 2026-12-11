# High-Level Design

## System architecture

```mermaid
flowchart LR
  User[User] --> Web[Next.js frontend]
  Web -->|same-origin API| API[FastAPI]
  GitHub[Public GitHub] -->|validated bounded download| API
  API --> DB[(PostgreSQL application tables)]
  API --> Analyzer[Static scan service]
  Analyzer --> Engines[AST Bandit Semgrep Ruff pip-audit]
  Engines --> Analyzer
  Analyzer --> DB
  API --> Graph[LangGraph Supervisor]
  Graph --> Security[Security Analysis Agent]
  Graph --> Risk[AI Agent Risk Agent]
  Graph --> Quality[Code Quality and Evaluation Agent]
  Security -->|security findings tool| DB
  Risk -->|AI-risk findings tool| DB
  Quality -->|quality and reliability findings tool| DB
  Graph --> Provider[Configured OpenAI-compatible model]
  Graph --> Checkpoints[(PostgreSQL checkpoint tables)]
  API --> PDF[ReportLab]
  DB --> Web
  PDF --> Web
```

## Responsibilities
- Frontend: public URL import, scan actions/history, persisted summaries, filters/pages, details, themes, PDF, and reviewer conversation.
- FastAPI: validation, safe import, scan lifecycle, database queries, redaction, conversation isolation, and API errors.
- Analyzer: source inventory, deterministic rules and tools, finding normalization, coverage, and persistence.
- PostgreSQL: projects, scans, findings, coverage, and separately managed graph checkpoints.
- LangGraph: conditional routing and explanation of persisted findings. It cannot create analyzer findings.
- ReportLab: PDF from persisted redacted records.

## Data flows
### Import and analysis
GitHub URL → SSRF and canonical URL validation → bounded metadata/archive fetch → safe extraction → project row → scan → static tools read source → findings and per-check coverage persisted → dashboard and report.
### Reviewer
Question → completed-scan and thread validation → load redacted scan findings → Supervisor route → selected specialist tools retrieve their categories → specialist model explanations → Supervisor aggregation → response/activity → checkpoint save.
### Deployment boundary
Local development uses PostgreSQL Compose with a named persistent volume. There is no production configuration or verified public URL. The API is unauthenticated and exposes shared project/scan APIs, including deletion; it must remain private until an access-control boundary and persistent source storage exist.
