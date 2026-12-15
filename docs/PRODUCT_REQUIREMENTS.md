# Product Requirements Document

## Product vision

HalluciNot helps people inspect Python projects for security, AI-agent safety, reliability, code-quality, and testing concerns. It combines deterministic static-analysis findings with optional, evidence-linked explanations from a LangGraph Supervisor and specialized agents.

## Problem statement

Python and AI-agent projects can contain unsafe patterns, weak trust boundaries, reliability issues, and missing evaluation practices. Existing scanner output can be fragmented and difficult for a beginner to prioritize; pattern matches can also be mistaken for confirmed vulnerabilities. Users need traceable evidence, practical fixes, and clear coverage/uncertainty without executing untrusted code or allowing an LLM to invent scanner findings.

## Target users

- **Python developers and maintainers** reviewing a project before changes or release.
- **AI-agent builders** checking prompt-injection, tool-use, privacy, and agent-safety patterns.
- **Students and project teams** who need understandable scan results and an explainable architecture.
- **Reviewers and educators** who need evidence, limitations, and a shareable report rather than an unsupported security score.

## Product goals

1. Import public Python repositories and scan them without running their code.
2. Persist deterministic findings with source, location, severity, evidence, and remediation where available.
3. Help users prioritize and understand those findings, including when AI review is partial or unavailable.
4. Keep projects, scans, conversations, and reports isolated by authenticated user.

## Core features and user stories

| Feature | User story / acceptance intent |
|---|---|
| Registration and login | As a user, I can create an account, sign in/out, and access only my own projects and scans. |
| Project import | As a developer, I can import a public GitHub repository in the UI or use the ZIP import API, with invalid input rejected safely. |
| Static analysis | As a project owner, I can start a scan and receive deterministic results without executing, importing, installing, or building submitted code. |
| Findings and filters | As a user, I can search, filter, sort, paginate, and inspect findings using stored categories, severity, locations, and evidence. |
| Automatic specialist review | As a user, I can see which applicable specialists were routed, completed, skipped, or failed; AI explanations cite stored finding IDs. |
| Scan activity | As a user, I can refresh and recover persisted graph activity and distinct scan/review statuses. |
| Reviewer Chat | As a user, I can ask about an owned completed scan and follow up on the same checkpoint thread without another scan. |
| PDF report | As a user, I can download an authorized report based on stored findings and the actual review status. |

## Key user flows

### First scan

Landing page → sign up or sign in → dashboard → import a public GitHub project → start scan → follow persisted scan activity → review deterministic findings and applicable AI specialist results → open a finding for evidence/remediation → download PDF.

### Reviewer follow-up

Open a completed scan → submit a question in Reviewer Chat → API validates account, scan, and thread ownership → Supervisor routes relevant specialists over stored findings → receive a completed or incomplete answer → continue on the same thread. This path does not rescan source.

### Recovery and limitations

After refresh, the UI reloads scan status and cursor-paged persisted activity. If model configuration or a specialist fails, deterministic findings remain available and the review is identified as partial/incomplete.

## Information architecture and basic layout notes

- **Public:** landing page, sign-in, and sign-up.
- **Application:** dashboard/project list, scan history, account, and scan details.
- **Scan details:** compact project/scan overview; distinct workflow and automatic-review sections; Reviewer Chat separated from findings; findings with severity/category summaries, filters, list, and responsive detail panel.
- **Navigation:** consistent application shell on authenticated routes; primary action starts an import/audit; account control includes profile and logout.
- **Responsive behavior:** desktop uses a navigation rail and main content column; mobile stacks sections and uses responsive navigation and a drawer for finding details.

For route diagrams and wireframe sketches, see [UI/UX Brief](UI_UX_BRIEF.md). For component and data flows, see [High-Level Design](HIGH_LEVEL_DESIGN.md) and [Low-Level Design](LOW_LEVEL_DESIGN.md); both diagrams are also embedded in the root README.

## Scope and limitations

Supported source language is Python. Imports are public GitHub or ZIP; private-repository credentials are out of scope. Analysis is static and rule/tool bounded. It can miss context or flag safe patterns; no result proves exploitability or that a project is safe. AI review interprets retrieved deterministic findings and can fail, be context-limited, or be incomplete. Source files are removed after the deterministic scan is persisted, so rescanning requires reimport.

Out of scope: target-code execution, runtime penetration testing, LLM-created findings, security scores, private-repository integration, and non-Python scanning.

## Success criteria

- An authenticated owner can import, scan, revisit stored results, filter findings, download the report, and use scan-scoped Reviewer Chat.
- Every displayed finding is backed by stored analyzer output; AI references are validated against retrieved finding IDs.
- Statuses distinguish deterministic scan completion from automatic AI review and chat response completion.
- Failures preserve deterministic findings and successful specialist results, and are shown as incomplete rather than success.
