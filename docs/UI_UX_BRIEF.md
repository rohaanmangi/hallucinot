# UI/UX Brief

## Problem statement

Security tools often expose dense rule output without enough context for a project owner to decide what to fix. AI-agent code adds trust-boundary and tool-use questions, while an automated explanation can overstate a pattern. The interface must make evidence, priorities, coverage limits, and incomplete review status easy to understand.

## Target users

- Python developers who need to review a repository without learning several scanner formats.
- AI-agent developers who want to inspect prompt-injection, tool, privacy, and safety patterns.
- Students, project teams, and educators who need to explain findings and show an understandable workflow.

## Design principles

- Keep the HalluciNot shield/code mark and restrained navy/teal product identity; use clear severity colors with text labels.
- Use plain language first, with technical evidence and rule identifiers available through progressive disclosure.
- Keep deterministic findings visually distinct from AI interpretation and recommendations.
- Use actual data only. Never add scores, fake activity, or invented metrics.
- Prefer clear hierarchy, readable spacing, keyboard access, and explicit loading/error/empty states over decorative animation.

## Core experience features and user stories

| Experience | User story |
|---|---|
| Account access | As a user, I can sign up, sign in, see account controls, and log out. |
| Import and scan | As a project owner, I can import a public GitHub Python repository and start an actual static scan. |
| Findings | As a developer, I can quickly identify higher-severity issues, filter by category/severity, search and sort, and open full evidence/remediation. |
| Workflow | As a user, I can tell which graph stages and specialists actually ran and whether a review was partial. |
| Reviewer Chat | As a user, I can ask a scan-specific question, follow up in the same thread, and distinguish complete from partial answers. |
| Report | As a project owner, I can download a PDF containing stored findings and truthful scan/review status. |

## Key user flows

1. **New user:** landing → sign up → dashboard → import public GitHub repository → start scan.
2. **Return user:** landing → sign in → dashboard → open project or scan history.
3. **Review results:** scan overview → workflow/automatic review status → findings filters → select finding → inspect evidence and remediation → download PDF.
4. **Ask reviewer:** open scan → ask question → view actual Supervisor/specialist activity → receive completed or partial response → ask follow-up on the same thread. The chat does not start a scan.
5. **Refresh/recovery:** reopen the scan → load scan status and cursor-paged persisted activity. If activity retrieval fails, show an unavailable state instead of a simulated timeline.

## Basic wireframes and layout notes

### Public landing page

```text
┌ Brand ─ Features ─ How it works ─ About ─ Sign in ─ Get started ┐
│ Headline and concise value proposition       Product preview     │
│ Primary CTA  Secondary CTA                                       │
├ Problem / why AI-agent review matters ────────────────────────────┤
│ Feature summary ─ How it works ─ Supervisor and specialist flow  │
├ Final CTA ────────────────────────────────────────────────────────┤
└ Footer and documentation links ──────────────────────────────────┘
```

### Authenticated dashboard

```text
┌ Sidebar: logo, Dashboard, Projects, Scan history, Account ┐
├ Header: page title, account menu / logout ────────────────┤
│ Welcome and Start new scan                                │
│ Small real-data summary: projects, scans, findings        │
│ Recent projects/scans with status and open-results action │
└ Loading skeleton / actionable empty / safe error state ───┘
```

### Scan details

```text
┌ Breadcrumb, project/repository, date, scan + review status ┐
│ Finding total and severity summary; next action            │
├ Overview | Workflow | Automatic review | Reviewer Chat | Findings ┤
│ Workflow: persisted stages and actual specialist statuses   │
│ Reviewer Chat: separate message history and question input  │
│ Findings: severity tiles, category bars, search and filters │
│ Grouped finding cards                     Detail drawer     │
└ Distinct loading, empty, failed, partial states ────────────┘
```

On narrow screens, the sidebar collapses into compact navigation, summary rows stack, filter controls wrap, workflow stages remain readable vertically, and the finding detail drawer becomes a full-width overlay with a visible close control.

## Navigation and import behavior

Navigation connects Dashboard, Projects, Scan History, Account, and Logout. The import form accepts a public GitHub URL in the UI; ZIP import is available through the backend API. Validation and request progress come from actual API outcomes. A scan can start only while imported source is available.

## Findings presentation

Use the stored severity/category counts. Every finding card identifies severity, title, category, location where present, and a short explanation. The detail view exposes the complete stored description, impact, evidence, remediation, technical metadata, and available specialist interpretation. Search, category/severity filters, sorting, and pagination should remain usable without rendering the full dataset at once. Status meaning must not rely on color alone.

## LangGraph activity and reviewer

The workflow view uses persisted scan activity and current API status. Pending, running, completed, failed, skipped, and partial statuses are explicit; no percentage progress is fabricated. Specialist entries appear only as selected by actual routing. Reviewer Chat is a separate panel with distinct user/assistant messages, response loading, and complete/partial status. Follow-ups retain the existing scan thread.

## Themes and accessibility

Light and dark themes share layout, type hierarchy, button sizing, and semantic status colors. Maintain contrast for text, borders, controls, and the logo. Use semantic headings and labels, keyboard-accessible controls/disclosures, visible focus, appropriate touch targets, and textual status labels. Respect saved theme preference and system preference when none is saved.

## Relationship to requirements and architecture

See [Product Requirements](PRODUCT_REQUIREMENTS.md) for goals, requirements, and acceptance intent; [High-Level Design](HIGH_LEVEL_DESIGN.md) and [Low-Level Design](LOW_LEVEL_DESIGN.md) for implementation flows. The HLD and LLD diagrams are also embedded in the root [README](../README.md).
