# UI/UX Brief

## Principles
Keep HalluciNot’s shield-and-code logo and restrained teal identity. Use calm hierarchy, readable typography, consistent spacing, and direct explanations. Do not add security scores, fabricated statistics, or simulated progress.

## Navigation and import
Navigation exposes Start an audit, Projects, and Scan history. Desktop uses a compact rail and readable content column; mobile stacks the content and uses bottom navigation. Users enter a public GitHub URL. Validation, loading, failure, and success states come from real API operations. A project can start a scan only while its source is available.

## Results
Summary and charts use persisted scan data. Findings group into Security Risks, AI Agent Safety, Code Quality, and Reliability/Testing. Security-related groups stay prominent. Repetitive code findings can be grouped but every stored record remains accessible. Filters apply server-side, combine with AND, update matching totals, and reset pagination.
Each finding explains what was found, why it matters, what to do, and where. Technical rule names and evidence are progressively disclosed. Severity always includes text, not color alone.

## Reviewer
The optional reviewer attaches to a completed scan. Its response presents actual Supervisor routing, invoked specialist status, retrieval tools, and final aggregation. No fake live activity is shown. Failures and partial results remain visible. Follow-ups reuse the response thread and scan context.

## Themes
The server renders the root data-theme from the validated hallucinot-theme cookie. Without an explicit saved preference, it renders system; CSS follows prefers-color-scheme. After hydration the client applies device preference and retains localStorage compatibility. Explicit choices persist in both local storage and a cookie. The root layout does not mutate rendered markup with a pre-hydration script.

## Accessibility and responsive behavior
Use semantic headings, labeled controls, visible focus, adequate contrast, non-color status labels, keyboard-operable disclosures, readable touch targets, and narrow-screen tables/controls. Charts include text labels and counts.
