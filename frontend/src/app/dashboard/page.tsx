"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import {
  ArrowDownToLine,
  ArrowUpFromLine,
  Clock3,
  FolderGit2,
  Sun,
} from "lucide-react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { api } from "@/lib/api";
import { AppSidebar } from "@/components/ui";

// Use Next's same-origin rewrite by default. This follows BACKEND_URL and avoids
// localhost/127.0.0.1 (including IPv4/IPv6) and browser CORS mismatches.
const API = "";
const FINDINGS_PAGE_SIZE = 50;
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

type Project = {
  id: string;
  name: string;
  source_type: "zip" | "github";
  source_reference: string;
  source_revision: string | null;
  language: string;
  detected_frameworks: string[];
  source_available: boolean;
  created_at: string;
};
type CoverageStatus = "completed" | "partial" | "failed" | "skipped" | "not_applicable" | "unknown";
type CoverageCheck = {
  id: string;
  name: string;
  categories: string[];
  status: Exclude<CoverageStatus, "partial" | "unknown">;
  explanation: string;
};
type CategoryCoverage = { status: CoverageStatus; findings?: number | null; checks: string[] };
type ScanCoverage = {
  detail_available: boolean;
  overall_status: CoverageStatus;
  categories: Record<string, CategoryCoverage>;
  checks: CoverageCheck[];
  limitations?: string[];
};
type Scan = {
  id: string;
  project_id: string;
  status: string;
  analyzer_version?: string | null;
  tool_versions?: Record<string, string>;
  coverage?: ScanCoverage;
  warnings?: string[];
  error_summary?: string | null;
  agent_review?: ChatReply | null;
  created_at: string;
  started_at?: string | null;
  completed_at?: string | null;
};
type ScanActivity = {
  event_id: number;
  event_key: string;
  stage: string;
  status: "pending" | "running" | "completed" | "failed" | "skipped" | "partial";
  message: string;
  occurred_at: string;
  specialist?: string | null;
  finding_count?: number | null;
  review_status?: string | null;
  error_summary?: string | null;
};
type ScanActivityResponse = {
  scan_id: string;
  scan_status: string;
  review_status?: string | null;
  events: ScanActivity[];
  next_cursor: number;
  has_more: boolean;
  events_truncated: boolean;
};
type Finding = {
  id: string;
  category: string;
  rule_id: string;
  title: string;
  severity: string;
  confidence: string;
  classification: string;
  description: string;
  remediation: string;
  file_path: string | null;
  start_line: number | null;
  end_line: number | null;
  evidence: string | null;
  source_tool: string;
  plain_title?: string;
  plain_what?: string;
  plain_why?: string;
  plain_action?: string;
};
type FindingSummary = {
  total: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  by_category_severity: Record<string, Record<string, number>>;
};
type DashboardSummary = {
  projects_total: number;
  scans_completed: number;
  findings_total: number;
  high_priority_findings: number;
};
type ChatActivity = {
  agent: string;
  kind: "supervisor" | "agent" | "tool";
  name: string;
  status: "running" | "completed" | "failed" | "incomplete";
  message: string;
  error_type?: string | null;
};
type ChatReply = {
  response: string;
  thread_id: string;
  status: "completed" | "incomplete";
  routed_agents: string[];
  activity: ChatActivity[];
  tools_invoked: string[];
  finding_refs: {
    id: string;
    rule_id: string;
    title: string;
    file_path: string | null;
    start_line: number | null;
  }[];
  agent_results?: {
    agent: string;
    status: "completed" | "failed" | "incomplete";
    summary: string;
    context?: {
      context_limited: boolean;
      findings_available: number;
      findings_included: number;
      findings_omitted: number;
      findings_truncated: number;
      requested_finding_unfit: boolean;
    } | null;
    analysis?: {
      observations: {
        finding_id: string;
        explanation: string;
        practical_impact: string;
        recommendations: string[];
        uncertainty: "low" | "moderate" | "high";
      }[];
      general_recommendations: string[];
      limitations: string[];
    } | null;
  }[];
};

async function loadFindingsPage(
  scanId: string,
  offset: number,
  category: string,
  severity: string,
  search: string,
  sort: "priority" | "location" | "title",
  signal: AbortSignal,
) {
  const params = new URLSearchParams({ limit: String(FINDINGS_PAGE_SIZE), offset: String(offset) });
  if (category) params.set("category", category);
  if (severity) params.set("severity", severity);
  if (search.trim()) params.set("search", search.trim());
  params.set("sort", sort);
  return api<Finding[]>(`/api/v1/scans/${scanId}/findings?${params}`, { signal });
}

function date(value?: string | null) {
  if (!value) return "—";
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(
    new Date(value),
  );
}

function Status({ value }: { value: string }) {
  return <span className={`badge ${value}`}>{STATUS_LABELS[value] ?? value.replaceAll("_", " ")}</span>;
}

const CATEGORY_LABELS: Record<string, string> = {
  code_quality: "Code quality",
  security: "Security risks",
  prompt_injection: "AI agent safety",
  agent_safety: "AI agent safety",
  evaluation_testing: "Reliability and testing",
};
const AGENT_LABELS: Record<string, string> = {
  security_analysis: "Security Analysis Agent",
  ai_agent_risk: "AI Agent Risk Agent",
  quality_evaluation: "Code Quality and Evaluation Agent",
};
const CATEGORY_SECTIONS = [
  {
    id: "security",
    label: "Security Risks",
    categories: ["security"],
    explanation: "Findings about credentials, private information, or unsafe access.",
  },
  {
    id: "ai-agent-safety",
    label: "AI Agent Safety",
    categories: ["prompt_injection", "agent_safety"],
    explanation: "Findings about what an AI agent can do and how its tools and data are controlled.",
  },
  {
    id: "reliability-testing",
    label: "Reliability and Testing",
    categories: ["evaluation_testing"],
    explanation: "Findings about checks that help catch errors and unexpected behavior.",
  },
  {
    id: "code-quality",
    label: "Code Quality",
    categories: ["code_quality"],
    explanation: "Readability and maintenance improvements. These are not security issues by themselves.",
  },
];
const COVERAGE_CATEGORY_LABELS: Record<string, string> = {
  ...CATEGORY_LABELS,
  prompt_injection: "Prompt injection risks",
  agent_safety: "Agent architecture and tool safety",
};
const CLASSIFICATION_LABELS: Record<string, string> = {
  detected_pattern: "Pattern detected",
  potential_risk: "Possible risk",
  missing_check: "Missing check",
  manual_review: "Needs manual review",
};
const WHY_IT_MATTERS: Record<string, string> = {
  security:
    "This pattern can affect how the project protects code or data. Its real impact depends on how the code is used; this scan does not prove exploitability.",
  prompt_injection:
    "This may affect how the agent treats instructions and untrusted content. Static analysis cannot confirm how a live model will respond.",
  agent_safety:
    "This may affect what an agent can do with its tools or data. The scan identifies a review concern, not proof of a runtime attack.",
  code_quality:
    "This can make code harder to maintain or understand. A code-quality finding is not necessarily a security vulnerability.",
  evaluation_testing:
    "This may make failures or unsafe behavior harder to detect. A missing detectable test pattern does not prove that no tests exist.",
};
const FRIENDLY_RULE_COPY: Record<string, { title: string; what: string; why: string; action: string }> = {
  E501: {
    title: "Some lines are longer than the project’s preferred length",
    what: "One or more lines in this file are longer than the style limit used by the project.",
    why: "Long lines can be harder to read and review. This is a readability improvement, not a security warning.",
    action: "Split the long statement across shorter lines, or move part of it into a clearly named helper.",
  },
  I001: {
    title: "Imports are not arranged consistently",
    what: "The imported modules at the top of this file are not in the order expected by the project.",
    why: "Consistent imports make files easier to scan. This is a maintenance issue, not a security warning.",
    action: "Reorder and group the imports at the top of the file using the project’s style rules.",
  },
  F401: {
    title: "Imported code is not being used",
    what: "This file imports a name that the analyzer did not find being used.",
    why: "Unused imports add clutter and can make it less clear which parts of the project matter.",
    action: "Remove the import if it is no longer needed, or use it where it was intended.",
  },
  F811: {
    title: "A name is defined more than once",
    what: "The same name is defined again in this file, replacing its earlier definition.",
    why: "The later definition can hide the earlier one and make the code behave differently than expected.",
    action: "Remove the duplicate definition or give the separate behavior a distinct name.",
  },
  W291: {
    title: "Extra spaces appear at the end of a line",
    what: "One or more lines end with spaces that do not affect the program’s result.",
    why: "Trailing spaces create noisy changes and can make code reviews harder.",
    action: "Remove spaces at the ends of the affected lines.",
  },
  W292: {
    title: "A file is missing its final line break",
    what: "The file ends immediately after its last character instead of ending with a line break.",
    why: "A final line break is a common file-format convention and avoids unnecessary tool warnings.",
    action: "Add a line break after the last line of the file.",
  },
  W293: {
    title: "A blank line contains extra spaces",
    what: "A line that looks blank contains spaces or tabs.",
    why: "Whitespace on blank lines makes changes harder to review but does not indicate a security issue.",
    action: "Remove spaces and tabs from the affected blank lines.",
  },
  B905: {
    title: "Combining lists may stop early without warning",
    what: "The code combines sequences without stating what should happen if they have different lengths.",
    why: "If the lengths differ, items at the end of the longer sequence may be left out without an obvious warning.",
    action: "Choose an explicit strictness setting: require equal lengths when that is expected, or document that shorter output is intended.",
  },
  "privacy.sensitive-value-logged": {
    title: "Sensitive information may appear in application logs",
    what: "A value that resembles a credential may be included in a log message.",
    why: "If this is a password or access token, someone who can read the logs could misuse it.",
    action: "Remove sensitive values from log messages. Log only the information needed to diagnose the event.",
  },
  "agent.tool-untyped-arguments": {
    title: "A tool does not clearly describe the inputs it accepts",
    what: "The agent tool’s inputs are not clearly described in a way that can be checked before use.",
    why: "Unclear inputs can make it easier for an agent to pass unexpected values to an action.",
    action: "Define the allowed inputs and check them before the tool performs its action.",
  },
  "agent.sensitive-tool-review": {
    title: "A sensitive action may need an approval check",
    what: "The analyzer found an agent tool that needs a human review of its authorization safeguards.",
    why: "Without an appropriate approval step, an agent might perform an important action without the intended person’s permission.",
    action: "Review the tool and add a clear authorization or human approval step before sensitive actions, if one is not enforced elsewhere.",
  },
  "evaluation.no-assert-statements": {
    title: "Tests may not check whether results are correct",
    what: "The analyzer did not find result-checking statements in the inspected test files.",
    why: "A test can run without checking its result, so a problem may not cause the test to fail. Checks may also exist in a form this scan cannot recognize.",
    action: "Add checks that compare actual behavior with expected results, including safe and invalid inputs.",
  },
};
const SEVERITY_RANK = Object.fromEntries(SEVERITY_ORDER.map((severity, index) => [severity, index]));
const STATUS_LABELS: Record<string, string> = {
  completed: "Complete",
  completed_with_warnings: "Complete with warnings",
  running: "In progress",
  pending: "Pending",
  queued: "Waiting to start",
  failed: "Did not complete",
  interrupted: "Stopped early",
  not_applicable: "Not applicable",
  unknown: "Unknown",
  partial: "Partial",
  skipped: "Skipped",
};
function CoverageDetails({ scan }: { scan: Scan }) {
  const coverage = scan.coverage;
  return (
    <details className="coverage-disclosure">
      <summary>Analysis coverage</summary>
      {!coverage?.detail_available ? (
        <p className="subtle">
          Detailed check information is unavailable for this scan. Coverage is unknown.
        </p>
      ) : (
        <div className="coverage-list">
          {Object.entries(COVERAGE_CATEGORY_LABELS)
            .map(([categoryId, label]) => {
              const summary = coverage.categories[categoryId] ?? {
                status: "unknown" as const,
                checks: [],
              };
              const checks = summary.checks
                .map((checkId) => coverage.checks.find((check) => check.id === checkId))
                .filter((check): check is CoverageCheck => Boolean(check));
              return (
                <div className="coverage-category" key={categoryId}>
                  <div className="coverage-category-head">
                    <strong>{label}</strong>
                    <Status value={summary.status} />
                  </div>
                  {summary.findings !== undefined && summary.findings !== null && (
                    <p className="row-meta">
                      {summary.findings} finding{summary.findings === 1 ? "" : "s"}
                    </p>
                  )}
                  {checks.length > 0 && (
                    <ul className="coverage-checks">
                      {checks.map((check) => (
                        <li key={check.id}>
                          <Status value={check.status} /> <strong>{check.name}:</strong>{" "}
                          {check.explanation}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              );
            })}
        </div>
      )}
      {coverage?.limitations && coverage.limitations.length > 0 && (
        <ul className="coverage-checks">
          {coverage.limitations.map((item) => <li key={item}>{item}</li>)}
        </ul>
      )}
    </details>
  );
}

function AgentActivity({ reply }: { reply: ChatReply }) {
  const route = reply.activity.find((event) => event.name === "route_request");
  const latest = new Map<string, ChatActivity>();
  for (const event of reply.activity) if (event.kind === "agent") latest.set(event.agent, event);
  const combine = reply.activity.find((event) => event.name === "combine_findings");
  const tools = reply.activity.filter((event) => event.kind === "tool");
  return (
    <details className="activity-disclosure">
      <summary>How this answer was prepared · {reply.status === "completed" ? "Complete" : "Partial"}</summary>
      {route && <p className="activity-route"><strong>Supervisor:</strong> {route.message}</p>}
      <ol className="agent-workflow">
        {(["security_analysis", "ai_agent_risk", "quality_evaluation"] as const).map((agent) => {
          const wasRouted = reply.routed_agents.includes(agent);
          const event = latest.get(agent);
          const result = reply.agent_results?.find((item) => item.agent === agent);
          const status = wasRouted ? event?.status ?? result?.status ?? "incomplete" : "not_applicable";
          return (
            <li key={agent}>
              <div>{wasRouted ? <Status value={status} /> : <span className="badge">Not selected</span>} <strong>{AGENT_LABELS[agent] ?? agent}</strong></div>
              <p>{wasRouted ? result?.summary ?? event?.message ?? "This specialist did not return a result." : "Not selected for this question by the Supervisor."}</p>
              {wasRouted && result?.context?.context_limited && (
                <p className="row-meta" role="note">
                  Context limited: reviewed {result.context.findings_included} of {result.context.findings_available} matching findings;
                  {" "}{result.context.findings_omitted} omitted, {result.context.findings_truncated} with shortened text.
                  {result.context.requested_finding_unfit && " The requested finding could not be included, so no explanation was generated."}
                </p>
              )}
              {wasRouted && result?.analysis && (
                <details className="technical-disclosure">
                  <summary>Evidence-linked explanation</summary>
                  {result.analysis.observations.length > 0 ? (
                    <ul className="activity-list">
                      {result.analysis.observations.map((observation) => (
                        <li key={observation.finding_id}>
                          <strong><a href={`#finding-${observation.finding_id}`}>Open saved finding</a></strong>
                          <span className="activity-message">What it means: {observation.explanation}</span>
                          <span className="activity-message">Potential impact: {observation.practical_impact}</span>
                          {observation.recommendations.map((recommendation) => (
                            <span className="activity-message" key={recommendation}>Suggested next step: {recommendation}</span>
                          ))}
                          <span className="row-meta">Uncertainty: {observation.uncertainty}</span>
                        </li>
                      ))}
                    </ul>
                  ) : <p>No stored findings matched this specialist; this is not a safety guarantee.</p>}
                  {result.analysis.general_recommendations.length > 0 && (
                    <p><strong>General recommendations, not additional findings:</strong> {result.analysis.general_recommendations.join("; ")}</p>
                  )}
                  {result.analysis.limitations.length > 0 && (
                    <p><strong>Limitations:</strong> {result.analysis.limitations.join("; ")}</p>
                  )}
                </details>
              )}
              {wasRouted && <span className="row-meta">{tools.filter((item) => item.agent === agent).length} tool call(s)</span>}
            </li>
          );
        })}
        {combine && <li><div><Status value={combine.status} /> <strong>Supervisor summary</strong></div><p>{combine.message}</p></li>}
      </ol>
      {tools.length > 0 && (
        <details className="tool-disclosure">
          <summary>Tool activity ({tools.length})</summary>
          <ul className="activity-list">
            {tools.map((event, index) => (
              <li key={`${event.name}-${index}`}>
                <Status value={event.status} /> <strong>{event.name}</strong>
                <span className="activity-message">{event.message}</span>
              </li>
            ))}
          </ul>
        </details>
      )}
    </details>
  );
}

function ScanActivityTimeline({
  events,
  scanStatus,
  reviewStatus,
  eventsTruncated,
  loadError,
}: {
  events: ScanActivity[];
  scanStatus: string;
  reviewStatus?: string | null;
  eventsTruncated: boolean;
  loadError: string | null;
}) {
  return (
    <div className="scan-activity">
      <div className="scan-activity-statuses">
        <p><strong>Deterministic scan:</strong> <Status value={scanStatus} /></p>
        <p><strong>Automatic AI review:</strong> <Status value={reviewStatus ?? "pending"} /></p>
      </div>
      {eventsTruncated && <p className="row-meta">Older activity was removed to keep this history bounded.</p>}
      {loadError ? (
        <p className="notice error" role="status">{loadError}</p>
      ) : events.length === 0 ? (
        <p className="subtle">Scan activity has not been recorded yet.</p>
      ) : (
        <ol className="scan-activity-list">
          {events.map((event) => (
            <li key={event.event_id}>
              <span className={`activity-marker activity-${event.status}`} aria-hidden="true" />
              <Status value={event.status} />
              <strong>{event.specialist ? `${AGENT_LABELS[event.specialist] ?? event.specialist}: ` : ""}{activityStageLabel(event.stage)}</strong>
              <time dateTime={event.occurred_at}>{new Intl.DateTimeFormat(undefined, { timeStyle: "short" }).format(new Date(event.occurred_at))}</time>
              <span>{event.message}</span>
              {event.finding_count !== undefined && event.finding_count !== null && (
                <small>{event.finding_count} finding(s)</small>
              )}
              {event.error_summary && <small>{event.error_summary}</small>}
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

function activityStageLabel(stage: string) {
  const labels: Record<string, string> = {
    scan_initialized: "Scan initialized",
    python_analysis: "Python static analysis",
    python_scanning: "Python static analysis",
    findings_persistence: "Save findings",
    supervisor_routing: "Supervisor routing",
    specialist: "Specialist review",
    synthesis: "Supervisor synthesis",
    automatic_review: "Automatic AI review",
    final_status: "Final scan status",
  };
  return labels[stage] ?? stage.replaceAll("_", " ");
}

function friendlyFinding(finding: Finding) {
  if (finding.plain_title && finding.plain_what && finding.plain_why && finding.plain_action) {
    return {
      title: finding.plain_title,
      what: finding.plain_what,
      why: finding.plain_why,
      action: finding.plain_action,
    };
  }
  const known = FRIENDLY_RULE_COPY[finding.rule_id];
  if (known) return known;
  const category = CATEGORY_SECTIONS.find((item) => item.categories.includes(finding.category));
  const title =
    finding.category === "code_quality"
      ? "A code improvement was identified"
      : finding.classification === "missing_check"
        ? "A safety check may be missing"
        : `${category?.label ?? "Project"} finding needs review`;
  return {
    title,
    what: finding.description,
    why:
      finding.classification === "missing_check"
        ? "The analyzer did not see this safeguard in a recognizable form. It may exist elsewhere or be implemented in a way this scan cannot detect."
        : finding.classification === "manual_review"
          ? "A person should review this area in context. The analyzer has not confirmed a vulnerability."
          : finding.classification === "potential_risk"
            ? "This pattern may create risk depending on how the code is used; the scan cannot confirm runtime impact."
            : WHY_IT_MATTERS[finding.category] ??
              "Review this result in the context of how the project is used. Static analysis cannot confirm runtime impact.",
    action: finding.remediation,
  };
}

function highestSeverity(findings: Finding[]) {
  return [...findings].sort(
    (left, right) => (SEVERITY_RANK[left.severity] ?? 99) - (SEVERITY_RANK[right.severity] ?? 99),
  )[0]?.severity;
}

function AuditSummary({
  scan,
  projectName,
  summary,
  loading,
}: {
  scan: Scan;
  projectName: string;
  summary: FindingSummary | null;
  loading: boolean;
}) {
  const severityCounts = Object.fromEntries(SEVERITY_ORDER.map((severity) => [severity, summary?.by_severity[severity] ?? 0]));
  const categoryCounts = [
    { label: "Security risks", count: summary?.by_category.security ?? 0 },
    { label: "AI agent safety", count: (summary?.by_category.prompt_injection ?? 0) + (summary?.by_category.agent_safety ?? 0) },
    { label: "Code quality", count: summary?.by_category.code_quality ?? 0 },
    { label: "Reliability and testing", count: summary?.by_category.evaluation_testing ?? 0 },
  ];
  const securityAndAgent = categoryCounts[0].count + categoryCounts[1].count;
  const quality = categoryCounts[2].count;
  const reliability = categoryCounts[3].count;
  const criticalAndHigh = severityCounts.critical + severityCounts.high;
  const chartColors = { critical: "#a43630", high: "#c35b49", medium: "#ad720d", low: "#597b9d", info: "#78858c" };
  let cursor = 0;
  const segments = SEVERITY_ORDER.map((severity) => {
    const start = cursor;
    cursor += severityCounts[severity];
    return `${chartColors[severity]} ${summary?.total ? (start / summary.total) * 100 : 0}% ${summary?.total ? (cursor / summary.total) * 100 : 0}%`;
  });
  const donutStyle = { background: summary?.total ? `conic-gradient(${segments.join(", ")})` : "var(--chart-empty)" };
  const maxCategory = Math.max(1, ...categoryCounts.map((item) => item.count));
  const statusCopy: Record<string, { title: string; detail: string }> = {
    completed: {
      title: "Your audit is complete",
      detail: "The analysis job finished. Review the coverage below to see which checks ran and what they could examine.",
    },
    completed_with_warnings: {
      title: "Your audit finished with warnings",
      detail: "Some checks were skipped or could not finish. The coverage section explains what needs attention.",
    },
    failed: {
      title: "Your audit did not finish",
      detail: "The analysis stopped before it could complete. Any available results are shown below.",
    },
    interrupted: {
      title: "Your audit stopped early",
      detail: "The scan was interrupted, so its results may be incomplete.",
    },
    running: {
      title: "Your audit is in progress",
      detail: "Issue counts will be available when the analysis finishes.",
    },
    queued: {
      title: "Your audit is waiting to start",
      detail: "Issue counts will be available when the analysis finishes.",
    },
  };
  const status = statusCopy[scan.status] ?? {
    title: "Audit status unavailable",
    detail: "Review the scan status and analysis coverage below.",
  };

  let findingsSummary = "Loading saved findings…";
  if (!loading) {
    if (!summary?.total) {
      findingsSummary = ["failed", "interrupted"].includes(scan.status)
        ? "No findings were saved before the scan stopped. This does not prove the project is safe."
        : "No findings were recorded for this audit. This does not prove the project is safe.";
    } else {
      findingsSummary = [
        `${securityAndAgent} security and AI agent finding${securityAndAgent === 1 ? "" : "s"}`,
        `${quality} code-quality improvement${quality === 1 ? "" : "s"}`,
        `${reliability} reliability and testing observation${reliability === 1 ? "" : "s"}`,
      ].join(" · ");
    }
  }

  return (
    <section className="audit-summary" aria-label="Audit summary">
      <div className="summary-heading">
        <div>
          <p className="summary-project">{projectName}</p>
          <h3>{status.title}</h3>
          <p className="summary-description">{status.detail}</p>
        </div>
        <Status value={scan.status} />
      </div>
      <div className="summary-total">
        <strong>{loading || !summary ? "—" : summary.total}</strong>
        <span>Total findings</span>
      </div>
      <p className="summary-breakdown">{findingsSummary}</p>
      {loading ? (
        <p className="summary-caution">Summary counts are loading from saved findings.</p>
      ) : criticalAndHigh === 0 ? (
        <p className="summary-caution">
          No critical or high-risk findings were recorded. Static analysis cannot prove that a project is safe.
        </p>
      ) : (
        <p className="summary-caution priority-caution">
          {severityCounts.critical > 0 ? `${severityCounts.critical} critical` : "No critical"}
          {severityCounts.high > 0 ? ` and ${severityCounts.high} high-risk` : " and no high-risk"} finding{criticalAndHigh === 1 ? " needs" : "s need"} attention first.
        </p>
      )}
      <div className="severity-summary" aria-label="Findings by severity">
        {SEVERITY_ORDER.map((severity) => (
          <div className="severity-total" key={severity}>
            <span className={`severity-dot severity-${severity}`} aria-hidden="true" />
            <span>{severity === "info" ? "Informational" : severity === "high" ? "High-risk" : severity[0].toUpperCase() + severity.slice(1)}</span>
            <strong>{loading ? "—" : severityCounts[severity]}</strong>
          </div>
        ))}
      </div>
      <div className="analytics-grid">
        <section className="chart-section" aria-labelledby="severity-chart-title">
          <h4 id="severity-chart-title">Severity distribution</h4>
          <div className="severity-chart-row">
            <div className="severity-donut" style={donutStyle} role="img" aria-label={`Severity distribution for ${summary?.total ?? 0} findings`}>
              <span>{loading || !summary ? "—" : summary.total}<small>findings</small></span>
            </div>
            <ul className="chart-legend">
              {SEVERITY_ORDER.map((severity) => <li key={severity}><span style={{ background: chartColors[severity] }} />{severity === "info" ? "Informational" : severity[0].toUpperCase() + severity.slice(1)}<strong>{loading ? "—" : severityCounts[severity]}</strong></li>)}
            </ul>
          </div>
        </section>
        <section className="chart-section" aria-labelledby="category-chart-title">
          <h4 id="category-chart-title">Findings by category</h4>
          <ul className="category-bars">
            {categoryCounts.map((item) => <li key={item.label}><span>{item.label}</span><span className="category-bar-track"><span style={{ width: `${(item.count / maxCategory) * 100}%` }} /></span><strong>{loading ? "—" : item.count}</strong></li>)}
          </ul>
          <p className="row-meta">Counts include every saved finding, regardless of list filters.</p>
        </section>
      </div>
    </section>
  );
}

export default function Home() {
  const router = useRouter();
  const [projects, setProjects] = useState<Project[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [dashboardSummary, setDashboardSummary] = useState<DashboardSummary | null>(null);
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
  const [scanActivity, setScanActivity] = useState<ScanActivityResponse | null>(null);
  const [scanActivityError, setScanActivityError] = useState<{ scanId: string; message: string } | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [activeFinding, setActiveFinding] = useState<Finding | null>(null);
  const [priorityFindings, setPriorityFindings] = useState<Finding[]>([]);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [scanSummary, setScanSummary] = useState<FindingSummary | null>(null);
  const [filteredSummary, setFilteredSummary] = useState<FindingSummary | null>(null);
  const [findingPage, setFindingPage] = useState(0);
  const [theme, setTheme] = useState<"system" | "light" | "dark">(() => {
    if (typeof window === "undefined") return "system";
    try {
      const saved = window.localStorage.getItem("hallucinot-theme");
      return saved === "light" || saved === "dark" ? saved : "system";
    } catch {
      return "system";
    }
  });
  const [selectedProject, setSelectedProject] = useState<Project | null>(null);
  const [githubUrl, setGithubUrl] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [findingSearch, setFindingSearch] = useState("");
  const [findingSort, setFindingSort] = useState<"priority" | "location" | "title">("priority");
  const [busy, setBusy] = useState(false);
  const [startingScanId, setStartingScanId] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [chatInput, setChatInput] = useState("");
  const [chatThreadId, setChatThreadId] = useState<string | null>(null);
  const [chatReplies, setChatReplies] = useState<ChatReply[]>([]);
  const [chatQuestions, setChatQuestions] = useState<string[]>([]);
  const [chatBusy, setChatBusy] = useState(false);
  const [logoutBusy, setLogoutBusy] = useState(false);
  const [accountEmail, setAccountEmail] = useState<string | null>(null);
  const selectedScanId = selectedScan?.id;
  const selectedScanStatus = selectedScan?.status;
  const selectedScanActivity = scanActivity?.scan_id === selectedScanId ? scanActivity : null;
  const scanIsRunning = ["queued", "running"].includes(selectedScanStatus ?? "");
  const resultsLoading = findingsLoading || scanIsRunning;
  const reviewerThreadId = chatThreadId ?? selectedScan?.agent_review?.thread_id ?? null;

  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const mode = theme === "system" ? (media.matches ? "dark" : "light") : theme;
      document.documentElement.dataset.theme = mode;
    };
    apply();
    if (theme === "system") media.addEventListener("change", apply);
    try {
      if (theme === "system") {
        window.localStorage.removeItem("hallucinot-theme");
        document.cookie = "hallucinot-theme=; Path=/; Max-Age=0; SameSite=Lax";
      } else {
        window.localStorage.setItem("hallucinot-theme", theme);
        document.cookie = `hallucinot-theme=${theme}; Path=/; Max-Age=31536000; SameSite=Lax`;
      }
    } catch {
      // The selected theme still applies for this page view if storage is unavailable.
    }
    return () => media.removeEventListener("change", apply);
  }, [theme]);

  const refresh = useCallback(async () => {
    try {
      const [projectPage, scanRows, summary] = await Promise.all([
        api<{ items: Project[]; next_cursor: string | null }>("/api/v1/projects?limit=50"),
        api<Scan[]>("/api/v1/scans?limit=50"),
        api<DashboardSummary>("/api/v1/dashboard"),
      ]);
      setProjects(projectPage.items);
      setScans(scanRows);
      setDashboardSummary(summary);
      setSelectedProject((current) =>
        current ? projectPage.items.find((project) => project.id === current.id) ?? current : current,
      );
      setSelectedScan((current) => {
        if (!current) return current;
        const refreshed = scanRows.find((scan) => scan.id === current.id);
        return refreshed
          ? {
              ...refreshed,
              coverage: current.coverage ?? refreshed.coverage,
              agent_review: current.agent_review ?? refreshed.agent_review,
            }
          : current;
      });
      setError("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load projects and scans.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    void api<{ full_name: string; email: string }>("/api/v1/auth/me")
      .then((account) => { if (active) setAccountEmail(account.email); })
      .catch(() => { /* The protected dashboard API handles unauthenticated redirects. */ });
    return () => { active = false; };
  }, []);

  useEffect(() => {
    const timer = window.setTimeout(() => { void refresh(); }, 0);
    return () => window.clearTimeout(timer);
  }, [refresh]);
  useEffect(() => {
    if (!scans.some((scan) => ["queued", "running"].includes(scan.status))) return;
    const timer = window.setInterval(() => { void refresh(); }, 4000);
    return () => window.clearInterval(timer);
  }, [scans, refresh]);
  useEffect(() => {
    if (!selectedScanId) return;
    const controller = new AbortController();
    let active = true;
    void api<Scan>(`/api/v1/scans/${selectedScanId}`, { signal: controller.signal })
      .then((detail) => {
        if (active) setSelectedScan((current) => current?.id === detail.id ? detail : current);
      })
      .catch((reason: unknown) => {
        if (active) setError(reason instanceof Error ? reason.message : "Could not load scan details.");
      });
    return () => { active = false; controller.abort(); };
  }, [selectedScanId, selectedScanStatus]);
  useEffect(() => {
    if (!selectedScanId) return;
    const controller = new AbortController();
    let active = true;
    const loadActivity = async () => {
      try {
        const activity = await api<ScanActivityResponse>(
          `/api/v1/scans/${selectedScanId}/activity?after=0&limit=100`,
          { signal: controller.signal },
        );
        if (active) {
          setScanActivity(activity);
          setScanActivityError(null);
        }
      } catch (reason) {
        if (active && !(reason instanceof DOMException && reason.name === "AbortError")) {
          setScanActivityError({
            scanId: selectedScanId,
            message: "Scan activity is temporarily unavailable.",
          });
        }
      }
    };
    void loadActivity();
    const running = ["queued", "running"].includes(selectedScanStatus ?? "");
    const timer = running ? window.setInterval(() => { void loadActivity(); }, 2500) : null;
    return () => {
      active = false;
      controller.abort();
      if (timer !== null) window.clearInterval(timer);
    };
  }, [selectedScanId, selectedScanStatus]);
  useEffect(() => {
    if (!selectedScanId || ["queued", "running"].includes(selectedScanStatus ?? "")) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    const timer = window.setTimeout(() => {
      setFindingsLoading(true);
      const params = new URLSearchParams();
      if (categoryFilter) params.set("category", categoryFilter);
      if (severityFilter) params.set("severity", severityFilter);
      if (findingSearch.trim()) params.set("search", findingSearch.trim());
      const filterQuery = params.size ? `?${params}` : "";
      void Promise.all([
        loadFindingsPage(selectedScanId, findingPage * FINDINGS_PAGE_SIZE, categoryFilter, severityFilter, findingSearch, findingSort, controller.signal),
        api<Finding[]>(`/api/v1/scans/${selectedScanId}/findings?limit=50&offset=0`, { signal: controller.signal }),
        api<FindingSummary>(`/api/v1/scans/${selectedScanId}/findings/summary`, { signal: controller.signal }),
        api<FindingSummary>(`/api/v1/scans/${selectedScanId}/findings/summary${filterQuery}`, { signal: controller.signal }),
      ])
        .then(([items, priorityItems, allCounts, matchingCounts]) => {
          if (!active) return;
          setFindings(items);
          setPriorityFindings(priorityItems);
          setScanSummary(allCounts);
          setFilteredSummary(matchingCounts);
        })
        .catch((reason: unknown) => {
          if (active) setError(reason instanceof Error ? reason.message : "Could not load findings.");
        })
        .finally(() => { if (active) setFindingsLoading(false); });
    }, findingSearch.trim() ? 250 : 0);
    return () => { active = false; controller.abort(); window.clearTimeout(timer); };
  }, [selectedScanId, selectedScanStatus, categoryFilter, severityFilter, findingSearch, findingSort, findingPage]);

  const projectNames = useMemo(
    () => new Map(projects.map((project) => [project.id, project.name])),
    [projects],
  );
  const reviewedFindingIds = useMemo(() => new Set(
    selectedScan?.agent_review?.agent_results?.flatMap((result) =>
      result.analysis?.observations.map((observation) => observation.finding_id) ?? [],
    ) ?? [],
  ), [selectedScan?.agent_review]);
  const visibleFindings = findings;
  const filteredTotal = filteredSummary?.total ?? 0;
  const pageCount = Math.ceil(filteredTotal / FINDINGS_PAGE_SIZE);
  const visibleNotice =
    notice.startsWith("Analysis started for ") &&
    selectedScan &&
    !["queued", "running"].includes(selectedScan.status)
      ? ""
      : notice;

  async function importProject(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const repositoryUrl = githubUrl.trim();
    if (!repositoryUrl) {
      setError("Enter the URL of a public GitHub repository.");
      return;
    }
    setBusy(true); setError(""); setNotice("");
    try {
      const project = await api<Project>("/api/v1/projects/import/github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: repositoryUrl }),
      });
      setNotice(project.source_available
        ? `${project.name} was imported from GitHub. Its source is ready for analysis.`
        : `${project.name} was imported, but its source is unavailable. Re-import it before starting an analysis.`);
      setSelectedProject(project); setGithubUrl("");
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Project import failed.");
    } finally { setBusy(false); }
  }

  async function startScan(project: Project) {
    setBusy(true); setStartingScanId(project.id); setError(""); setNotice("");
    try {
      const scan = await api<Scan>(`/api/v1/projects/${project.id}/scans`, { method: "POST" });
      setSelectedProject(project); setSelectedScan(scan); setNotice(`Analysis started for ${project.name}.`);
      setChatThreadId(null); setChatReplies([]); setChatInput("");
      setFindings([]); setPriorityFindings([]);
      setFindingPage(0); setScanSummary(null); setFilteredSummary(null);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not start analysis.");
    } finally { setBusy(false); setStartingScanId(null); }
  }

  function openScan(scan: Scan) {
    setSelectedScan(scan);
    setSelectedProject(projects.find((project) => project.id === scan.project_id) ?? null);
    setError(""); setFindings([]); setPriorityFindings([]); setFindingsLoading(!["queued", "running"].includes(scan.status));
    setCategoryFilter(""); setSeverityFilter(""); setFindingSearch(""); setFindingSort("priority"); setFindingPage(0); setScanSummary(null); setFilteredSummary(null);
    setChatThreadId(scan.agent_review?.thread_id ?? null); setChatReplies([]); setChatQuestions([]); setChatInput("");
  }

  async function sendChat(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedScan || !chatInput.trim()) return;
    setChatBusy(true); setError("");
    const question = chatInput.trim();
    try {
      const reply = await api<ChatReply>("/api/v1/agent/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: question, scan_id: selectedScan.id, thread_id: reviewerThreadId }),
      });
      setChatThreadId(reply.thread_id);
      setChatReplies((items) => [...items, reply]);
      setChatQuestions((items) => [...items, question]);
      setChatInput("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Agent chat failed.");
    } finally { setChatBusy(false); }
  }

  async function logout() {
    if (logoutBusy) return;
    setLogoutBusy(true);
    let shouldNavigate = false;
    try {
      await api<void>("/api/v1/auth/logout", { method: "POST" });
      shouldNavigate = true;
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not sign out.");
    } finally {
      setLogoutBusy(false);
    }
    if (shouldNavigate) router.replace("/login");
  }

  return (
    <div className="shell">
      <AppSidebar email={accountEmail} busy={logoutBusy} onLogout={() => void logout()} />

      <main className="main" id="dashboard">
        <header className="page-header">
          <div>
            <h1>Security workspace</h1>
            <p className="intro">Review your Python projects, recent scans, and the issues that need attention.</p>
          </div>
          <button
            className="button secondary theme-toggle"
            type="button"
            aria-label="Toggle color theme"
            onClick={() => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark")}
          >
            <Sun size={16} />
            Toggle theme
          </button>
        </header>

        <section className="dashboard-stats" aria-label="Your account overview">
          {[
            ["Projects", dashboardSummary?.projects_total],
            ["Completed analyses", dashboardSummary?.scans_completed],
            ["Issues found", dashboardSummary?.findings_total],
            ["High-priority issues", dashboardSummary?.high_priority_findings],
          ].map(([label, value]) => (
            <div className="dashboard-stat" key={String(label)}>
              <span>{label}</span>
              <strong>{loading || value === undefined ? "—" : value}</strong>
            </div>
          ))}
        </section>
        {!selectedScan && <div className="workspace-welcome"><div><span className="eyebrow">HalluciNot workspace</span><h2>What needs your attention?</h2><p>Start with a public GitHub project or open a recent scan to review its findings.</p></div><a className="button" href="#import"><ArrowUpFromLine size={16}/> Start new scan</a></div>}

        {(error || visibleNotice) && (
          <div className={`notice ${error ? "error" : ""}`} role={error ? "alert" : "status"}>
            {error || visibleNotice}
          </div>
        )}

        <div className="sections">
          <section className="import-section" id="import" aria-labelledby="import-title">
            <div className="section-heading">
              <h2 id="import-title">Import a project</h2>
              <p>Enter a public GitHub repository URL. Your code is analyzed as data, never run.</p>
            </div>
            <div className="import-form-wrap">
              <form onSubmit={importProject}>
                <label className="field" htmlFor="github-url">
                  Public GitHub repository URL
                  <input
                    id="github-url"
                    className="input"
                    type="url"
                    autoComplete="url"
                    placeholder="https://github.com/owner/repository"
                    value={githubUrl}
                    onChange={(event) => setGithubUrl(event.target.value)}
                  />
                </label>
                <button className="button import-button" aria-busy={busy} disabled={busy || loading} type="submit">
                  <ArrowUpFromLine size={16} /> {busy ? "Importing…" : "Import project"}
                </button>
              </form>
            </div>
          </section>

          <section className="panel" id="projects" aria-labelledby="projects-title">
            <div className="panel-head">
              <div>
                <h2 id="projects-title">Analyze a project</h2>
                <p className="subtle">
                  Each scan runs static checks, then uses the configured model to explain redacted findings with three specialists. This may use provider tokens.
                </p>
              </div>
              <FolderGit2 size={19} aria-hidden="true" />
            </div>
            {loading ? <p className="empty">Loading projects…</p> : projects.length === 0 ? (
              <p className="empty">Your imported projects will appear here. Start by adding a public repository above.</p>
            ) : (
              <div className="project-list">
                {projects.map((project) => (
                  <div className="project-row" key={project.id}>
                    <div className="project-copy">
                      <button className="link-button project-name" type="button" onClick={() => setSelectedProject(project)}>{project.name}</button>
                      <p className="row-meta">{project.source_type === "github" ? project.source_reference : "Previously imported project"} · Added {date(project.created_at)}{project.detected_frameworks.length ? ` · ${project.detected_frameworks.join(", ")}` : ""}</p>
                    </div>
                    {project.source_available ? (
                      <button className="button small" type="button" disabled={busy} onClick={() => void startScan(project)}>
                        {startingScanId === project.id ? "Starting analysis…" : "Analyze project"}
                      </button>
                    ) : <span className="source-unavailable">Source files are unavailable. Import the repository again to analyze it.</span>}
                  </div>
                ))}
              </div>
            )}
            {selectedProject && (
              <div className="selected-project">
                <div>
                  <strong>{selectedProject.name}</strong>
                <p className="row-meta">{selectedProject.source_revision ?? "Imported project"} · {selectedProject.source_available ? "Source is available for analysis" : "Source files are unavailable; import the repository again to create another scan."}</p>
                </div>
                <button className="button secondary small" type="button" onClick={() => setSelectedProject(null)}>Close</button>
              </div>
            )}
          </section>

          <section className="panel" id="history" aria-labelledby="history-title">
            <div className="panel-head">
              <div><h2 id="history-title">Scan history</h2></div>
              <Clock3 size={19} aria-hidden="true" />
            </div>
            {loading ? <p className="empty">Loading analysis history…</p> : scans.length === 0 ? (
              <p className="empty">Completed analyses will appear here.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Project</th><th>Status</th><th>Date</th><th></th></tr></thead>
                  <tbody>
                    {scans.map((scan) => (
                      <tr key={scan.id}>
                        <td>{projectNames.get(scan.project_id) ?? "Project"}</td>
                        <td><Status value={scan.status} /></td>
                        <td>{date(scan.started_at ?? scan.created_at)}</td>
                        <td><button type="button" className="link-button" onClick={() => openScan(scan)}>View results</button></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {selectedScan && (
            <section className="results-section" aria-labelledby="results-title">
              <div className="results-header">
                <div>
                  <p className="scan-breadcrumb">{projectNames.get(selectedScan.project_id) ?? "Python project"} <span>/</span> Scan results</p>
                  <h2 id="results-title">Scan results</h2>
                  <p className="subtle">Started {date(selectedScan.started_at ?? selectedScan.created_at)} · Scan {selectedScan.id.slice(0, 8)}</p>
                </div>
                <div className="results-actions">
                  <Status value={selectedScan.status} />
                  {["completed", "completed_with_warnings"].includes(selectedScan.status) && (
                    <a className="button secondary small" href={`${API}/api/v1/scans/${selectedScan.id}/report.pdf`}>
                      <ArrowDownToLine size={15} /> PDF report
                    </a>
                  )}
                </div>
              </div>
              <nav className="scan-tabs" aria-label="Scan sections">
                <a href="#scan-overview">Overview</a>
                <a href="#scan-workflow">LangGraph workflow</a>
                <a href="#scan-auto-review">Automatic AI review</a>
                <a href="#scan-chat">Reviewer Chat</a>
                <a href="#scan-findings">Findings</a>
              </nav>
              <div id="scan-overview" className="scan-overview">
              <AuditSummary
                scan={selectedScan}
                projectName={projectNames.get(selectedScan.project_id) ?? "Python project"}
                summary={scanSummary}
                loading={resultsLoading}
              />
              {selectedScan.error_summary && <div className="notice error">{selectedScan.error_summary}</div>}
              {selectedScan.warnings?.map((warning) => <p className="scan-warning" key={warning}>{warning}</p>)}
              <CoverageDetails scan={selectedScan} />
              </div>

              <section id="scan-activity" className="panel scan-agent-review" aria-labelledby="scan-agent-review-title">
                <div className="panel-head">
                  <div><h3 id="scan-agent-review-title">Multi-agent review</h3></div>
                  {selectedScan.agent_review && <Status value={selectedScan.agent_review.status} />}
                </div>
                <div id="scan-workflow"><ScanActivityTimeline
                  events={selectedScanActivity?.events ?? []}
                  scanStatus={selectedScanActivity?.scan_status ?? selectedScan.status}
                  reviewStatus={selectedScanActivity?.review_status ?? (
                    ["completed", "completed_with_warnings", "failed", "interrupted"].includes(selectedScan.status)
                      ? "unknown"
                      : "pending"
                  )}
                  eventsTruncated={selectedScanActivity?.events_truncated ?? false}
                  loadError={
                    scanActivityError?.scanId === selectedScanId
                      ? scanActivityError?.message ?? null
                      : null
                  }
                /></div>
                {selectedScan.agent_review ? (
                  <>
                    <div id="scan-auto-review" className="assistant-response">
                      <ReactMarkdown remarkPlugins={[remarkGfm]}>{selectedScan.agent_review.response}</ReactMarkdown>
                    </div>
                    <AgentActivity reply={selectedScan.agent_review} />
                  </>
                ) : (
                  <p className="subtle">
                    No automatic multi-agent review is stored for this scan. The deterministic
                    findings remain available below; reviewer chat can explain them when configured.
                  </p>
                )}
              </section>

              <section className="priority-section" aria-labelledby="priority-title">
                <div className="priority-heading">
                  <h3 id="priority-title">What should I fix first?</h3>
                  <p>These actions are ordered by the highest severity in each related group.</p>
                </div>
                {resultsLoading ? (
                  <p className="empty">Priorities will appear with the saved findings.</p>
                ) : priorityFindings.length === 0 ? (
                  <p className="empty">No priority actions can be identified from this scan’s recorded findings.</p>
                ) : (
                  <ol className="priority-list">
                    {priorityFindings.slice(0, 3).map((finding) => {
                      const copy = friendlyFinding(finding);
                      return <li className="priority-item" key={finding.id}>
                        <div className="priority-item-heading">
                          <span className={`badge severity-${finding.severity}`}>{finding.severity}</span>
                          <strong>{copy.title}</strong>
                        </div>
                        <p>{copy.why}</p>
                        <p><strong>Next step:</strong> {copy.action}</p>
                        <p className="row-meta">{finding.file_path ?? "Project-wide"}{finding.start_line ? ` · line ${finding.start_line}` : ""}</p>
                      </li>;
                    })}
                  </ol>
                )}
              </section>

              {["completed", "completed_with_warnings"].includes(selectedScan.status) && (
                <section id="scan-chat" className="ask-section" aria-labelledby="ask-title">
                  <div className="section-heading compact">
                    <h3 id="ask-title">Ask about these results</h3>
                    <p>Get a plain-language explanation based on findings saved for this scan.</p>
                  </div>
                  {chatReplies.map((reply, index) => (
                    <article className="chat-reply" key={`${reply.thread_id}-${index}`}>
                      {chatQuestions[index] && <p className="chat-user-question"><strong>You</strong><span>{chatQuestions[index]}</span></p>}
                      <p className="assistant-label">HalluciNot · {reply.status === "completed" ? "Chat answer complete" : "Chat answer partial"}</p>
                      <div className="assistant-response">
                        <ReactMarkdown remarkPlugins={[remarkGfm]}>{reply.response}</ReactMarkdown>
                      </div>
                      {reply.finding_refs.length > 0 && (
                        <p className="chat-references">
                          Related findings: {reply.finding_refs.map((finding, referenceIndex) => (
                            <span key={finding.id}>
                              {referenceIndex > 0 ? "; " : ""}
                              <a href={`#finding-${finding.id}`}>{finding.title}{finding.file_path ? ` (${finding.file_path}${finding.start_line ? `:${finding.start_line}` : ""})` : ""}</a>
                            </span>
                          ))}
                        </p>
                      )}
                      <AgentActivity reply={reply} />
                    </article>
                  ))}
                  <form className="agent-chat-form" onSubmit={sendChat}>
                    <label className="field" htmlFor="agent-message">Your question</label>
                    <textarea id="agent-message" className="input chat-input" maxLength={4000} value={chatInput} onChange={(event) => setChatInput(event.target.value)} placeholder="What should I fix first?" />
                    <div className="chat-form-footer">
                      <span className="row-meta">Try: “Explain this issue simply” or “Are there AI agent risks?”</span>
                      <button className="button" type="submit" disabled={chatBusy || !chatInput.trim()}>{chatBusy ? "Reviewing saved findings…" : reviewerThreadId ? "Ask follow-up" : "Ask reviewers"}</button>
                    </div>
                  </form>
                  {chatBusy && <p className="request-status" role="status">The selected reviewers are working from this scan’s saved findings.</p>}
                </section>
              )}

              <section id="scan-findings" className="scan-findings">
              <div className="finding-toolbar">
                <div><h3>All findings</h3><p className="subtle">Open a category and finding for plain-language explanations and optional technical details.</p></div>
                <span className="result-count">{findingsLoading ? "Loading…" : `${visibleFindings.length} shown · ${filteredTotal} matching findings`}</span>
              </div>
              <div className="filters" aria-label="Filter findings">
                <label className="filter-field filter-search">Search findings
                  <input className="input" type="search" maxLength={120} value={findingSearch} onChange={(event) => { setFindingSearch(event.target.value); setFindingPage(0); }} placeholder="Title, rule, description, or file" />
                </label>
                <label className="filter-field">Category
                  <select className="input" value={categoryFilter} onChange={(event) => { setCategoryFilter(event.target.value); setFindingPage(0); }}>
                    <option value="">All categories</option>
                    <option value="security">Security risks</option>
                    <option value="ai_agent_safety">AI agent safety</option>
                    <option value="code_quality">Code quality</option>
                    <option value="evaluation_testing">Reliability and testing</option>
                  </select>
                </label>
                <label className="filter-field">Severity
                  <select className="input" value={severityFilter} onChange={(event) => { setSeverityFilter(event.target.value); setFindingPage(0); }}>
                    <option value="">All priorities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                  </select>
                </label>
                <label className="filter-field">Sort by
                  <select className="input" value={findingSort} onChange={(event) => { setFindingSort(event.target.value as "priority" | "location" | "title"); setFindingPage(0); }}>
                    <option value="priority">Highest priority</option>
                    <option value="location">File location</option>
                    <option value="title">Finding title</option>
                  </select>
                </label>
              </div>
              <div className="finding-severity-tiles" aria-label="Finding counts by severity">{SEVERITY_ORDER.map((level) => <div className={`severity-tile severity-${level}`} key={level}><span>{level === "info" ? "Informational" : level}</span><strong>{filteredSummary?.by_severity[level] ?? 0}</strong></div>)}</div>
              <div className="finding-category-bars" aria-label="Finding counts by category">{CATEGORY_SECTIONS.map((section) => { const count = section.categories.reduce((sum, category) => sum + (filteredSummary?.by_category[category] ?? 0), 0); const total = filteredSummary?.total ?? 0; return <div className="category-bar-row" key={section.id}><span>{section.label}</span><div><i style={{ width: `${total ? count / total * 100 : 0}%` }} /></div><strong>{count}</strong></div>; })}</div>
              {findingsLoading ? <div className="finding-skeletons" aria-label="Loading findings">{Array.from({ length: 4 }, (_, index) => <div className="finding-skeleton" key={index}><i/><span/><span/><span/></div>)}</div> : error ? <p className="notice error" role="alert">{error}</p> : visibleFindings.length === 0 ? (
                <p className="empty">{filteredTotal ? "There are no findings on this page. Choose another page." : "No findings match these filters. Clear one or both filters to see more results."}</p>
              ) : (
                <div className="severity-groups">{SEVERITY_ORDER.map((level) => { const items = visibleFindings.filter((item) => item.severity === level); return <section key={level} className="severity-group"><h4>{level === "info" ? "Informational" : level}<span>{filteredSummary?.by_severity[level] ?? 0}</span></h4>{items.map((item) => { const copy = friendlyFinding(item); return <button type="button" className={`finding-card severity-edge-${level}`} key={item.id} onClick={() => setActiveFinding(item)}><span className={`badge severity-${level}`}>{level}</span><strong>{copy.title}</strong><small>{CATEGORY_LABELS[item.category] ?? item.category} · {item.file_path ?? "Project-wide"}{item.start_line ? `:${item.start_line}` : ""}</small><p>{copy.what.slice(0, 180)}{copy.what.length > 180 ? "…" : ""}</p></button>; })}</section>; })}</div>
              )}
              {activeFinding && <div className="finding-drawer-backdrop" role="presentation" onClick={() => setActiveFinding(null)}><aside className="finding-detail-panel" role="dialog" aria-modal="true" aria-labelledby="finding-detail-title" onClick={(event) => event.stopPropagation()}><button className="button secondary small" onClick={() => setActiveFinding(null)}>Close</button><h3 id="finding-detail-title">{friendlyFinding(activeFinding).title}</h3><p><b>{activeFinding.severity}</b> · {CATEGORY_LABELS[activeFinding.category] ?? activeFinding.category}</p><p>{activeFinding.file_path ?? "Project-wide"}{activeFinding.start_line ? `:${activeFinding.start_line}` : ""}</p><h4>What was detected</h4><p>{friendlyFinding(activeFinding).what}</p><h4>Why it matters</h4><p>{friendlyFinding(activeFinding).why}</p><h4>Evidence</h4><pre>{activeFinding.evidence ?? "No evidence was stored for this finding."}</pre><h4>Recommended remediation</h4><p>{friendlyFinding(activeFinding).action}</p><details><summary>Technical details</summary><p>{activeFinding.rule_id} · {activeFinding.source_tool}</p><p>{activeFinding.description}</p></details>{reviewedFindingIds.has(activeFinding.id) && <p>Specialist interpretation is available in Automatic AI review.</p>}</aside></div>}
              {pageCount > 1 && <nav className="pagination" aria-label="Findings pages">
                <button className="button secondary small" type="button" disabled={findingPage === 0 || findingsLoading} onClick={() => setFindingPage((page) => Math.max(0, page - 1))}>Previous</button>
                <span>Page {findingPage + 1} of {pageCount}</span>
                <button className="button secondary small" type="button" disabled={findingPage + 1 >= pageCount || findingsLoading} onClick={() => setFindingPage((page) => Math.min(pageCount - 1, page + 1))}>Next</button>
              </nav>}
              </section>
            </section>
          )}
        </div>
        <p className="footer-note">HalluciNot reports detected patterns and review concerns. Static analysis cannot prove that a project is exploitable or completely secure.</p>
      </main>
      <nav className="mobile-nav" aria-label="Main navigation"><a href="#dashboard">Audit</a><a href="#projects">Projects</a><a href="#history">History</a><a href="/account">Account</a></nav>
    </div>
  );
}
