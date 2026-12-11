"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Image from "next/image";
import { Activity, ArrowDownToLine, ArrowUpFromLine, Clock3, FolderGit2, ScanSearch, ShieldCheck } from "lucide-react";

const API = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

type Project = { id: string; name: string; source_type: "zip" | "github"; source_reference: string; source_revision: string | null; language: string; detected_frameworks: string[]; source_available: boolean; created_at: string };
type CoverageStatus = "completed" | "partial" | "failed" | "skipped" | "not_applicable" | "unknown";
type CoverageCheck = { id: string; name: string; categories: string[]; status: Exclude<CoverageStatus, "partial" | "unknown">; explanation: string };
type CategoryCoverage = { status: CoverageStatus; findings?: number | null; checks: string[] };
type ScanCoverage = { detail_available: boolean; overall_status: CoverageStatus; categories: Record<string, CategoryCoverage>; checks: CoverageCheck[]; limitations?: string[] };
type Scan = { id: string; project_id: string; status: string; analyzer_version?: string | null; tool_versions?: Record<string, string>; coverage?: ScanCoverage; warnings?: string[]; error_summary?: string | null; created_at: string; started_at?: string | null; completed_at?: string | null };
type Finding = { id: string; category: string; rule_id: string; title: string; severity: string; confidence: string; classification: string; description: string; remediation: string; file_path: string | null; start_line: number | null; end_line: number | null; evidence: string | null; source_tool: string };
type Summary = { projects_total: number; scans_in_progress: number; scans_completed: number };
type ApiError = { error?: { message?: string } };

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API}${path}`, init);
  if (!response.ok) {
    let message = `Request failed (${response.status}).`;
    try { message = (await response.json() as ApiError).error?.message ?? message; } catch { /* Keep safe fallback. */ }
    throw new Error(message);
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

function date(value?: string | null) {
  if (!value) return "—";
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
}

function Status({ value }: { value: string }) {
  return <span className={`badge ${value}`}>{value.replaceAll("_", " ")}</span>;
}

const CATEGORY_LABELS: Record<string, string> = {
  code_quality: "Code quality",
  security: "Security",
  prompt_injection: "Prompt injection risks",
  agent_safety: "Agent architecture and tool safety",
  evaluation_testing: "Evaluation and testing",
};

function CoverageDetails({ scan }: { scan: Scan }) {
  const coverage = scan.coverage;
  return <section aria-labelledby="coverage-title">
    <div className="panel-head" style={{ marginTop: 22 }}>
      <div><h3 id="coverage-title">Analysis coverage</h3><p className="subtle">Coverage describes analyzer checks; scan status above describes the scan lifecycle.</p></div>
      <Status value={coverage?.overall_status ?? "unknown"} />
    </div>
    {!coverage?.detail_available ? <p className="empty">Detailed per-check coverage is unavailable for this scan. Its category coverage is unknown.</p> : <div className="coverage-list">
      {Object.entries(CATEGORY_LABELS).map(([categoryId, label]) => {
        const summary = coverage.categories[categoryId] ?? { status: "unknown" as const, checks: [] };
        const checks = summary.checks.map((checkId) => coverage.checks.find((check) => check.id === checkId)).filter((check): check is CoverageCheck => Boolean(check));
        return <div className="coverage-category" key={categoryId}>
          <div className="coverage-category-head"><strong>{label}</strong><Status value={summary.status} /></div>
          {summary.findings !== undefined && summary.findings !== null && <p className="row-meta">{summary.findings} finding{summary.findings === 1 ? "" : "s"}</p>}
          {checks.length > 0 && <ul className="coverage-checks">{checks.map((check) => <li key={check.id}><Status value={check.status} /> <strong>{check.name}:</strong> {check.explanation}</li>)}</ul>}
        </div>;
      })}
    </div>}
  </section>;
}

export default function Home() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [findingsLoading, setFindingsLoading] = useState(false);
  const [selectedProject, setSelectedProject] = useState<Project | null>(null);
  const [importMode, setImportMode] = useState<"zip" | "github">("zip");
  const [githubUrl, setGithubUrl] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const selectedScanId = selectedScan?.id;
  const selectedScanStatus = selectedScan?.status;

  const refresh = useCallback(async () => {
    try {
      const [projectPage, scanRows, dashboard] = await Promise.all([
        api<{ items: Project[]; next_cursor: string | null }>("/api/v1/projects?limit=50"),
        api<Scan[]>("/api/v1/scans?limit=50"),
        api<Summary>("/api/v1/dashboard"),
      ]);
      setProjects(projectPage.items);
      setScans(scanRows);
      setSummary(dashboard);
      setSelectedProject((current) =>
        current ? projectPage.items.find((project) => project.id === current.id) ?? current : current,
      );
      setSelectedScan((current) => {
        if (!current) return current;
        const refreshed = scanRows.find((scan) => scan.id === current.id);
        return refreshed ? { ...refreshed, coverage: current.coverage ?? refreshed.coverage } : current;
      });
      setError("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not load HalluciNot data.");
    } finally { setLoading(false); }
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
    return () => {
      active = false;
      controller.abort();
    };
  }, [selectedScanId, selectedScanStatus]);
  useEffect(() => {
    if (
      !selectedScanId ||
      !["completed", "completed_with_warnings"].includes(selectedScanStatus ?? "")
    ) {
      return;
    }
    const controller = new AbortController();
    let active = true;
    const timer = window.setTimeout(() => {
      const filters = new URLSearchParams({ limit: "250" });
      if (categoryFilter) filters.set("category", categoryFilter);
      if (severityFilter) filters.set("severity", severityFilter);
      setFindingsLoading(true);
      void api<Finding[]>(`/api/v1/scans/${selectedScanId}/findings?${filters.toString()}`, {
        signal: controller.signal,
      })
        .then((items) => { if (active) setFindings(items); })
        .catch((reason: unknown) => {
          if (active) setError(reason instanceof Error ? reason.message : "Could not load findings.");
        })
        .finally(() => { if (active) setFindingsLoading(false); });
    }, 0);
    return () => {
      active = false;
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [selectedScanId, selectedScanStatus, categoryFilter, severityFilter]);

  const projectNames = useMemo(() => new Map(projects.map((project) => [project.id, project.name])), [projects]);

  async function importProject(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError(""); setNotice("");
    try {
      let project: Project;
      if (importMode === "zip") {
        if (!file) throw new Error("Choose a ZIP archive to import.");
        const body = new FormData(); body.append("file", file);
        project = await api<Project>("/api/v1/projects/import/zip", { method: "POST", body });
      } else {
        if (!githubUrl.trim()) throw new Error("Enter a public GitHub repository URL.");
        project = await api<Project>("/api/v1/projects/import/github", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url: githubUrl.trim() }) });
      }
      setNotice(`${project.name} was imported. Start a scan when you are ready.`);
      setSelectedProject(project); setFile(null); setGithubUrl("");
      await refresh();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Project import failed."); }
    finally { setBusy(false); }
  }

  async function startScan(project: Project) {
    setBusy(true); setError(""); setNotice("");
    try {
      const scan = await api<Scan>(`/api/v1/projects/${project.id}/scans`, { method: "POST" });
      setSelectedProject(project); setSelectedScan(scan); setNotice(`Scan started for ${project.name}.`);
      await refresh();
    } catch (reason) { setError(reason instanceof Error ? reason.message : "Could not start scan."); }
    finally { setBusy(false); }
  }

  async function openScan(scan: Scan) {
    setSelectedScan(scan); setSelectedProject(projects.find((project) => project.id === scan.project_id) ?? null);
    setError("");
    setFindings([]);
    setFindingsLoading(false);
  }


  return (
    <div className="shell">
      <aside className="rail">
        <div className="brand"><Image src="/hallucinot-logo.svg" alt="HalluciNot — AI code auditor" width={180} height={34} priority /></div>
        <nav className="nav" aria-label="Main navigation">
          <a href="#dashboard" aria-current="page"><Activity size={17} /> Dashboard</a>
          <a href="#projects"><FolderGit2 size={17} /> Projects</a>
          <a href="#history"><Clock3 size={17} /> Scan history</a>
        </nav>
        <p className="rail-note">Static source analysis for Python AI agent projects. Submitted code is never run.</p>
      </aside>

      <main className="main" id="dashboard">
        <div className="topline">
          <div><h1>Audit your agent code</h1><p className="intro">Import a Python project to review code quality, security patterns, prompt risks, tool safety, and evaluation coverage.</p></div>
          <span className="badge">Python · static analysis</span>
        </div>

        {(error || notice) && <div className={`notice ${error ? "error" : ""}`} role={error ? "alert" : "status"}>{error || notice}</div>}

        <div className="sections">
          <section className="grid-two" aria-label="Import and scan overview">
            <div className="panel" id="import">
              <div className="panel-head"><div><h2>Import a project</h2><p className="subtle">Upload a ZIP or connect a public GitHub repository.</p></div><ArrowUpFromLine size={19} aria-hidden="true" /></div>
              <div className="import-tabs" role="tablist" aria-label="Import source">
                <button type="button" className="tab" role="tab" aria-selected={importMode === "zip"} onClick={() => setImportMode("zip")}>ZIP upload</button>
                <button type="button" className="tab" role="tab" aria-selected={importMode === "github"} onClick={() => setImportMode("github")}>GitHub URL</button>
              </div>
              <form onSubmit={importProject}>
                {importMode === "zip" ? <label className="field">Python project archive<input className="file-input" type="file" accept=".zip,application/zip" onChange={(event) => setFile(event.target.files?.[0] ?? null)} /></label> : <label className="field">Public repository URL<input className="input" type="url" placeholder="https://github.com/owner/repository" value={githubUrl} onChange={(event) => setGithubUrl(event.target.value)} /></label>}
                <button className="button" disabled={busy || loading} type="submit">{busy ? "Importing…" : "Import project"}</button>
              </form>
              <p className="footer-note">No API keys or running agent required. Project source is analyzed as data and never executed.</p>
            </div>

            <div className="panel">
              <div className="panel-head"><div><h2>Scan overview</h2><p className="subtle">Live totals from your saved scan history.</p></div><ShieldCheck size={19} aria-hidden="true" /></div>
              {loading ? <p className="empty">Loading project and scan data…</p> : <div className="list">
                <div className="list-row"><div><div className="row-title">Projects</div><div className="row-meta">Imported and available in this workspace</div></div><strong>{summary?.projects_total ?? "—"}</strong></div>
                <div className="list-row"><div><div className="row-title">Scans in progress</div><div className="row-meta">Queued or currently analyzing</div></div><strong>{summary?.scans_in_progress ?? "—"}</strong></div>
                <div className="list-row"><div><div className="row-title">Completed scans</div><div className="row-meta">Includes scans completed with warnings</div></div><strong>{summary?.scans_completed ?? "—"}</strong></div>
              </div>}
            </div>
          </section>

          <section className="panel" id="projects">
            <div className="panel-head"><div><h2>Projects</h2><p className="subtle">Select a project to inspect its source and start a scan.</p></div><FolderGit2 size={19} aria-hidden="true" /></div>
            {loading ? <p className="empty">Loading projects…</p> : projects.length === 0 ? <p className="empty">No projects yet. Import a ZIP or public GitHub repository to begin.</p> : <div className="list">
              {projects.map((project) => <div className="list-row" key={project.id}>
                <div><button className="link-button row-title" type="button" onClick={() => setSelectedProject(project)}>{project.name}</button><div className="row-meta">{project.source_type === "github" ? project.source_reference : "ZIP upload"} · Added {date(project.created_at)}{project.detected_frameworks.length ? ` · ${project.detected_frameworks.join(", ")}` : ""}</div></div>
                <div className="row-actions"><span className="badge">Python</span><button className="button small" type="button" disabled={busy || !project.source_available} onClick={() => void startScan(project)}>{project.source_available ? "Start scan" : "Re-import to scan"}</button></div>
              </div>)}
            </div>}
          </section>

          {selectedProject && <section className="panel" aria-labelledby="project-detail-title">
            <div className="panel-head"><div><h2 id="project-detail-title">{selectedProject.name}</h2><p className="subtle">Project details · {selectedProject.source_type === "github" ? selectedProject.source_reference : "ZIP upload"}</p></div><button className="button secondary small" type="button" onClick={() => setSelectedProject(null)}>Close</button></div>
            <div className="list-row"><div><div className="row-title">Source revision</div><div className="row-meta">{selectedProject.source_revision ?? "Uploaded archive"}</div></div><span className="badge">{selectedProject.source_available ? "Source available" : "Source removed after scan"}</span></div>
            {selectedProject.source_available && <button className="button" type="button" disabled={busy} onClick={() => void startScan(selectedProject)}>Start a new scan</button>}
          </section>}

          <section className="panel" id="history">
            <div className="panel-head"><div><h2>Scan history</h2><p className="subtle">Recent analysis runs and their current status.</p></div><Clock3 size={19} aria-hidden="true" /></div>
            {loading ? <p className="empty">Loading scan history…</p> : scans.length === 0 ? <p className="empty">Scans will appear here after you start one for an imported project.</p> : <div className="table-wrap"><table><thead><tr><th>Project</th><th>Status</th><th>Started</th><th>Result</th></tr></thead><tbody>
              {scans.map((scan) => <tr key={scan.id}><td>{projectNames.get(scan.project_id) ?? "Project"}</td><td><Status value={scan.status} /></td><td>{date(scan.started_at ?? scan.created_at)}</td><td><button type="button" className="link-button" onClick={() => void openScan(scan)}>View scan</button></td></tr>)}
            </tbody></table></div>}
          </section>

          {selectedScan && <section className="panel" aria-labelledby="scan-detail-title">
            <div className="panel-head"><div><h2 id="scan-detail-title">Scan details</h2><p className="subtle">{projectNames.get(selectedScan.project_id) ?? "Project"} · {date(selectedScan.created_at)}</p></div><div className="row-actions"><Status value={selectedScan.status} />{["completed", "completed_with_warnings"].includes(selectedScan.status) && <a className="button secondary small" href={`${API}/api/v1/scans/${selectedScan.id}/report.pdf`}><ArrowDownToLine size={15} /> PDF report</a>}</div></div>
            {selectedScan.error_summary && <div className="notice error">{selectedScan.error_summary}</div>}
            {selectedScan.warnings?.map((warning) => <div className="notice" key={warning}>{warning}</div>)}
            <CoverageDetails scan={selectedScan} />
            <div className="panel-head" style={{ marginTop: 24 }}><div><h3>Findings ({findings.length})</h3><p className="subtle">Each item is evidence of a pattern or review concern, not a runtime exploitability verdict.</p></div><ScanSearch size={18} aria-hidden="true" /></div>
            <div className="row-actions" style={{ justifyContent: "flex-start", marginBottom: 12 }}>
              <label className="field" style={{ minWidth: 190, margin: 0 }}>Category
                <select className="input" value={categoryFilter} onChange={(event) => setCategoryFilter(event.target.value)}>
                  <option value="">All categories</option>
                  <option value="code_quality">Code quality</option>
                  <option value="security">Security and privacy</option>
                  <option value="prompt_injection">Prompt injection</option>
                  <option value="agent_safety">Agent safety</option>
                  <option value="evaluation_testing">Reliability and evaluation</option>
                </select>
              </label>
              <label className="field" style={{ minWidth: 150, margin: 0 }}>Severity
                <select className="input" value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}>
                  <option value="">All severities</option>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="info">Info</option>
                </select>
              </label>
            </div>
            {findingsLoading ? <p className="empty">Loading findings…</p> : findings.length === 0 ? <p className="empty">{["queued", "running"].includes(selectedScan.status) ? "Findings will appear when analysis completes." : "No findings match these filters."}</p> : findings.map((finding) => <article className="finding" key={finding.id}>
              <div className="finding-title"><span className={`badge severity-${finding.severity}`}>{finding.severity}</span><strong>{finding.title}</strong><span className="badge">{finding.category.replaceAll("_", " ")}</span></div>
              <p>{finding.description}</p><div className="row-meta">{finding.file_path ?? "Project"}{finding.start_line ? `:${finding.start_line}` : ""} · {finding.classification.replaceAll("_", " ")} · {finding.confidence} confidence · {finding.source_tool}</div>
              {finding.evidence && <><p className="subtle">Evidence</p><code className="code">{finding.evidence}</code></>}
              <p><strong>Suggested remediation:</strong> {finding.remediation}</p>
            </article>)}
          </section>}
        </div>
        <p className="footer-note">Static analysis has limits. HalluciNot reports detected patterns, potential risks, missing checks, and manual-review recommendations; it does not prove runtime security or exploitability.</p>
      </main>
      <nav className="mobile-nav" aria-label="Main navigation"><a href="#dashboard">Dashboard</a><a href="#projects">Projects</a><a href="#history">Scan history</a></nav>
    </div>
  );
}
