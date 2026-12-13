import Image from "next/image";
import Link from "next/link";
import {
  ArrowDown,
  ArrowRight,
  Bot,
  Braces,
  Check,
  FileSearch2,
  LockKeyhole,
  Network,
  ScanSearch,
  ShieldCheck,
  Sparkles,
} from "lucide-react";

const features = [
  {
    icon: ShieldCheck,
    title: "Security analysis",
    description:
      "Surface risky APIs, exposed credentials, unsafe data handling, and dependency concerns in Python code.",
  },
  {
    icon: Bot,
    title: "AI agent safety",
    description:
      "Review prompt boundaries, tool permissions, memory practices, and other agent-specific risk patterns.",
  },
  {
    icon: Braces,
    title: "Code quality & evaluation",
    description:
      "Find maintainability and reliability issues, and see where testing or evaluation checks may be missing.",
  },
  {
    icon: Network,
    title: "LangGraph orchestration",
    description:
      "A Supervisor routes relevant findings to focused specialists and combines their evidence-linked analysis.",
  },
  {
    icon: FileSearch2,
    title: "Evidence-linked findings",
    description:
      "Review saved scanner output, source locations, and clear explanations without treating a pattern as proof of exploitability.",
  },
  {
    icon: ArrowDown,
    title: "Downloadable reports",
    description:
      "Share a readable PDF report with findings, analysis coverage, and the limits of static review.",
  },
];

const steps = [
  ["01", "Bring a Python project", "Upload a ZIP archive or connect a public GitHub repository."],
  ["02", "Run static analysis", "HalluciNot inspects source as data. Submitted project code is never run."],
  ["03", "Route relevant findings", "The Supervisor selects specialists based on the findings the analyzer saved."],
  ["04", "Understand what matters", "Read evidence-linked explanations, practical impact, and suggested next steps."],
  ["05", "Keep or share the report", "Return to your scan history or download a PDF of the complete findings."],
];

function Brand() {
  return (
    <Link className="landing-brand" href="/" aria-label="HalluciNot home">
      <Image
        src="/hallucinot-logo.svg"
        alt="HalluciNot"
        width={173}
        height={32}
        priority
        className="landing-brand-image"
      />
      <span className="landing-brand-mark" aria-hidden="true">/</span>
    </Link>
  );
}

function AnalysisPreview() {
  return (
    <div className="analysis-preview" aria-label="Illustration of the HalluciNot analysis workflow">
      <div className="preview-topbar">
        <span className="preview-dots" aria-hidden="true"><i /><i /><i /></span>
        <span>HALLUCINOT / REVIEW FLOW</span>
        <span className="preview-label">ILLUSTRATION</span>
      </div>
      <div className="preview-body">
        <div className="preview-source">
          <div className="preview-panel-label"><span className="preview-icon"><Braces size={13} /></span> PYTHON SOURCE</div>
          <div className="code-lines" aria-hidden="true">
            <span><b>01</b><i className="code-key">from</i> agent.tools <i className="code-key">import</i> run</span>
            <span><b>02</b></span>
            <span><b>03</b><i className="code-key">def</i> <i className="code-fn">handle_request</i>(text):</span>
            <span className="code-highlight"><b>04</b>  <i className="code-key">return</i> run(text)</span>
            <span><b>05</b></span>
            <span><b>06</b><i className="code-comment"># inspected as data, never executed</i></span>
          </div>
          <div className="preview-source-note"><LockKeyhole size={12} /> Source stays untrusted input</div>
        </div>

        <div className="preview-flow">
          <div className="preview-scan-node"><ScanSearch size={15} /><span>Deterministic Python analysis</span><Check size={14} /></div>
          <div className="preview-connector" aria-hidden="true" />
          <div className="preview-supervisor"><Network size={15} /><span><strong>Supervisor</strong><small>Routes saved findings</small></span><span className="preview-live-dot" /></div>
          <div className="preview-branches" aria-hidden="true"><i /><i /><i /></div>
          <div className="preview-agents">
            <div><ShieldCheck size={14} /><span>Security Analysis</span></div>
            <div><Bot size={14} /><span>AI Agent Risk</span></div>
            <div><Braces size={14} /><span>Quality Evaluation</span></div>
          </div>
          <div className="preview-connector" aria-hidden="true" />
          <div className="preview-result"><Sparkles size={14} /><span>Evidence-based review</span><ArrowRight size={14} /></div>
        </div>
      </div>
      <div className="preview-foot"><span>Static findings remain authoritative.</span><span>Illustrative workflow · no live scan data</span></div>
    </div>
  );
}

export default function Home() {
  return (
    <main className="landing">
      <header className="landing-header">
        <div className="landing-container landing-nav-row">
          <Brand />
          <nav className="landing-nav" aria-label="Main navigation">
            <a href="#features">Features</a>
            <a href="#how-it-works">How it works</a>
            <a href="#about">About</a>
          </nav>
          <div className="landing-nav-actions">
            <Link className="landing-signin" href="/login">Sign in</Link>
            <Link className="landing-button landing-button-small" href="/signup">Get started <ArrowRight size={15} /></Link>
          </div>
        </div>
      </header>

      <section className="landing-hero" aria-labelledby="hero-title">
        <div className="landing-container hero-grid">
          <div className="hero-copy">
            <p className="eyebrow"><span className="eyebrow-mark" /> PYTHON AI AGENT SECURITY REVIEW</p>
            <h1 id="hero-title">Don’t trust the output.<br /><span>Test the code.</span></h1>
            <p className="hero-lede">
              Find hidden security weaknesses, AI agent risks, and code quality issues in your Python projects.
            </p>
            <div className="hero-actions">
              <Link className="landing-button" href="/signup">Get started <ArrowRight size={16} /></Link>
              <a className="landing-button-quiet" href="#features">Explore the platform <ArrowDown size={15} /></a>
            </div>
            <div className="hero-assurances" aria-label="Product safeguards">
              <span><Check size={14} /> Static analysis</span>
              <span><Check size={14} /> Evidence grounded</span>
              <span><LockKeyhole size={13} /> Source is not executed</span>
            </div>
          </div>
          <div className="hero-visual"><AnalysisPreview /></div>
        </div>
        <div className="hero-grid-glow" aria-hidden="true" />
      </section>

      <section className="landing-intro" id="about" aria-labelledby="problem-title">
        <div className="landing-container intro-grid">
          <p className="eyebrow">THE PROBLEM</p>
          <div>
            <h2 id="problem-title">AI agents can act on code.<br /><span>Review what gives them that power.</span></h2>
            <p>
              Agent projects combine ordinary Python risks with prompts, tools, memory, and model-driven decisions. HalluciNot pairs deterministic static checks with focused specialist explanations, so teams can inspect the code patterns and safeguards behind an agent before relying on it.
            </p>
            <p className="intro-caveat"><ShieldCheck size={16} /> Findings are detected patterns and review concerns—not proof that a project is exploitable or completely secure.</p>
          </div>
        </div>
      </section>

      <section className="landing-features landing-section" id="features" aria-labelledby="features-title">
        <div className="landing-container">
          <div className="section-heading-landing">
            <p className="eyebrow">ONE REVIEW, DISTINCT PERSPECTIVES</p>
            <h2 id="features-title">See the risks around your agent.</h2>
            <p>Start with reproducible analyzer findings. Then get focused explanations tied to the evidence that was actually found.</p>
          </div>
          <div className="feature-grid">
            {features.map(({ icon: Icon, title, description }, index) => (
              <article className="feature-item" key={title}>
                <span className="feature-index">0{index + 1}</span>
                <span className="feature-icon"><Icon size={19} strokeWidth={1.7} /></span>
                <h3>{title}</h3>
                <p>{description}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      <section className="landing-process landing-section" id="how-it-works" aria-labelledby="process-title">
        <div className="landing-container process-grid">
          <div className="process-intro">
            <p className="eyebrow">A CLEAR PATH FROM CODE TO CONTEXT</p>
            <h2 id="process-title">From project to practical next steps.</h2>
            <p>Your source is inspected as data. The analyzer creates the findings; AI specialists help explain and prioritize that evidence.</p>
            <Link className="text-link" href="/signup">Start a review <ArrowRight size={15} /></Link>
          </div>
          <ol className="process-list">
            {steps.map(([number, title, description]) => (
              <li key={number}>
                <span className="process-number">{number}</span>
                <div><h3>{title}</h3><p>{description}</p></div>
                {number === "05" && <Check className="process-check" size={17} aria-hidden="true" />}
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="landing-architecture landing-section" aria-labelledby="architecture-title">
        <div className="landing-container architecture-grid">
          <div className="architecture-copy">
            <p className="eyebrow">LANGGRAPH SUPERVISOR · THREE SPECIALISTS</p>
            <h2 id="architecture-title">One coordinator.<br /><span>Focused reviewers.</span></h2>
            <p>The Supervisor routes a scan’s saved findings to the specialists whose areas match. Each specialist uses role-specific retrieval tools. The Supervisor combines validated analysis when it can; failed or skipped work stays clearly marked incomplete.</p>
            <p className="architecture-note"><span className="note-line" /> The deterministic analyzer remains the source of truth.</p>
          </div>
          <div className="architecture-diagram" aria-label="LangGraph Supervisor routes evidence to three specialist agents">
            <div className="architecture-input"><ScanSearch size={16} /><span>Python static analyzer</span><small>Saved findings</small></div>
            <div className="architecture-stem" aria-hidden="true" />
            <div className="architecture-supervisor"><Network size={17} /><span>Supervisor</span><small>Conditional routing</small></div>
            <div className="architecture-branches" aria-hidden="true"><i /><i /><i /></div>
            <div className="architecture-specialists">
              <div><ShieldCheck size={16} /><span>Security Analysis</span><small>Python security & dependencies</small></div>
              <div><Bot size={16} /><span>AI Agent Risk</span><small>Agent safety & privacy</small></div>
              <div><Braces size={16} /><span>Quality Evaluation</span><small>Reliability & testing</small></div>
            </div>
            <div className="architecture-stem architecture-stem-short" aria-hidden="true" />
            <div className="architecture-output"><Sparkles size={15} /><span>Validated explanations & partial status</span></div>
          </div>
        </div>
      </section>

      <section className="landing-cta" aria-labelledby="cta-title">
        <div className="landing-container cta-inner">
          <div><p className="eyebrow">MAKE YOUR NEXT REVIEW EVIDENCE-LED</p><h2 id="cta-title">Build with more context.<br /><span>Ship with fewer blind spots.</span></h2></div>
          <Link className="landing-button" href="/signup">Analyze your first project <ArrowRight size={16} /></Link>
        </div>
      </section>

      <footer className="landing-footer">
        <div className="landing-container footer-main">
          <div className="footer-brand-block"><Brand /><p>Static security and quality review for Python AI agent projects.</p></div>
          <nav className="footer-links" aria-label="Footer navigation">
            <a href="#features">Features</a>
            <a href="#how-it-works">How it works</a>
            <a href="#about">About</a>
            <Link href="/login">Sign in</Link>
            <Link href="/signup">Create account</Link>
            <Link href="/dashboard">Dashboard</Link>
          </nav>
        </div>
        <div className="landing-container footer-bottom"><span>HalluciNot</span><span>Static analysis can identify patterns; it cannot prove a project secure.</span></div>
      </footer>
    </main>
  );
}
