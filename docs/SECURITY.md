# Security and Import Requirements

**Implementation status:** ZIP/GitHub intake controls, redaction, bounded analyzer subprocesses, sanitized API errors, and PDF escaping are implemented and covered by unit tests. A live service audit and end-to-end database test remain pending. This local academic MVP has no authentication; do not expose it to an untrusted network.

## Threat model

ZIP/GitHub contents, paths, source comments, manifests, analyzer output, and findings are untrusted. Relevant risks include archive traversal/bombs, SSRF, resource exhaustion, analyzer misuse, code execution, secret disclosure, and HTML/PDF injection.

## ZIP intake

The API caps the request body. Archive validation checks compressed/expanded size, file count, per-file size, suspicious compression ratios, duplicate paths, encryption/compression types, absolute/traversing/non-portable paths, and symlink/special file types before bounded extraction. Files are written under a random temporary staging directory and atomically moved to an ID-derived storage directory. VCS, virtualenv, cache, build and package directories are skipped. Source is removed after a successful scan; project metadata/findings remain until the project is deleted. Failed scans leave source available for retry. Do not delete Docker/Postgres data during cleanup.

## Public GitHub import

Accept only canonical public `https://github.com/{owner}/{repo}` URLs without credentials, ports, query or fragment. Resolve repository metadata through HTTPS; accept only `api.github.com` and `codeload.github.com`; check DNS answers are globally routable before requests and redirects; disable inherited proxy configuration; cap response bytes and request timeouts; pin the downloaded archive to a resolved commit SHA. No shell `git clone`, private token, or project execution is used.

DNS checks reduce SSRF risk but are not a substitute for network-layer egress controls and may have DNS-rebinding/TOCTOU limitations. Use only on a trusted local demo host until stronger isolation is available.

## Analyzer boundary

Never import, run, test, install, build, or execute submitted source. Copy only bounded Python files to a temporary mirror for analyzers. Run installed binaries with fixed arguments, no shell, minimal environment, temporary home, output caps and timeouts. pip-audit uses exact public pins and the advisory service; no dependency installation or project resolution. Tool output is parsed and redacted before persistence. Semgrep uses only the bundled rules file; no project-supplied config/plugins.

The analyzers are subprocesses, not a hardened container sandbox. A malicious analyzer input could still exploit a parser/tool vulnerability. Keep tool versions current and run local-only until stronger OS/process isolation is added.

## Data and presentation

Credential-like literal values are excluded from custom-rule evidence; common token formats are redacted from analyzer evidence/descriptions. Findings use relative paths and bounded excerpts. PDFs escape text before ReportLab paragraph rendering and cap evidence/description sizes. Frontend renders data as React text, not HTML. Project source is temporary; only project metadata, scan data and findings persist. Deleting a project cascades scans/findings.

Never log secrets, raw archives, environment variables, or full analyzer output. `.env` is local-only and must not be read, staged, or committed during repository work. The example config contains placeholders only.

## Claims and deployment

Static analysis is incomplete and can miss context, produce false positives, or fail to detect vulnerabilities. It cannot prove runtime security or exploitability. The current MVP has no user authentication, multi-tenant boundary, worker isolation, or production-grade job durability. Keep it on localhost for academic demonstrations and never treat an empty report as certification.
