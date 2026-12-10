# Security and Import Requirements

**Status:** Required design constraints for implementation; not yet implemented or independently validated.

## Threat model

ZIP contents, GitHub repository files, filenames, source comments, dependency manifests, and analyzer output are untrusted. Risks include archive traversal/bombs, SSRF, malicious files/config, resource exhaustion, HTML/PDF injection, secret disclosure, and accidental code execution.

## ZIP intake

- Cap HTTP request/body size, compressed and expanded bytes, file count, path length, nesting depth, and per-file size; reject encrypted archives and unsupported compression.
- Inspect entries before extraction. Reject absolute paths, drive/UNC paths, `..` traversal, symlinks, hardlinks, devices and other special files. Resolve each destination and verify it stays beneath a fresh per-import temporary root.
- Reject duplicate/conflicting normalized paths. Stream with byte quotas; do not trust declared ZIP sizes or compression ratios.
- Ignore VCS, virtualenv, caches, build outputs and binary files; bound content read for analysis.
- Use random isolated staging directories, restrictive permissions, cleanup on every failure and after analysis. Do not expose host paths.

## Public GitHub import

- Accept canonical public `https://github.com/{owner}/{repo}` URLs only; reject credentials, alternate schemes/ports, query/fragment, local/IP hosts, private/internal repos and arbitrary archive URLs.
- Resolve repository metadata/archive through a constrained HTTPS client; validate redirects remain on explicitly allowlisted GitHub hosts, revalidate resolved addresses against private/link-local/loopback/reserved ranges, and cap redirects/time/download size/time.
- No private tokens, SSH URLs or user credentials. Record resolved commit SHA for reproducibility. Do not use shell `git clone`.

## Analyzer isolation

Never import, run, test, install, build, or execute submitted source. Analyzer commands use trusted installed binaries and HalluciNot-owned configuration, argument arrays, fixed working directory, bounded time/output/resources, minimal environment, no inherited secrets, and no network where practical. Treat filename and tool output as untrusted. In-process static parsing may still have parser/resource risks, so cap inputs and isolate where practical.

## Data and presentation

Retain project metadata and findings only as long as useful; delete staged source after scan by default. Define project deletion/cascade behavior. Do not log raw source, secrets, environment values, or full analyzer output. Redact likely secrets in evidence. Escape HTML and PDF text and cap excerpts. Avoid loading untrusted Markdown/HTML. Do not include source code broadly in reports.

## Claims

Explain that static analysis is incomplete, may produce false positives/negatives, and cannot establish runtime security or actual exploitability. Distinguish detected patterns, potential risks, missing checks and manual-review recommendations. Do not turn missing analyzer capability into a clean bill of health.
