# Changelog

## HalluciNot finalization — 2026-12-11

- Added safe, metadata-only diagnostics for Supervisor, specialist, and synthesis failures.
- Reduced provider demand by running each specialist’s dedicated finding retrieval tool before one explanation call; removed model-selected tool loops.
- Configured one bounded OpenAI SDK retry per request to honor supported Retry-After responses without unbounded retrying.
- Added regression coverage for provider rate limits, malformed output, specialist failures, empty findings, and retry configuration.
- Consolidated current project documentation and corrected the system diagrams to match implemented workflows.
- Updated theme rendering and HalluciNot favicon during prior interface finalization.
- Public deployment remains blocked until access control and persistent production storage are established.
