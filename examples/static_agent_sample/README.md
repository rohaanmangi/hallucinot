# Static analysis sample

This tiny Python project is intentionally written to trigger a few HalluciNot findings: prompt construction from input, dynamic evaluation, shared module-level memory, a broad shell-enabled tool, and an unbounded-looking agent loop. The file is a source-analysis fixture only. **Do not execute or import it.** HalluciNot should inspect it as text and report each item as a pattern or potential risk, not proof of exploitability.
