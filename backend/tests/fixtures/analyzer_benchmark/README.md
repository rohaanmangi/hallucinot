# Static analyzer benchmark corpus

These fixtures are inert source text. Tests pass the directory to HalluciNot's normal
`analyze_project` pipeline; they never import, execute, install, or build fixture code.

`vulnerable.py` contains patterns for which the current analyzer has explicit rules.
`safe.py` pairs those with safer syntax and benign methods. `review_gaps.py` records
representative cases that static patterns cannot reliably prove (approval boundaries,
session isolation, external-tool exfiltration, and prompt role separation); these are
reported as unmeasured rather than counted as false negatives.

The full-pipeline benchmark checks 16 expected rule/location/classification/severity outcomes
and eight explicit positive/negative rule pairs. Its current measured pair results are 8 true
positives, 0 false positives, 0 false negatives, and 8 true negatives. The other expected
findings are smoke checks, not a representative sample. The suite also checks deterministic
output, evidence/remediation presence, source locations, and that the measured rules produce no
unlisted locations in this fixture.

The corpus measures these examples only. It is not a general precision, recall, exploitability,
or security guarantee. External-tool versions and advisory data can affect findings outside the
explicitly measured rules. LLM reviewer tests use mocked model outputs; live provider behavior is
not part of the deterministic benchmark. PostgreSQL restart persistence is an opt-in integration
test requiring a separately configured disposable database.
