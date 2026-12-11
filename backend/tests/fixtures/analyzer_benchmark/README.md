# Static analyzer benchmark corpus

These fixtures are inert source text. Tests pass the directory to HalluciNot's normal
`analyze_project` pipeline; they never import, execute, install, or build fixture code.

`vulnerable.py` contains patterns for which the current analyzer has explicit rules.
`safe.py` pairs those with safer syntax and benign methods. `review_gaps.py` records
representative cases that static patterns cannot reliably prove (approval boundaries,
session isolation, external-tool exfiltration, and prompt role separation); these are
reported as unmeasured rather than counted as false negatives.

The corpus measures rule behavior on these examples only. It is not a general precision,
recall, exploitability, or security guarantee.
