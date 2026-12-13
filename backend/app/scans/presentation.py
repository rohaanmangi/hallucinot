from app.db.models.finding import Finding

CATEGORY_NAMES = {
    "security": "Security risk",
    "prompt_injection": "AI agent safety",
    "agent_safety": "AI agent safety",
    "code_quality": "Code quality",
    "evaluation_testing": "Reliability and testing",
}

WHY_COPY = {
    "security": (
        "This could affect how the project protects code or data. The real impact depends on "
        "how the code is used; the scan does not prove exploitability."
    ),
    "prompt_injection": (
        "This may affect how an agent handles untrusted instructions. Static analysis cannot "
        "confirm how a live model would respond."
    ),
    "agent_safety": (
        "This may affect what an agent can do with its tools or data. It is a review concern, "
        "not proof of a runtime attack."
    ),
    "code_quality": (
        "This can make code harder to maintain or understand. It is not necessarily a "
        "security issue."
    ),
    "evaluation_testing": (
        "This may make failures harder to detect. The scan cannot prove that no other tests exist."
    ),
}

RULE_COPY: dict[str, tuple[str, str]] = {
    "python.dynamic-eval": (
        "Text is being treated as executable instructions",
        "Avoid evaluating dynamically supplied text. Use explicitly defined functions and "
        "validate input.",
    ),
    "python.dynamic-exec": (
        "Text is being run as Python code",
        "Avoid executing dynamically supplied code. Use explicitly defined functions and "
        "validate input.",
    ),
    "python.subprocess-shell-true": (
        "A command is passed through the system shell",
        "Use a fixed executable with separate arguments and avoid shell interpretation of "
        "user input.",
    ),
    "python.hardcoded-credential": (
        "A credential appears directly in the source code",
        "Remove the value from source and load credentials from a protected environment or "
        "secret store.",
    ),
    "security.potential-ssrf": (
        "A web request may use an untrusted address",
        "Allow only expected destinations and validate resolved addresses before making the "
        "request.",
    ),
    "security.input-derived-path": (
        "A file location may be influenced by outside input",
        "Resolve the path under an approved directory and reject paths that escape it.",
    ),
    "privacy.sensitive-value-logged": (
        "Sensitive information may appear in application logs",
        "Remove sensitive values from log messages and record only what is needed for diagnosis.",
    ),
    "agent.sensitive-tool-review": (
        "A sensitive agent action may need an approval check",
        "Review the tool and add authorization or human approval before sensitive actions if it "
        "is not enforced elsewhere.",
    ),
    "E501": (
        "Some lines are longer than the project’s preferred length",
        "Split long statements or move part of the work into a clearly named helper.",
    ),
    "I001": (
        "Imports are not arranged consistently",
        "Reorder and group imports using the project’s style rules.",
    ),
    "F401": (
        "Imported code is not being used",
        "Remove the import if it is no longer needed, or use it where intended.",
    ),
}


def finding_presentation(finding: Finding) -> dict[str, str]:
    known = RULE_COPY.get(finding.rule_id)
    category = CATEGORY_NAMES.get(finding.category, "Project")
    if known:
        title, action = known
    else:
        title = (
            "A code improvement was identified"
            if finding.category == "code_quality"
            else "A safeguard may be missing"
            if finding.classification == "missing_check"
            else f"A {category.lower()} concern needs review"
        )
        action = finding.remediation
    return {
        "title": title,
        "what": finding.description,
        "why": WHY_COPY.get(
            finding.category,
            "Review this result in the context of how the project is used. Static analysis "
            "cannot confirm runtime impact.",
        ),
        "action": action,
    }
