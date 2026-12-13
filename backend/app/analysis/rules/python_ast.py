import ast
import hashlib
import re
from pathlib import Path

from app.analysis.contracts import FindingDraft
from app.analysis.redaction import redact_sensitive_text

SECRET_NAME = re.compile(r"(?i)(api[_-]?key|secret|password|token|credential)")
PLACEHOLDER = re.compile(r"(?i)(example|sample|placeholder|your[_ -]|changeme|dummy|test[_ -])")
TAINTED_NAME = re.compile(r"(?i)(user|input|query|message|content|retriev|tool[_-]?result|context)")
PROMPT_NAME = re.compile(r"(?i)(prompt|system|instruction|template)")
TOOL_DECORATORS = {"tool", "function_tool", "register_tool", "ai_tool"}
NETWORK_CALLS = {"get", "post", "put", "patch", "delete", "request", "urlopen"}
MEMORY_NAMES = re.compile(r"(?i)(memory|chat_history|conversation_history|session_state)")
SENSITIVE_ACTION = re.compile(r"(?i)(delete|write|shell|command|send|transfer|admin|execute)")
AUTHORIZATION_NAMES = re.compile(r"(?i)(authoriz|permission|confirm|approv|allowlist|allow_list)")


def _call_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _name(node: ast.expr) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _targets(node: ast.expr) -> list[str]:
    if isinstance(node, (ast.Tuple, ast.List)):
        return [name for item in node.elts for name in _targets(item)]
    name = _name(node)
    return [name] if name else []


def _mentions_tainted(node: ast.AST) -> bool:
    return any(
        isinstance(child, ast.Name) and TAINTED_NAME.search(child.id) for child in ast.walk(node)
    )


def _sanitize_evidence(value: str) -> str:
    sanitized = redact_sensitive_text(value)
    sanitized = "".join(char for char in sanitized if char.isprintable() or char in "\t")
    return sanitized[:800]


class _RuleVisitor(ast.NodeVisitor):
    def __init__(self, source: str, relative_path: str) -> None:
        self.source = source
        self.evidence_lines = redact_sensitive_text(source).splitlines()
        self.relative_path = relative_path
        self.findings: list[FindingDraft] = []
        self.tool_depth = 0
        self.function_depth = 0

    def _add(
        self,
        rule_id: str,
        title: str,
        category: str,
        severity: str,
        classification: str,
        node: ast.AST,
        description: str,
        remediation: str,
        confidence: str = "medium",
        evidence: str | None = None,
    ) -> None:
        line = getattr(node, "lineno", None)
        if evidence is None and line:
            evidence = self.evidence_lines[line - 1] if line <= len(self.evidence_lines) else None
        self.findings.append(
            FindingDraft(
                category=category,
                rule_id=rule_id,
                title=title,
                severity=severity,
                confidence=confidence,
                classification=classification,
                description=description,
                remediation=remediation,
                file_path=self.relative_path,
                start_line=line,
                end_line=getattr(node, "end_lineno", line),
                evidence=_sanitize_evidence(evidence) if evidence else None,
            )
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        is_tool = any(
            (
                decorator.id in TOOL_DECORATORS
                if isinstance(decorator, ast.Name)
                else _call_name(
                    decorator.func if isinstance(decorator, ast.Call) else decorator
                ).split(".")[-1]
                in TOOL_DECORATORS
            )
            for decorator in node.decorator_list
        )
        positional = [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]
        if is_tool:
            missing_types = [
                arg.arg for arg in positional if arg.arg != "self" and arg.annotation is None
            ]
            if missing_types:
                self._add(
                    "agent.tool-untyped-arguments",
                    "Tool arguments lack type declarations",
                    "agent_safety",
                    "low",
                    "missing_check",
                    node,
                    "A registered tool has parameters without type declarations, which can make "
                    "input validation and tool contracts harder to review.",
                    "Add explicit types and validate bounds and allowed values before "
                    "performing side effects.",
                )
            self.tool_depth += 1
            if SENSITIVE_ACTION.search(node.name) and not any(
                isinstance(child, ast.Name) and AUTHORIZATION_NAMES.search(child.id)
                for child in ast.walk(node)
            ):
                self._add(
                    "agent.sensitive-tool-review",
                    "Sensitive tool action needs an authorization review",
                    "agent_safety",
                    "medium",
                    "manual_review",
                    node,
                    "A registered tool name suggests a sensitive side effect, but the function "
                    "body contains no obvious authorization or approval check by name.",
                    "Confirm that the caller is authorized, the action is narrowly scoped, and "
                    "human confirmation is required where appropriate.",
                    confidence="low",
                    evidence=f"registered tool: {node.name}",
                )
        for decorator in node.decorator_list:
            decorator_name = _call_name(
                decorator.func if isinstance(decorator, ast.Call) else decorator
            )
            if decorator_name.split(".")[-1] not in {"retry", "on_exception", "on_predicate"}:
                continue
            configured_bounds = {
                keyword.arg
                for keyword in (decorator.keywords if isinstance(decorator, ast.Call) else [])
                if keyword.arg in {"max_attempts", "max_tries", "max_retries", "max_time", "stop"}
            }
            if not configured_bounds:
                self._add(
                    "reliability.retry-bound-missing",
                    "Retry policy has no visible attempt or time limit",
                    "evaluation_testing",
                    "low",
                    "missing_check",
                    decorator,
                    "A retry decorator is present without a recognizable maximum attempt or "
                    "time-bound option.",
                    "Set a finite retry count or deadline and handle exhaustion explicitly.",
                    confidence="low",
                )
        self.function_depth += 1
        if any(
            isinstance(child, ast.While)
            and isinstance(child.test, ast.Constant)
            and child.test.value is True
            for child in ast.walk(node)
        ) and re.search(r"(?i)(agent|loop|retry|run)", node.name):
            self._add(
                "agent.unbounded-loop-review",
                "Agent or retry loop has no visible bound",
                "agent_safety",
                "medium",
                "manual_review",
                node,
                "A function with an agent, run, loop, or retry name contains while True. A "
                "static check cannot determine whether a break or external limit guarantees exit.",
                "Add a maximum iteration count, deadline, cancellation path, and clear handling "
                "for exhausted limits.",
                confidence="low",
            )
        self.generic_visit(node)
        self.function_depth -= 1
        if is_tool:
            self.tool_depth -= 1

    def visit_Call(self, node: ast.Call) -> None:
        called = _call_name(node.func)
        short_name = called.split(".")[-1]
        dynamic_name = None
        if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
            dynamic_name = node.func.id
        elif (
            isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "builtins"
            and node.func.attr in {"eval", "exec"}
        ):
            dynamic_name = node.func.attr
        if dynamic_name:
            self._add(
                f"python.dynamic-{dynamic_name}",
                "Dynamic code evaluation pattern",
                "security",
                "high",
                "detected_pattern",
                node,
                f"The source calls {dynamic_name}(), which evaluates a string as Python code. "
                "Static analysis cannot determine whether the input is attacker-controlled.",
                "Replace dynamic evaluation with explicit data parsing or tightly constrained "
                "operations; validate all inputs.",
                confidence="high",
            )
            if self.tool_depth:
                self._add(
                    "agent.tool-dynamic-execution",
                    "Agent tool can evaluate Python code",
                    "agent_safety",
                    "high",
                    "potential_risk",
                    node,
                    "A registered tool contains dynamic code evaluation, giving the tool a "
                    "potentially powerful execution capability.",
                    "Remove dynamic execution from tools or constrain it in a separate sandbox "
                    "with explicit permissions.",
                    confidence="high",
                )
        if called.startswith("subprocess.") and any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        ):
            self._add(
                "python.subprocess-shell-true",
                "Subprocess uses shell parsing",
                "security",
                "high",
                "potential_risk",
                node,
                "A subprocess call enables shell parsing. Risk depends on how command arguments "
                "are built.",
                "Pass an argument list with shell=False and validate each value.",
            )
        if called in {"os.system", "os.popen"}:
            self._add(
                "python.os-shell-command",
                "Shell command execution pattern",
                "security",
                "high",
                "potential_risk",
                node,
                "The source invokes an operating-system shell command. Static analysis cannot "
                "establish whether the command is safely constrained.",
                "Prefer a fixed executable and argument list with subprocess.run(shell=False).",
            )
            if self.tool_depth:
                self._add(
                    "agent.tool-shell-command",
                    "Agent tool can execute shell commands",
                    "agent_safety",
                    "high",
                    "potential_risk",
                    node,
                    "A registered tool can invoke an operating-system shell.",
                    "Remove shell access from the tool or apply a narrow allowlist and an "
                    "external sandbox.",
                )
        if short_name in {"execute", "executemany"} and node.args:
            query = node.args[0]
            dynamic_query = (
                isinstance(query, ast.JoinedStr)
                or isinstance(query, ast.BinOp)
                or (
                    isinstance(query, ast.Call)
                    and isinstance(query.func, ast.Attribute)
                    and query.func.attr == "format"
                )
            )
            if dynamic_query and _mentions_tainted(query):
                self._add(
                    "python.sql-dynamic-query",
                    "SQL query is built from a potentially untrusted value",
                    "security",
                    "high",
                    "potential_risk",
                    node,
                    "A query passed to an execute-style method is dynamically composed with a "
                    "variable whose name suggests user or request data.",
                    "Use parameterized queries and keep SQL structure separate from user values.",
                    confidence="medium",
                )
        if short_name in NETWORK_CALLS and (
            called.startswith(("requests.", "httpx.", "urllib.")) or called in {"requests", "httpx"}
        ):
            if not any(keyword.arg == "timeout" for keyword in node.keywords):
                self._add(
                    "reliability.network-timeout-missing",
                    "Network request has no explicit timeout",
                    "evaluation_testing",
                    "low",
                    "missing_check",
                    node,
                    "This network call does not specify a timeout, so a slow peer may hold the "
                    "calling task longer than expected.",
                    "Set a finite connect/read timeout and handle timeout errors explicitly.",
                )
            if node.args and _mentions_tainted(node.args[0]):
                self._add(
                    "security.potential-ssrf",
                    "Network destination may be influenced by input",
                    "security",
                    "medium",
                    "potential_risk",
                    node,
                    "A network request receives a variable whose name suggests user or retrieved "
                    "data. Destination validation is context-dependent.",
                    "Allowlist trusted hosts, reject private and local addresses after DNS "
                    "resolution, and validate redirects.",
                    confidence="low",
                )
        if short_name in {"open", "Path"} and node.args and _mentions_tainted(node.args[0]):
            self._add(
                "security.input-derived-path",
                "Filesystem path may be influenced by input",
                "security",
                "medium",
                "potential_risk",
                node,
                "A path argument includes a variable whose name suggests user or request data. "
                "The allowed root cannot be inferred from this call alone.",
                "Resolve the path and confirm it remains inside an explicitly allowed directory.",
                confidence="low",
            )
        if short_name in {"info", "warning", "error", "debug", "exception", "print"} and any(
            isinstance(child, ast.Name) and SECRET_NAME.search(child.id)
            for arg in node.args
            for child in ast.walk(arg)
        ):
            self._add(
                "privacy.sensitive-value-logged",
                "Credential-like value may be written to logs",
                "security",
                "medium",
                "potential_risk",
                node,
                "A logging or print call references a variable with a credential-like name. "
                "The check cannot determine whether the value is masked.",
                "Remove secrets from log messages and apply redaction at the logging boundary.",
                confidence="low",
                evidence="logging call references a credential-like variable",
            )
        if called.startswith("pickle.") and short_name in {"load", "loads"}:
            self._add(
                "python.unsafe-pickle-load",
                "Pickle deserialization pattern",
                "security",
                "high",
                "potential_risk",
                node,
                "Pickle loading can execute behavior encoded in data; safety depends on the "
                "source of the serialized bytes.",
                "Avoid loading untrusted pickle data; use a non-executable serialization format.",
            )
        if called in {"yaml.load", "ruamel.yaml.load"} and not any(
            keyword.arg in {"Loader", "loader"} and "safe" in _call_name(keyword.value).casefold()
            for keyword in node.keywords
        ):
            self._add(
                "python.unsafe-yaml-load",
                "YAML load may construct unsafe objects",
                "security",
                "high",
                "potential_risk",
                node,
                "This YAML loader call does not visibly select a safe loader.",
                "Use yaml.safe_load or SafeLoader and validate the resulting data structure.",
            )
        if any(
            keyword.arg in {"allow_dangerous_requests", "allow_dangerous_tools"}
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        ):
            self._add(
                "agent.dangerous-tools-enabled",
                "Dangerous tool mode is enabled",
                "agent_safety",
                "high",
                "detected_pattern",
                node,
                "A constructor or call explicitly enables a dangerous-tools option.",
                "Disable broad dangerous-tool modes and grant each tool only the permissions "
                "it needs.",
                confidence="high",
            )
        if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            receiver = _name(node.func.value) or ""
            if PROMPT_NAME.search(receiver) and any(_mentions_tainted(arg) for arg in node.args):
                self._prompt_risk(node, receiver)
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            for name in _targets(target):
                if (
                    self.function_depth == 0
                    and MEMORY_NAMES.search(name)
                    and isinstance(node.value, (ast.Call, ast.Dict, ast.List))
                ):
                    self._add(
                        "privacy.shared-agent-memory-review",
                        "Module-level memory may be shared between sessions",
                        "agent_safety",
                        "medium",
                        "manual_review",
                        node,
                        "A memory-like object is created at module scope. If it holds user "
                        "conversation data, a shared process-level instance may mix sessions.",
                        "Confirm memory is isolated by user/session and sensitive data has a "
                        "clear retention and deletion policy.",
                        confidence="low",
                        evidence=f"module-level state: {name}",
                    )
                if SECRET_NAME.search(name) and isinstance(node.value, ast.Constant):
                    value = node.value.value
                    if (
                        isinstance(value, str)
                        and len(value) >= 12
                        and not PLACEHOLDER.search(value)
                    ):
                        self._add(
                            "python.hardcoded-credential",
                            "Credential-like literal assigned in source",
                            "security",
                            "high",
                            "potential_risk",
                            node,
                            "A string literal is assigned to a credential-like variable. The "
                            "value is omitted from evidence and reports.",
                            "Move secrets to a secret store or environment configuration and "
                            "rotate exposed credentials.",
                            evidence="credential-like literal redacted",
                        )
                if PROMPT_NAME.search(name) and self._prompt_value_risk(node.value):
                    self._prompt_risk(node, name)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            proxy = ast.Assign(targets=[node.target], value=node.value)
            proxy.lineno = node.lineno
            proxy.end_lineno = getattr(node, "end_lineno", node.lineno)
            self.visit_Assign(proxy)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        broad_handler = node.type is None or (
            isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}
        )
        swallowed = any(
            isinstance(statement, ast.Pass)
            or (
                isinstance(statement, ast.Return)
                and isinstance(statement.value, ast.Constant)
                and statement.value.value is None
            )
            for statement in node.body
        )
        if broad_handler and swallowed:
            self._add(
                "reliability.swallowed-exception",
                "Broad exception is swallowed",
                "evaluation_testing",
                "low",
                "potential_risk",
                node,
                "A broad exception handler appears to ignore the error. This can hide failed "
                "agent actions or make retries and diagnostics unreliable.",
                "Handle expected exceptions specifically and log sanitized context or propagate "
                "the failure.",
                confidence="medium",
            )
        self.generic_visit(node)

    def _prompt_value_risk(self, node: ast.expr) -> bool:
        if isinstance(node, ast.JoinedStr):
            return any(
                _mentions_tainted(value)
                for value in node.values
                if isinstance(value, ast.FormattedValue)
            )
        if isinstance(node, ast.BinOp):
            return _mentions_tainted(node)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return node.func.attr == "format" and (
                any(_mentions_tainted(arg) for arg in node.args)
                or any(_mentions_tainted(arg.value) for arg in node.keywords)
            )
        return False

    def _prompt_risk(self, node: ast.AST, variable_name: str) -> None:
        self._add(
            f"prompt.untrusted-value-in-{variable_name.casefold()[:24]}",
            "Untrusted data is interpolated into a prompt",
            "prompt_injection",
            "medium",
            "potential_risk",
            node,
            "A prompt-like value is built from a variable whose name suggests user, retrieved, "
            "or tool-provided data. This heuristic cannot determine whether the value is "
            "actually untrusted or safely delimited.",
            "Keep untrusted content in a clearly delimited data field, separate it from trusted "
            "instructions, and validate tool outputs before reuse.",
            confidence="low",
        )


def analyze_python_ast(path: Path, relative_path: str, source: str) -> list[FindingDraft]:
    try:
        tree = ast.parse(source, filename=relative_path)
    except (SyntaxError, ValueError, RecursionError):
        return []
    visitor = _RuleVisitor(source, relative_path)
    visitor.visit(tree)
    return visitor.findings


def fingerprint_finding(finding: FindingDraft) -> str:
    material = "|".join(
        (
            finding.category,
            finding.rule_id,
            finding.file_path or "",
            str(finding.start_line or 0),
            str(finding.end_line or 0),
            finding.title,
            finding.classification,
            finding.description,
            finding.evidence or "",
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
