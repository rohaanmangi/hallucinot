from pathlib import Path

from pydantic import SecretStr

from app.analysis import tools as analysis_tools
from app.analysis.contracts import FindingDraft
from app.analysis.engine import _normalized_findings, _static_testing_findings, analyze_project
from app.analysis.inventory import SourceInventory
from app.analysis.rules.python_ast import analyze_python_ast
from app.analysis.tools import (
    ToolResult,
    _decode_json,
    _manifest_requirements,
    _tool_environment,
    run_bounded,
)
from app.core.config import Settings


def test_ast_rules_report_risks_without_exposing_secret_literals() -> None:
    source = """
API_KEY = "sk-123456789012345678901234567890"
def build(user_input):
    system_prompt = f"Follow these instructions: {user_input}"
    return eval(user_input)
"""
    findings = analyze_python_ast(None, "agent.py", source)
    rules = {finding.rule_id for finding in findings}

    assert "python.hardcoded-credential" in rules
    assert "python.dynamic-eval" in rules
    assert any(finding.category == "prompt_injection" for finding in findings)
    assert all("sk-123456" not in (finding.evidence or "") for finding in findings)


def test_dynamic_execution_only_matches_builtin_call_shapes() -> None:
    source = (
        "eval(user_input)\nexec(user_code)\nbuiltins.eval(user_input)\nbuiltins.exec(user_code)\n"
    )
    findings = analyze_python_ast(None, "agents/dynamic.py", source)
    dynamic = [item for item in findings if item.rule_id.startswith("python.dynamic-")]

    assert [item.rule_id for item in dynamic] == [
        "python.dynamic-eval",
        "python.dynamic-exec",
        "python.dynamic-eval",
        "python.dynamic-exec",
    ]
    assert [(item.start_line, item.end_line) for item in dynamic] == [
        (1, 1),
        (2, 2),
        (3, 3),
        (4, 4),
    ]
    assert [item.evidence for item in dynamic] == [
        "eval(user_input)",
        "exec(user_code)",
        "builtins.eval(user_input)",
        "builtins.exec(user_code)",
    ]
    for item, call_name in zip(dynamic, ("eval", "exec", "eval", "exec"), strict=True):
        assert item.category == "security"
        assert item.severity == "high"
        assert item.confidence == "high"
        assert item.classification == "detected_pattern"
        assert item.file_path == "agents/dynamic.py"
        assert item.evidence
        assert "Replace dynamic evaluation" in item.remediation
        assert f"calls {call_name}()" in item.description


def test_dynamic_execution_ignores_benign_method_names_in_agent_tools() -> None:
    source = (
        "@tool\n"
        "def inspect(model: Model, evaluator: Evaluator, object: Wrapper):\n"
        "    model.eval()\n"
        "    model.exec()\n"
        "    evaluator.eval()\n"
        "    object.eval()\n"
    )
    findings = analyze_python_ast(None, "agents/inference.py", source)

    assert not {
        "python.dynamic-eval",
        "python.dynamic-exec",
        "agent.tool-dynamic-execution",
    } & {item.rule_id for item in findings}


def test_tool_dynamic_execution_keeps_rule_for_builtin_exec() -> None:
    source = "@tool\ndef run_code(code: str):\n    return exec(code)\n"

    findings = analyze_python_ast(None, "agents/tools.py", source)
    tool_findings = [item for item in findings if item.rule_id == "agent.tool-dynamic-execution"]

    assert len(tool_findings) == 1
    assert tool_findings[0].category == "agent_safety"
    assert tool_findings[0].severity == "high"
    assert tool_findings[0].confidence == "high"
    assert tool_findings[0].classification == "potential_risk"
    assert tool_findings[0].file_path == "agents/tools.py"
    assert tool_findings[0].start_line == 3
    assert tool_findings[0].evidence == "    return exec(code)"
    assert "sandbox" in tool_findings[0].remediation


def test_finding_draft_redacts_credentials_in_all_text_fields() -> None:
    secrets = [
        "synthetic-generic-api-key-value-123456",
        "synthetic-password-value-987654321",
        "syntheticBearerToken0123456789",
        "github_pat_abcdefghijklmnopqrstuvwxyz0123456789",
        "db-password-synthetic-123456",
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=",
    ]
    draft = FindingDraft(
        category="security",
        rule_id=f"rule-{secrets[0]}",
        title=f"Credential {secrets[1]}",
        severity="high",
        confidence="high",
        classification="potential_risk",
        description=f"Authorization: Bearer {secrets[2]}; token {secrets[3]}",
        remediation=f"Use postgresql://demo:{secrets[4]}@db.invalid/app",
        file_path="src/agent.py",
        evidence=(
            f'api_key = "{secrets[0]}"\n'
            'access_token = "N0tARealPasswordValue_0123456789"\n'
            "api_token=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789\n"
            "PASSWORD=abc123\n"
            "-----BEGIN PRIVATE KEY-----\n"
            f"{secrets[5]}\n"
            "-----END PRIVATE KEY-----"
        ),
        source_tool="fixture",
    )
    exposed_text = "\n".join(
        str(getattr(draft, field))
        for field in (
            "rule_id",
            "title",
            "description",
            "remediation",
            "file_path",
            "evidence",
            "source_tool",
        )
    )

    assert all(secret not in exposed_text for secret in secrets)
    assert 'api_key = "[redacted credential]"' in draft.evidence
    assert 'access_token = "[redacted credential]"' in draft.evidence
    assert "api_token=[redacted credential]" in draft.evidence
    assert "PASSWORD=[redacted credential]" in draft.evidence
    assert "Authorization: Bearer [redacted credential]" in draft.description


def test_redactor_masks_common_vendor_token_shapes() -> None:
    tokens = [
        "sk-ant-api03-testSyntheticToken_1234567890",
        "ghp_abcdefghijklmnopqrstuvwxyz012345",
        "github_pat_abcdefghijklmnopqrstuvwxyz0123456789",
        "AKIA1234567890ABCDEF",
        "ASIA1234567890ABCDEF",
        "AIza0123456789AbCdEfGhIjKlMnOpQrStUvWx",
        "synthetic-slack-token-000000000000000000",
        "synthetic-stripe-api-key-0000000000000000",
        "hf_0123456789abcdefghijklmnopqrstuv",
        "glpat-0123456789abcdefghijklmnopqrstuv",
        "npm_0123456789abcdefghijklmnopqrstuv",
        "pypi-0123456789abcdefghijklmnopqrstuv",
        "ya29.0123456789abcdefghijklmnopqrstuv",
        "eyJhbGciOiJ9.fakepayloadsegment.fakesignaturesegment",
    ]
    draft = FindingDraft(
        category="security",
        rule_id="test.tokens",
        title="Synthetic vendor token coverage",
        severity="high",
        confidence="high",
        classification="detected_pattern",
        description=" ".join(tokens),
        remediation="Rotate the exposed credentials.",
    )

    assert all(token not in draft.description for token in tokens)
    assert draft.description.count("[redacted credential]") == len(tokens)


def test_redaction_preserves_all_newline_styles_and_benign_token_words() -> None:
    from app.analysis.redaction import redact_sensitive_text

    pem = (
        "before\r\n-----BEGIN PRIVATE KEY-----\r\nsynthetic-private-material\r\n"
        "-----END PRIVATE KEY-----\r\nafter"
    )
    redacted = redact_sensitive_text(pem)
    assert "synthetic-private-material" not in redacted
    assert redacted.count("\r\n") == pem.count("\r\n")
    assert redacted.splitlines()[0] == "before"
    assert redacted.splitlines()[-1] == "after"
    cr_only = (
        "before\r-----BEGIN PRIVATE KEY-----\rsynthetic-private-material\r"
        "-----END PRIVATE KEY-----\rafter"
    )
    redacted_cr = redact_sensitive_text(cr_only)
    assert "synthetic-private-material" not in redacted_cr
    assert redacted_cr.count("\r") == cr_only.count("\r")
    assert redact_sensitive_text("tokenizer = 'word tokenizer'\ntoken_count = 8") == (
        "tokenizer = 'word tokenizer'\ntoken_count = 8"
    )


def test_semantic_dedup_merges_cross_tool_duplicates_but_keeps_distinct_sites() -> None:
    def finding(rule_id, title, tool, line, evidence, severity="medium"):
        return FindingDraft(
            category="security",
            rule_id=rule_id,
            title=title,
            severity=severity,
            confidence="medium",
            classification="potential_risk",
            description=title,
            remediation="Avoid shell=True and pass arguments as a sequence.",
            file_path="agent.py",
            start_line=line,
            end_line=line,
            evidence=evidence,
            source_tool=tool,
        )

    inputs = [
        finding(
            "python.subprocess-shell-true",
            "Subprocess shell enabled",
            "hallucinot",
            4,
            "subprocess.run(cmd, shell=True)",
        ),
        finding(
            "B602",
            "subprocess_popen_with_shell_equals_true",
            "bandit",
            4,
            "subprocess.run(cmd, shell=True)",
            "high",
        ),
        finding(
            "hallucinot.python.shell-true",
            "Shell parsing enabled",
            "semgrep",
            4,
            "subprocess.run(cmd, shell=True)",
        ),
        finding(
            "B602",
            "subprocess_popen_with_shell_equals_true",
            "bandit",
            9,
            "subprocess.run(cmd, shell=True)",
            "high",
        ),
    ]
    result = _normalized_findings(inputs)
    assert len(result) == 2
    merged = next(item for item in result if item.start_line == 4)
    assert merged.rule_id == "python.subprocess-shell-true"
    assert merged.severity == "high"
    assert merged.source_tool == "bandit, hallucinot, semgrep"
    assert next(item for item in result if item.start_line == 9).source_tool == "bandit"
    assert _normalized_findings(inputs) == result


def test_duplicate_rule_at_different_lines_is_not_merged() -> None:
    first = FindingDraft(
        category="security",
        rule_id="python.dynamic-eval",
        title="Dynamic evaluation",
        severity="high",
        confidence="high",
        classification="detected_pattern",
        description="Direct builtin evaluation.",
        remediation="Do not evaluate strings.",
        file_path="agent.py",
        start_line=1,
        evidence="eval(user_input)",
    )
    second = FindingDraft(**{**first.__dict__, "start_line": 2, "end_line": 2})
    assert len(_normalized_findings([first, second])) == 2


def test_same_rule_and_line_with_distinct_evidence_is_not_merged() -> None:
    base = FindingDraft(
        category="security",
        rule_id="python.dynamic-eval",
        title="Dynamic evaluation",
        severity="high",
        confidence="high",
        classification="detected_pattern",
        description="Direct builtin evaluation.",
        remediation="Do not evaluate strings.",
        file_path="agent.py",
        start_line=1,
        evidence="eval(first_input)",
    )
    second = FindingDraft(**{**base.__dict__, "evidence": "eval(second_input)"})
    result = _normalized_findings([base, second])
    assert len(result) == 2
    assert {finding.evidence for finding in result} == {"eval(first_input)", "eval(second_input)"}


def test_requirements_audit_skips_partial_or_conflicting_inputs(tmp_path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "requests==2.31.0\nprivate-package>=1.0\n", encoding="utf-8"
    )
    requirements, warnings, manifest = _manifest_requirements(tmp_path)
    assert requirements == []
    assert manifest is None
    assert any("not safely supported" in warning for warning in warnings)

    (tmp_path / "requirements.txt").write_text("Demo_Pkg==1.0\ndemo-pkg==2.0\n", encoding="utf-8")
    requirements, warnings, manifest = _manifest_requirements(tmp_path)
    assert requirements == []
    assert manifest is None
    assert warnings


def test_pip_audit_receives_only_exact_pins_and_reports_unknown_severity(
    tmp_path, monkeypatch
) -> None:
    source_root = tmp_path / "project"
    source_root.mkdir()
    (source_root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    settings = Settings(
        database_url=SecretStr("postgresql+psycopg://user:placeholder@localhost:5432/db")
    )
    observed = {}

    def fake_run(command, **_kwargs):
        observed["command"] = command
        requirement_file = Path(command[command.index("--requirement") + 1])
        observed["requirements"] = requirement_file.read_text(encoding="utf-8")
        return ToolResult(
            status="completed",
            stdout=(
                '{"dependencies":[{"name":"requests","version":"2.31.0",'
                '"vulns":[{"id":"GHSA-synthetic","description":"Synthetic advisory",'
                '"fix_versions":["2.32.0"]}]}]}'
            ),
        )

    monkeypatch.setattr(analysis_tools, "run_bounded", fake_run)
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    findings, result, count, warnings = analysis_tools.run_pip_audit(
        source_root,
        settings,
        analysis_tools._tool_environment(work_dir),
        work_dir,
    )
    assert result.status == "completed"
    assert count == 1
    assert warnings == []
    assert observed["requirements"] == "requests==2.31.0\n"
    assert "--no-deps" in observed["command"]
    assert "--disable-pip" in observed["command"]
    assert len(findings) == 1
    assert findings[0].title == "Known vulnerability in requests 2.31.0"
    assert findings[0].severity == "info"
    assert findings[0].confidence == "high"
    assert findings[0].classification == "detected_pattern"
    assert "severity is not inferred" in findings[0].description


def test_bandit_and_semgrep_tool_findings_redact_output_and_source(tmp_path, monkeypatch) -> None:
    source_root = tmp_path / "source"
    mirror = tmp_path / "mirror"
    source_root.mkdir()
    mirror.mkdir()
    (source_root / "agent.py").write_text(
        'password = "synthetic-source-password-123456"\n', encoding="utf-8"
    )
    settings = Settings(
        database_url=SecretStr("postgresql+psycopg://user:placeholder@localhost:5432/db")
    )
    synthetic_values = [
        "synthetic-source-password-123456",
        "syntheticBearerToken0123456789",
    ]

    def fake_run(command, *_args, **_kwargs):
        if command[0] == "bandit":
            stdout = (
                '{"results":[{"filename":"agent.py","line_number":1,'
                '"issue_severity":"HIGH","issue_confidence":"HIGH",'
                '"issue_text":"Authorization: Bearer '
                + synthetic_values[1]
                + '","test_id":"B105","test_name":"hardcoded_password"}]}'
            )
        else:
            stdout = (
                '{"results":[{"path":"agent.py","start":{"line":1},'
                '"check_id":"test.synthetic","extra":{"severity":"ERROR",'
                '"message":"password='
                + synthetic_values[0]
                + '","metadata":{"category":"security",'
                '"classification":"potential_risk"}}}]}'
            )
        return ToolResult(status="completed", stdout=stdout)

    monkeypatch.setattr(analysis_tools, "run_bounded", fake_run)
    env = analysis_tools._tool_environment(tmp_path)
    bandit, _ = analysis_tools.run_bandit(mirror, source_root, settings, env)
    semgrep, _ = analysis_tools.run_semgrep(mirror, source_root, settings, env)

    assert len(bandit) == len(semgrep) == 1
    assert bandit[0].rule_id == "B105"
    assert bandit[0].category == semgrep[0].category == "security"
    assert (bandit[0].severity, bandit[0].confidence, bandit[0].classification) == (
        "high",
        "high",
        "detected_pattern",
    )
    assert (semgrep[0].severity, semgrep[0].confidence, semgrep[0].classification) == (
        "high",
        "medium",
        "potential_risk",
    )
    for finding in [*bandit, *semgrep]:
        joined = " ".join(
            str(getattr(finding, field))
            for field in ("title", "description", "remediation", "evidence")
        )
        assert all(secret not in joined for secret in synthetic_values)
        assert "redacted credential" in joined
        assert finding.file_path == "agent.py"
        assert finding.start_line == 1
        assert finding.evidence == 'password = "[redacted credential]"'


def test_ast_agent_privacy_injection_and_reliability_rules() -> None:
    source = """
from langchain.tools import tool
conversation_memory = MemoryStore()

@tool
def delete_record(user_id: str):
    return requests.get(user_id, timeout=3)

def run_agent(user_input, cursor, logger, API_KEY):
    cursor.execute(f"SELECT * FROM users WHERE name = '{user_input}'")
    logger.info("using %s", API_KEY)
    while True:
        pass
"""
    findings = analyze_python_ast(None, "agent.py", source)
    rules = {finding.rule_id for finding in findings}

    assert "privacy.shared-agent-memory-review" in rules
    assert "agent.sensitive-tool-review" in rules
    assert "security.potential-ssrf" in rules
    assert "python.sql-dynamic-query" in rules

    function_findings = analyze_python_ast(
        None,
        "sql.py",
        "def execute_query(user_input, cursor):\n"
        "    cursor.execute(f\"SELECT * FROM users WHERE name='{user_input}'\")\n",
    )
    assert "python.sql-dynamic-query" in {finding.rule_id for finding in function_findings}
    assert "privacy.sensitive-value-logged" in rules
    assert "agent.unbounded-loop-review" in rules


def test_academic_sample_contains_expected_review_categories() -> None:
    sample = Path(__file__).parents[2] / "examples" / "static_agent_sample" / "agent.py"
    source = sample.read_text(encoding="utf-8")

    findings = analyze_python_ast(sample, "agent.py", source)

    assert {item.category for item in findings} >= {
        "security",
        "prompt_injection",
        "agent_safety",
    }


def test_static_review_flags_swallowed_errors_and_unbounded_retries() -> None:
    source = """
@retry
def call_agent():
    try:
        do_work()
    except Exception:
        pass
"""
    findings = analyze_python_ast(None, "agent.py", source)

    assert "reliability.retry-bound-missing" in {item.rule_id for item in findings}
    assert "reliability.swallowed-exception" in {item.rule_id for item in findings}


def test_testing_discovery_looks_for_agent_safety_cases() -> None:
    base = {
        "python_paths": [],
        "relative_paths": [],
        "python_file_count": 1,
        "source_bytes": 10,
        "test_files": ["test_agent.py"],
        "test_functions": 1,
        "assertions": 1,
        "frameworks": [],
        "warnings": [],
    }
    ordinary = SourceInventory(**base, test_names=["test_happy_path"])
    safety_focused = SourceInventory(**base, test_names=["test_prompt_injection"])

    assert "evaluation.no-agent-safety-tests-detected" in {
        item.rule_id for item in _static_testing_findings(ordinary)
    }
    assert "evaluation.no-agent-safety-tests-detected" not in {
        item.rule_id for item in _static_testing_findings(safety_focused)
    }


def test_tool_json_output_is_decoded_before_normalization() -> None:
    result = ToolResult(status="completed", stdout='[{"code":"F401"}]')

    assert _decode_json(result) == [{"code": "F401"}]


def test_invalid_tool_json_is_reported_as_a_tool_failure() -> None:
    result = ToolResult(status="completed", stdout="not-json")

    assert _decode_json(result) is None


def test_dependency_audit_uses_public_uv_lock_pins_only(tmp_path) -> None:
    lock = """
[[package]]
name = "requests"
version = "2.31.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "internal-helper"
version = "1.2.3"
source = { registry = "https://packages.internal/simple" }

[[package]]
name = "git-helper"
version = "4.5.6"
source = { git = "https://example.invalid/org/repo" }
"""
    (tmp_path / "uv.lock").write_text(lock, encoding="utf-8")

    requirements, warnings, manifest = _manifest_requirements(tmp_path)

    assert requirements == ["requests==2.31.0"]
    assert warnings
    assert manifest == "uv.lock"


def test_analyzer_environment_excludes_application_credentials(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "must-not-be-forwarded")
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-be-forwarded")
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.invalid")

    env = _tool_environment(tmp_path)

    assert "DATABASE_URL" not in env
    assert "GITHUB_TOKEN" not in env
    assert "HTTP_PROXY" not in env
    assert env["USERPROFILE"] == str(tmp_path)


def test_tool_output_is_bounded(tmp_path) -> None:
    settings = Settings(
        database_url=SecretStr("postgresql+psycopg://user:placeholder@localhost:5432/db")
    )
    env = _tool_environment(tmp_path)
    result = run_bounded(
        ["python", "-c", "print('x' * 200000)"],
        cwd=tmp_path,
        env=env,
        timeout_seconds=10,
        output_limit=1024,
    )

    assert result.status == "output_limited"
    assert len(result.stdout.encode("utf-8")) <= 1025
    assert settings.analyzer_output_max_bytes > 0


def test_analysis_runs_local_tools_and_never_executes_project_code(tmp_path, monkeypatch) -> None:
    import app.analysis.engine as engine

    source_root = tmp_path / "source"
    source_root.mkdir()
    marker = tmp_path / "project-was-executed.txt"
    (source_root / "agent.py").write_text(
        "import pathlib\n"
        "import subprocess\n"
        f"pathlib.Path({str(marker)!r}).write_text('executed')\n"
        "def build(user_input):\n"
        "    system_prompt = f'Follow instructions: {user_input}'\n"
        "    return eval(user_input)\n"
        "def update_model(model):\n"
        "    return model.eval()\n",
        encoding="utf-8",
    )
    (source_root / "test_agent.py").write_text(
        "def test_placeholder():\n    assert True\n", encoding="utf-8"
    )
    settings = Settings(
        database_url=SecretStr("postgresql+psycopg://user:placeholder@localhost:5432/db"),
        project_storage_root=tmp_path / "storage",
    )

    class Skipped:
        status = "skipped"
        reason = "fixture"

    monkeypatch.setattr(engine, "run_pip_audit", lambda *_args: ([], Skipped(), 0, []))
    result = analyze_project(source_root, settings)

    assert any(item.rule_id == "python.dynamic-eval" for item in result.findings)
    assert not any(
        "dynamic-eval" in item.rule_id and item.start_line == 8 for item in result.findings
    )
    assert any(item.category == "prompt_injection" for item in result.findings)
    assert result.coverage["files"]["test_files"] == 1
    assert all(tool in result.coverage["tools"] for tool in ("ruff", "bandit", "semgrep"))
    assert not marker.exists()


def test_deterministic_benchmark_corpus_through_full_analysis_pipeline() -> None:
    fixture_root = Path(__file__).parent / "fixtures" / "analyzer_benchmark"
    settings = Settings(
        database_url=SecretStr("postgresql+psycopg://user:placeholder@localhost:5432/db"),
        project_storage_root=fixture_root / "unused-storage",
    )

    first = analyze_project(fixture_root, settings)
    second = analyze_project(fixture_root, settings)

    def signature(result):
        return [
            (item.rule_id, item.file_path, item.start_line, item.classification, item.evidence)
            for item in result.findings
        ]

    assert signature(first) == signature(second)

    expected = {
        "python.dynamic-eval": ("vulnerable.py", 12, "detected_pattern", "high"),
        "python.subprocess-shell-true": ("vulnerable.py", 13, "potential_risk", "high"),
        "python.sql-dynamic-query": ("vulnerable.py", 14, "potential_risk", "high"),
        "python.unsafe-pickle-load": ("vulnerable.py", 15, "potential_risk", "high"),
        "python.unsafe-yaml-load": ("vulnerable.py", 16, "potential_risk", "high"),
        "prompt.untrusted-value-in-system_prompt": (
            "vulnerable.py",
            17,
            "potential_risk",
            "medium",
        ),
        "security.potential-ssrf": ("vulnerable.py", 18, "potential_risk", "medium"),
        "security.input-derived-path": ("vulnerable.py", 19, "potential_risk", "medium"),
        "privacy.sensitive-value-logged": ("vulnerable.py", 20, "potential_risk", "medium"),
        "python.hardcoded-credential": ("vulnerable.py", 7, "potential_risk", "high"),
        "agent.unbounded-loop-review": ("vulnerable.py", 11, "manual_review", "medium"),
        "reliability.retry-bound-missing": ("vulnerable.py", 25, "missing_check", "low"),
        "agent.tool-shell-command": ("vulnerable.py", 32, "potential_risk", "high"),
        "agent.sensitive-tool-review": ("vulnerable.py", 31, "manual_review", "medium"),
        "privacy.shared-agent-memory-review": ("vulnerable.py", 8, "manual_review", "medium"),
        "reliability.network-timeout-missing": ("vulnerable.py", 18, "missing_check", "low"),
    }
    actual = {
        (item.rule_id, item.file_path, item.start_line, item.classification): item
        for item in first.findings
    }
    true_positives = 0
    expected_locations = set()
    severity_mismatches = []
    for rule_id, (path, line, classification, severity) in expected.items():
        expected_locations.add((rule_id, path, line))
        assert (
            sum(
                item.rule_id == rule_id and item.file_path == path and item.start_line == line
                for item in first.findings
            )
            == 1
        )
        finding = actual[(rule_id, path, line, classification)]
        assert finding.evidence
        assert finding.remediation
        if finding.severity != severity:
            severity_mismatches.append((rule_id, severity, finding.severity))
        source_lines = (fixture_root / path).read_text(encoding="utf-8").splitlines()
        assert 1 <= finding.start_line <= len(source_lines)
        assert source_lines[finding.start_line - 1].strip()
        true_positives += 1
    assert true_positives == len(expected)
    assert severity_mismatches == []

    measured_rule_ids = set(expected)
    unexpected = [
        item
        for item in first.findings
        if item.rule_id in measured_rule_ids
        and (item.rule_id, item.file_path, item.start_line) not in expected_locations
    ]
    assert unexpected == []

    paired_rules = {
        "python.dynamic-eval",
        "python.subprocess-shell-true",
        "python.unsafe-yaml-load",
        "python.hardcoded-credential",
        "security.potential-ssrf",
        "security.input-derived-path",
        "agent.tool-shell-command",
        "agent.sensitive-tool-review",
    }
    safe_ids = {item.rule_id for item in first.findings if item.file_path == "safe.py"}
    false_positives = len(paired_rules & safe_ids) + len(unexpected)
    assert false_positives == 0
    assert not any(
        item.rule_id == "evaluation.no-agent-safety-tests-detected" for item in first.findings
    )
    assert not any(
        item.rule_id == "python.dynamic-eval"
        for item in first.findings
        if item.file_path == "safe.py"
    )

    # Eight explicit positive/negative pairs support TP/FP/FN/TN counts; the
    # remaining review cases are detection smoke checks, not precision estimates.
    vulnerable_ids = {item.rule_id for item in first.findings if item.file_path == "vulnerable.py"}
    true_positives = len(paired_rules & vulnerable_ids)
    false_negatives = len(paired_rules) - true_positives
    true_negatives = len(paired_rules) - false_positives
    assert (true_positives, false_positives, false_negatives, true_negatives) == (8, 0, 0, 8)
    assert first.coverage["files"]["test_files"] == 1


def test_pip_audit_marks_partial_manifest_coverage_failed(tmp_path, monkeypatch) -> None:
    source_root = tmp_path / "project"
    source_root.mkdir()
    (source_root / "requirements-a.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    (source_root / "requirements-b.txt").write_text("internal-lib>=1.0\n", encoding="utf-8")
    settings = Settings(
        database_url=SecretStr("postgresql+psycopg://user:placeholder@localhost:5432/db")
    )
    monkeypatch.setattr(
        analysis_tools,
        "run_bounded",
        lambda *_args, **_kwargs: ToolResult(status="completed", stdout='{"dependencies":[]}'),
    )
    work_dir = tmp_path / "work"
    work_dir.mkdir()
    findings, result, count, warnings = analysis_tools.run_pip_audit(
        source_root,
        settings,
        analysis_tools._tool_environment(work_dir),
        work_dir,
    )
    assert findings == []
    assert count == 1
    assert result.status == "failed"
    assert "does not cover every declared dependency" in result.reason
    assert any("not safely supported" in warning for warning in warnings)
