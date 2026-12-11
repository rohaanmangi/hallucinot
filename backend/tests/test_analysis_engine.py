from pathlib import Path

from pydantic import SecretStr

from app.analysis.engine import _static_testing_findings, analyze_project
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
        "    return eval(user_input)\n",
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
    assert any(item.category == "prompt_injection" for item in result.findings)
    assert result.coverage["files"]["test_files"] == 1
    assert all(tool in result.coverage["tools"] for tool in ("ruff", "bandit", "semgrep"))
    assert not marker.exists()
