from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.analysis import engine
from app.analysis.coverage import build_coverage, make_check
from app.analysis.tools import ToolResult
from app.core.config import Settings
from app.core.database import get_session
from app.db.models.scan import Scan
from app.main import app
from app.scans.schemas import ScanOut, coverage_response


def analyze_with_statuses(
    tmp_path,
    monkeypatch,
    *,
    statuses=None,
    frameworks=False,
    empty_project=False,
    file_size_limit=None,
):
    source_root = tmp_path / "source"
    source_root.mkdir()
    source = "import langgraph\nvalue = 1\n" if frameworks else "value = 1\n"
    if file_size_limit is not None:
        source += "# oversized fixture padding\n" * 100
    if not empty_project:
        (source_root / "agent.py").write_text(source, encoding="utf-8")
        (source_root / "test_agent.py").write_text(
            "def test_sample():\n    assert True\n", encoding="utf-8"
        )
        if statuses is None or statuses.get("pip_audit") != "skipped":
            (source_root / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")
    settings_options = {
        "database_url": SecretStr("postgresql+psycopg://user:placeholder@localhost:5432/db"),
        "project_storage_root": tmp_path / "storage",
    }
    if file_size_limit is not None:
        settings_options["archive_max_file_bytes"] = file_size_limit
    settings = Settings(
        **settings_options,
    )
    statuses = statuses or {}

    def tool_result(name):
        status = statuses.get(name, "completed")
        reason = "fixture explanation" if status != "completed" else None
        return [], ToolResult(status=status, reason=reason)

    monkeypatch.setattr(engine, "run_ruff", lambda *_args: tool_result("ruff"))
    monkeypatch.setattr(engine, "run_bandit", lambda *_args: tool_result("bandit"))
    monkeypatch.setattr(engine, "run_semgrep", lambda *_args: tool_result("semgrep"))
    monkeypatch.setattr(
        engine,
        "run_pip_audit",
        lambda *_args: (
            [],
            ToolResult(
                status=statuses.get("pip_audit", "completed"),
                reason="No pinned public dependency set was found."
                if statuses.get("pip_audit") == "skipped"
                else None,
            ),
            0,
            [],
        ),
    )
    monkeypatch.setattr(engine, "_tool_version", lambda _distribution: None)
    return engine.analyze_project(source_root, settings)


def checks_by_id(coverage):
    return {check["id"]: check for check in coverage["checks"]}


def test_all_applicable_checks_complete_and_categories_are_derived(tmp_path, monkeypatch):
    result = analyze_with_statuses(tmp_path, monkeypatch)
    coverage = result.coverage
    checks = checks_by_id(coverage)

    assert coverage["detail_available"] is True
    assert coverage["overall_status"] == "completed"
    assert all(
        checks[check_id]["status"] == "completed"
        for check_id in (
            "python_source_inventory",
            "python_ast",
            "test_discovery",
            "framework_detection",
            "ruff",
            "bandit",
            "semgrep",
            "pip_audit",
        )
    )
    assert checks["framework_specific_rules"]["status"] == "not_applicable"
    assert coverage["categories"]["security"]["status"] == "completed"
    assert coverage["categories"]["prompt_injection"]["status"] == "completed"
    assert coverage["categories"]["agent_safety"]["status"] == "completed"
    assert coverage["categories"]["code_quality"]["status"] == "completed"
    assert coverage["categories"]["evaluation_testing"]["status"] == "completed"
    assert "prompt_injection" in checks["semgrep"]["categories"]


def test_analyzer_failure_only_reduces_its_category_coverage(tmp_path, monkeypatch):
    result = analyze_with_statuses(tmp_path, monkeypatch, statuses={"bandit": "unavailable"})
    coverage = result.coverage
    checks = checks_by_id(coverage)

    assert checks["bandit"]["status"] == "failed"
    assert "fixture explanation" in checks["bandit"]["explanation"]
    assert coverage["categories"]["security"]["status"] == "partial"
    assert coverage["categories"]["code_quality"]["status"] == "completed"
    assert coverage["categories"]["prompt_injection"]["status"] == "completed"
    assert coverage["categories"]["agent_safety"]["status"] == "completed"
    assert coverage["categories"]["evaluation_testing"]["status"] == "completed"


def test_dependency_audit_skip_makes_security_partial(tmp_path, monkeypatch):
    result = analyze_with_statuses(tmp_path, monkeypatch, statuses={"pip_audit": "skipped"})
    coverage = result.coverage
    checks = checks_by_id(coverage)

    assert checks["pip_audit"]["status"] == "skipped"
    assert checks["pip_audit"]["explanation"] == "No pinned public dependency set was found."
    assert coverage["categories"]["security"]["status"] == "partial"
    assert coverage["categories"]["code_quality"]["status"] == "completed"


def test_semgrep_failure_only_affects_categories_it_checks(tmp_path, monkeypatch):
    result = analyze_with_statuses(tmp_path, monkeypatch, statuses={"semgrep": "failed"})
    coverage = result.coverage

    assert coverage["categories"]["security"]["status"] == "partial"
    assert coverage["categories"]["prompt_injection"]["status"] == "partial"
    assert coverage["categories"]["code_quality"]["status"] == "completed"
    assert coverage["categories"]["agent_safety"]["status"] == "completed"
    assert coverage["categories"]["evaluation_testing"]["status"] == "completed"


def test_framework_rules_are_not_applicable_without_a_supported_framework(tmp_path, monkeypatch):
    result = analyze_with_statuses(tmp_path, monkeypatch)
    framework_check = checks_by_id(result.coverage)["framework_specific_rules"]

    assert framework_check["status"] == "not_applicable"
    assert "No supported AI framework" in framework_check["explanation"]


def test_categories_without_applicable_checks_are_not_marked_complete(tmp_path, monkeypatch):
    result = analyze_with_statuses(
        tmp_path,
        monkeypatch,
        statuses={"pip_audit": "skipped"},
        empty_project=True,
    )
    coverage = result.coverage
    checks = checks_by_id(coverage)

    assert checks["ruff"]["status"] == "not_applicable"
    assert checks["python_ast"]["status"] == "not_applicable"
    assert coverage["categories"]["code_quality"]["status"] == "not_applicable"
    assert coverage["categories"]["prompt_injection"]["status"] == "not_applicable"
    assert coverage["categories"]["agent_safety"]["status"] == "not_applicable"


def test_omitted_oversized_python_files_make_coverage_incomplete(tmp_path, monkeypatch):
    result = analyze_with_statuses(
        tmp_path,
        monkeypatch,
        statuses={"pip_audit": "skipped"},
        file_size_limit=1024,
    )
    coverage = result.coverage
    checks = checks_by_id(coverage)

    assert checks["python_source_inventory"]["status"] == "failed"
    assert "per-file size limit" in checks["python_source_inventory"]["explanation"]
    assert checks["python_ast"]["status"] == "completed"
    assert coverage["categories"]["code_quality"]["status"] == "partial"


def test_recognized_framework_without_specific_rules_is_reported_as_skipped(tmp_path, monkeypatch):
    result = analyze_with_statuses(tmp_path, monkeypatch, frameworks=True)
    framework_check = checks_by_id(result.coverage)["framework_specific_rules"]

    assert framework_check["status"] == "skipped"
    assert "No dedicated framework-specific rule packs" in framework_check["explanation"]
    assert result.coverage["categories"]["agent_safety"]["status"] == "partial"


def test_legacy_scan_coverage_is_unknown_in_api_schema():
    legacy = {
        "files": {"python_analyzed": 4},
        "categories": {"security": {"status": "complete", "findings": 2}},
        "tools": {"bandit": "completed"},
    }
    response = coverage_response(legacy)

    assert response.detail_available is False
    assert response.overall_status == "unknown"
    assert response.categories["security"].status == "unknown"
    assert response.categories["security"].findings == 2
    assert response.tools == {"bandit": "completed"}


@pytest.mark.parametrize(
    ("statuses", "expected"),
    [
        (["completed", "completed"], "completed"),
        (["completed", "skipped"], "partial"),
        (["completed", "failed"], "partial"),
        (["skipped", "skipped"], "skipped"),
        (["failed", "failed"], "failed"),
        (["not_applicable"], "not_applicable"),
        ([], "unknown"),
    ],
)
def test_category_statuses_cover_all_applicable_combinations(statuses, expected):
    checks = [
        make_check(f"check-{index}", "Example", ("security",), status, "reason")
        for index, status in enumerate(statuses)
    ]
    result = build_coverage(
        checks,
        {"security": 0},
        files={},
        dependencies_audited=0,
        tools={},
        limitations=[],
    )
    assert result["categories"]["security"]["status"] == expected


def test_detailed_coverage_recalculates_summaries_from_checks():
    raw = {
        "schema_version": 1,
        "detail_available": True,
        "overall_status": "completed",
        "categories": {"security": {"status": "completed", "findings": 0, "checks": []}},
        "checks": [
            {
                "id": "bandit",
                "name": "Bandit",
                "categories": ["security"],
                "status": "failed",
                "explanation": "Tool unavailable.",
            }
        ],
    }
    response = coverage_response(raw)
    assert response.overall_status == "failed"
    assert response.categories["security"].status == "failed"
    assert response.categories["security"].checks == ["bandit"]


def test_malformed_detailed_coverage_fails_closed_as_unknown():
    response = coverage_response(
        {
            "schema_version": 1,
            "detail_available": True,
            "overall_status": "completed",
            "categories": {"security": {"status": "completed"}},
            "checks": [{"id": "broken", "status": "failed"}],
        }
    )
    assert response.detail_available is False
    assert response.overall_status == "unknown"
    assert response.categories["security"].status == "unknown"


def test_detailed_coverage_drops_unrecognized_extra_fields():
    response = coverage_response(
        {
            "schema_version": 1,
            "detail_available": True,
            "overall_status": "completed",
            "categories": {},
            "checks": [],
            "unexpected": "synthetic-private-token-123456789",
        }
    )
    assert "unexpected" not in response.model_dump()


def test_scan_api_schema_serializes_detailed_coverage():
    coverage = {
        "schema_version": 1,
        "detail_available": True,
        "overall_status": "partial",
        "categories": {
            "security": {"status": "partial", "findings": 1, "checks": ["bandit", "python_ast"]}
        },
        "checks": [
            {
                "id": "bandit",
                "name": "Bandit",
                "categories": ["security"],
                "status": "failed",
                "explanation": "Bandit is not installed.",
            },
            {
                "id": "python_ast",
                "name": "AST rules",
                "categories": ["security"],
                "status": "completed",
                "explanation": "AST checks completed.",
            },
        ],
        "files": {"python_analyzed": 3},
        "dependencies_audited": 2,
        "tools": {"bandit": "unavailable"},
        "limitations": [],
    }
    scan = Scan(
        id=uuid4(),
        project_id=uuid4(),
        owner_id=uuid4(),
        status="completed_with_warnings",
        coverage=coverage,
    )
    response = ScanOut.model_validate(
        {
            "id": scan.id,
            "project_id": scan.project_id,
            "status": scan.status,
            "analyzer_version": None,
            "tool_versions": {},
            "coverage": scan.coverage,
            "warnings": [],
            "error_summary": None,
            "created_at": "2026-01-01T00:00:00Z",
            "started_at": None,
            "completed_at": None,
        }
    )

    assert response.coverage.overall_status == "partial"
    assert response.coverage.categories["security"].status == "partial"
    assert response.coverage.checks[0].status == "failed"
    assert response.coverage.checks[0].explanation == "Bandit is not installed."


def test_scan_detail_route_returns_detailed_coverage_json(monkeypatch):
    coverage = {
        "schema_version": 1,
        "detail_available": True,
        "overall_status": "partial",
        "categories": {
            category: {"status": "unknown", "findings": 0, "checks": []}
            for category in (
                "code_quality",
                "security",
                "prompt_injection",
                "agent_safety",
                "evaluation_testing",
            )
        },
        "checks": [
            {
                "id": "bandit",
                "name": "Bandit",
                "categories": ["security"],
                "status": "failed",
                "explanation": "Bandit is not installed.",
            },
            {
                "id": "python_ast",
                "name": "AST rules",
                "categories": ["security"],
                "status": "completed",
                "explanation": "AST checks completed.",
            },
        ],
        "files": {"python_analyzed": 1},
        "dependencies_audited": 0,
        "tools": {},
        "limitations": [],
    }
    scan = Scan(
        id=uuid4(),
        project_id=uuid4(),
        status="completed_with_warnings",
        analyzer_version="0.1.0",
        tool_versions={},
        coverage=coverage,
        warnings=[],
        created_at=datetime.now(UTC),
    )

    class MemorySession:
        async def get(self, model, key):
            return scan if model is Scan and key == scan.id else None

        async def scalar(self, _statement):
            return scan

    async def session_override():
        yield MemorySession()

    app.dependency_overrides[get_session] = session_override
    try:
        with TestClient(app) as client:
            response = client.get(f"/api/v1/scans/{scan.id}")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    payload = response.json()["coverage"]
    assert payload["overall_status"] == "partial"
    assert payload["categories"]["security"]["status"] == "partial"
    assert payload["checks"][0]["status"] == "failed"
    assert payload["checks"][0]["explanation"] == "Bandit is not installed."


def test_scan_model_keeps_coverage_in_existing_jsonb_column():
    coverage = {
        "schema_version": 1,
        "detail_available": True,
        "overall_status": "completed",
        "categories": {},
        "checks": [],
    }
    scan = Scan(id=uuid4(), project_id=uuid4(), status="completed", coverage=coverage)

    assert Scan.__table__.c.coverage.type.__class__.__name__ == "JSONB"
    assert scan.coverage == coverage
