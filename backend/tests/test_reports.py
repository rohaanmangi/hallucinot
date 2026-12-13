import base64
import re
import zlib
from types import SimpleNamespace
from uuid import uuid4

from app.agent.schemas import ActivityOut, AgentChatResponse, AgentResultOut
from app.db.models.finding import Finding
from app.db.models.project import Project
from app.db.models.scan import Scan
from app.reports.router import render_report, scan_report
from app.scans.findings import finding_out


def test_pdf_report_renders_untrusted_text_as_text() -> None:
    scan = Scan(
        id=uuid4(),
        owner_id=uuid4(),
        project_id=uuid4(),
        status="completed_with_warnings",
        warnings=["<warning & note>"],
    )
    finding = Finding(
        id=uuid4(),
        scan_id=scan.id,
        category="security",
        rule_id="test.html",
        title="<script>alert('no')</script>",
        severity="medium",
        confidence="low",
        classification="potential_risk",
        description="A <tag> & a value.",
        remediation="Use a safe & reviewed approach.",
        file_path="src/<unsafe>.py",
        start_line=7,
        end_line=7,
        evidence="<unsafe source>",
        source_tool="fixture",
    )

    report = render_report("Sample <agent> & project", scan, [finding])

    assert report.startswith(b"%PDF-")
    assert len(report) > 1000


def test_pdf_report_includes_stored_specialist_statuses_without_inventing_results() -> None:
    scan_id = uuid4()
    scan = Scan(
        id=scan_id,
        owner_id=uuid4(),
        project_id=uuid4(),
        status="completed_with_warnings",
        coverage={},
    )
    review = AgentChatResponse(
        response="Partial review based on available specialists.",
        thread_id=scan_id,
        scan_id=scan_id,
        status="incomplete",
        routed_agents=["security_analysis", "quality_evaluation"],
        activity=[
            ActivityOut(
                agent="security_analysis",
                kind="agent",
                name="security_analysis",
                status="completed",
                message="Security review completed.",
            ),
            ActivityOut(
                agent="quality_evaluation",
                kind="agent",
                name="quality_evaluation",
                status="failed",
                message="Quality review did not complete.",
            ),
        ],
        tools_invoked=[],
        finding_refs=[],
        agent_results=[
            AgentResultOut(
                agent="security_analysis",
                status="completed",
                summary="One stored finding was reviewed.",
            ),
            AgentResultOut(
                agent="quality_evaluation",
                status="failed",
                summary="The reviewer could not complete this section.",
            ),
        ],
    )

    report = render_report("Stored review", scan, [], review)
    streams = re.findall(rb"stream\r?\n(.*?)endstream", report, flags=re.DOTALL)
    decoded = []
    for stream in streams:
        stream = stream.strip()
        if stream.endswith(b"~>"):
            stream = stream[:-2]
        try:
            decoded.append(zlib.decompress(base64.a85decode(stream)))
        except zlib.error:
            decoded.append(stream)
    content = b"\n".join(decoded)

    assert b"Automatic AI review" in content
    assert b"incomplete" in content
    assert b"Security Analysis" in content
    assert b"completed" in content
    assert b"Quality Evaluation" in content
    assert b"failed" in content
    assert b"AI Agent Risk" in content
    assert b"skipped" in content


def test_finding_response_contains_remediation_and_relative_location() -> None:
    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        category="prompt_injection",
        rule_id="prompt.input",
        title="Untrusted prompt content",
        severity="medium",
        confidence="low",
        classification="potential_risk",
        description="Input is interpolated into a prompt.",
        remediation="Separate data from instructions.",
        file_path="agents/worker.py",
        start_line=12,
        end_line=12,
        evidence="prompt = f'{user_input}'",
        source_tool="hallucinot",
    )

    output = finding_out(finding)

    assert output["file_path"] == "agents/worker.py"
    assert output["start_line"] == 12
    assert output["remediation"] == "Separate data from instructions."
    assert output["classification"] == "potential_risk"


def test_api_serialization_redacts_historical_finding_text() -> None:
    secret = "synthetic-api-credential-value-123456"
    finding = Finding(
        id=uuid4(),
        scan_id=uuid4(),
        category="security",
        rule_id=f"rule-{secret}",
        title=f"Found {secret}",
        severity="high",
        confidence="high",
        classification="detected_pattern",
        description=f"Credential: {secret}",
        remediation=f"Rotate {secret}",
        file_path=f"src/{secret}.py",
        start_line=4,
        end_line=4,
        evidence=f'api_key = "{secret}"',
        source_tool=f"tool-{secret}",
    )

    output = finding_out(finding)
    external_text = " ".join(str(value) for value in output.values())

    assert secret not in external_text
    assert "[redacted credential]" in external_text


def test_pdf_report_redacts_credentials_from_legacy_findings() -> None:
    secrets = [
        "synthetic-pdf-secret-value-123456",
        "syntheticBearerToken0123456789",
        "github_pat_abcdefghijklmnopqrstuvwxyz0123456789",
        "db-password-synthetic-123456",
    ]
    scan = Scan(
        id=uuid4(),
        project_id=uuid4(),
        status="completed",
        warnings=[f"Authorization: Bearer {secrets[1]}"],
        tool_versions={"test": secrets[2]},
    )
    finding = Finding(
        id=uuid4(),
        scan_id=scan.id,
        category="security",
        rule_id=f"rule-{secrets[0]}",
        title=f"Credential {secrets[0]}",
        severity="high",
        confidence="high",
        classification="detected_pattern",
        description=f"Found {secrets[1]} and {secrets[2]}.",
        remediation=f"Rotate database credential postgresql://demo:{secrets[3]}@db.invalid/app",
        file_path="agent.py",
        start_line=3,
        end_line=3,
        evidence=f'api_key = "{secrets[0]}"',
        source_tool="fixture",
    )

    report = render_report(f"project {secrets[0]}", scan, [finding])
    streams = re.findall(rb"stream\r?\n(.*?)endstream", report, flags=re.DOTALL)
    decoded_streams = []
    for stream in streams:
        stream = stream.strip()
        if stream.endswith(b"~>"):
            stream = stream[:-2]
        try:
            decoded_streams.append(zlib.decompress(base64.a85decode(stream)))
        except zlib.error:
            decoded_streams.append(stream)
    report_content = report + b"\n".join(decoded_streams)

    assert report.startswith(b"%PDF-")
    assert all(secret.encode() not in report_content for secret in secrets)
    assert b"[redacted credential]" in report_content


def test_pdf_report_explains_detailed_and_unavailable_coverage() -> None:
    coverage = {
        "schema_version": 1,
        "detail_available": True,
        "overall_status": "partial",
        "categories": {
            category: {"status": status, "findings": 0, "checks": check_ids}
            for category, status, check_ids in (
                ("code_quality", "completed", ["ruff"]),
                ("security", "partial", ["bandit", "pip_audit"]),
                ("prompt_injection", "completed", ["python_ast"]),
                ("agent_safety", "not_applicable", ["framework_rules"]),
                ("evaluation_testing", "completed", ["test_discovery"]),
            )
        },
        "checks": [
            {
                "id": "ruff",
                "name": "Ruff",
                "categories": ["code_quality"],
                "status": "completed",
                "explanation": "Ruff completed successfully.",
            },
            {
                "id": "bandit",
                "name": "Bandit",
                "categories": ["security"],
                "status": "completed",
                "explanation": "Bandit completed successfully.",
            },
            {
                "id": "pip_audit",
                "name": "Dependency vulnerability audit",
                "categories": ["security"],
                "status": "skipped",
                "explanation": "No pinned public dependency set was found.",
            },
            {
                "id": "python_ast",
                "name": "Python AST rules",
                "categories": ["prompt_injection"],
                "status": "completed",
                "explanation": "AST rules completed.",
            },
            {
                "id": "framework_rules",
                "name": "Framework-specific rules",
                "categories": ["agent_safety"],
                "status": "not_applicable",
                "explanation": "No supported AI framework was detected.",
            },
            {
                "id": "test_discovery",
                "name": "Test discovery",
                "categories": ["evaluation_testing"],
                "status": "completed",
                "explanation": "Test discovery completed.",
            },
        ],
        "files": {"python_analyzed": 2},
        "dependencies_audited": 0,
        "tools": {},
        "limitations": ["Static analysis does not prove runtime security."],
    }
    scan = Scan(
        id=uuid4(),
        project_id=uuid4(),
        status="completed",
        coverage=coverage,
    )
    report = render_report("Coverage demo", scan, [])
    streams = re.findall(rb"stream\r?\n(.*?)endstream", report, flags=re.DOTALL)
    decoded_streams = []
    for stream in streams:
        stream = stream.strip()
        if stream.endswith(b"~>"):
            stream = stream[:-2]
        try:
            decoded_streams.append(zlib.decompress(base64.a85decode(stream)))
        except zlib.error:
            decoded_streams.append(stream)
    content = b"\n".join(decoded_streams).decode("latin1")

    assert "Analysis coverage status: partial" in content
    assert "Scan lifecycle status: completed" in content
    assert "Security: partial" in content
    assert "Dependency vulnerability audit" in content
    assert "No pinned public dependency set was found." in content
    assert "Framework-specific rules" in content
    assert "not applicable" in content

    legacy_scan = Scan(
        id=uuid4(),
        project_id=uuid4(),
        status="completed",
        coverage={"categories": {"security": {"status": "complete"}}},
    )
    legacy_report = render_report("Old scan", legacy_scan, [])
    legacy_streams = re.findall(rb"stream\r?\n(.*?)endstream", legacy_report, flags=re.DOTALL)
    legacy_content = []
    for legacy_stream in legacy_streams:
        legacy_stream = legacy_stream.strip()
        if legacy_stream.endswith(b"~>"):
            legacy_stream = legacy_stream[:-2]
        try:
            legacy_content.append(zlib.decompress(base64.a85decode(legacy_stream)))
        except zlib.error:
            legacy_content.append(legacy_stream)
    legacy_text = b"\n".join(legacy_content).decode("latin1")
    assert "Detailed per-check coverage is unavailable" in legacy_text
    assert "category coverage is unknown" in legacy_text


async def test_report_route_returns_pdf_attachment_and_rejects_running_scan() -> None:
    project = Project(
        id=uuid4(),
        owner_id=uuid4(),
        name="Demo agent",
        source_type="zip",
        source_reference="demo.zip",
        source_fingerprint="a" * 64,
        storage_key=None,
        language="python",
        detected_frameworks=[],
    )
    scan = Scan(
        id=uuid4(),
        project_id=project.id,
        owner_id=project.owner_id,
        status="completed",
        analyzer_version="0.1.0",
        tool_versions={"ruff": "0.15.0"},
        coverage={"files": {"python_analyzed": 1}},
        warnings=[],
    )
    finding = Finding(
        id=uuid4(),
        scan_id=scan.id,
        category="security",
        rule_id="python.eval",
        title="Dynamic evaluation pattern",
        severity="high",
        confidence="high",
        classification="detected_pattern",
        description="The source calls eval.",
        remediation="Use explicit parsing.",
        file_path="agent.py",
        start_line=4,
        end_line=4,
        evidence="eval(user_input)",
        source_tool="hallucinot",
    )

    class Results:
        def all(self):
            return [finding]

    class MemorySession:
        async def get(self, model, _key):
            return {Scan: scan, Project: project}.get(model)

        async def scalar(self, _statement):
            return scan

        async def scalars(self, _statement):
            return Results()

    request = SimpleNamespace(state=SimpleNamespace(auth_user=SimpleNamespace(id=scan.owner_id)))
    response = await scan_report(scan.id, request, MemorySession())

    assert response.media_type == "application/pdf"
    assert response.body.startswith(b"%PDF-")
    assert f"hallucinot-{scan.id}.pdf" in response.headers["content-disposition"]

    scan.status = "running"
    try:
        await scan_report(scan.id, request, MemorySession())
    except Exception as error:
        assert getattr(error, "status_code", None) == 409
    else:
        raise AssertionError("A report should not be served before the scan ends.")
