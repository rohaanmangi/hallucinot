from uuid import uuid4

from app.db.models.finding import Finding
from app.db.models.project import Project
from app.db.models.scan import Scan
from app.reports.router import render_report, scan_report
from app.scans.findings import finding_out


def test_pdf_report_renders_untrusted_text_as_text() -> None:
    scan = Scan(
        id=uuid4(),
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


async def test_report_route_returns_pdf_attachment_and_rejects_running_scan() -> None:
    project = Project(
        id=uuid4(),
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

        async def scalars(self, _statement):
            return Results()

    response = await scan_report(scan.id, MemorySession())

    assert response.media_type == "application/pdf"
    assert response.body.startswith(b"%PDF-")
    assert f"hallucinot-{scan.id}.pdf" in response.headers["content-disposition"]

    scan.status = "running"
    try:
        await scan_report(scan.id, MemorySession())
    except Exception as error:
        assert getattr(error, "status_code", None) == 409
    else:
        raise AssertionError("A report should not be served before the scan ends.")
