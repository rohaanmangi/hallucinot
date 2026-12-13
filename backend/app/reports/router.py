from datetime import UTC, datetime
from io import BytesIO
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.pdfgen import canvas
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.schemas import AgentChatResponse
from app.analysis.redaction import redact_sensitive_text
from app.auth.service import require_authenticated
from app.core.database import get_session
from app.db.models.finding import Finding
from app.db.models.project import Project
from app.db.models.scan import Scan
from app.scans.agent_review import scan_agent_review
from app.scans.presentation import CATEGORY_NAMES, finding_presentation
from app.scans.schemas import coverage_response

router = APIRouter(
    prefix="/api/v1/scans", tags=["reports"], dependencies=[Depends(require_authenticated)]
)
SessionDep = Annotated[AsyncSession, Depends(get_session)]


class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._page_states = []

    def showPage(self):
        self._page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        pages = len(self._page_states)
        for state in self._page_states:
            self.__dict__.update(state)
            self._draw_page_number(pages)
            super().showPage()
        super().save()

    def _draw_page_number(self, pages: int) -> None:
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#5c6470"))
        self.drawRightString(letter[0] - 48, 24, f"Page {self._pageNumber} of {pages}")
        self.restoreState()


def _draw_report_header(pdf_canvas, document) -> None:
    pdf_canvas.saveState()
    x = document.leftMargin
    y = letter[1] - 42
    pdf_canvas.setStrokeColor(colors.HexColor("#b52e3a"))
    pdf_canvas.setLineWidth(1.6)
    shield = pdf_canvas.beginPath()
    shield.moveTo(x + 12, y + 17)
    shield.lineTo(x + 24, y + 13)
    shield.lineTo(x + 24, y + 5)
    shield.curveTo(x + 24, y - 2, x + 18, y - 7, x + 12, y - 10)
    shield.curveTo(x + 6, y - 7, x, y - 2, x, y + 5)
    shield.lineTo(x, y + 13)
    shield.close()
    pdf_canvas.drawPath(shield)
    pdf_canvas.setFont("Helvetica-Bold", 15)
    pdf_canvas.setFillColor(colors.HexColor("#20252d"))
    pdf_canvas.drawString(x + 32, y + 1, "HalluciNot")
    pdf_canvas.setFont("Helvetica", 8)
    pdf_canvas.setFillColor(colors.HexColor("#5c6470"))
    pdf_canvas.drawRightString(
        letter[0] - document.rightMargin, y + 2, "PYTHON AI AGENT CODE AUDIT"
    )
    pdf_canvas.setStrokeColor(colors.HexColor("#d9dde3"))
    pdf_canvas.line(x, y - 17, letter[0] - document.rightMargin, y - 17)
    pdf_canvas.restoreState()


def render_report(
    project_name: str,
    scan: Scan,
    findings: list[Finding],
    agent_review: AgentChatResponse | None = None,
) -> bytes:
    from xml.sax.saxutils import escape

    output = BytesIO()
    document = SimpleDocTemplate(
        output,
        pagesize=letter,
        title="HalluciNot security review",
        leftMargin=48,
        rightMargin=48,
        topMargin=68,
        bottomMargin=42,
    )
    styles = getSampleStyleSheet()
    styles.add(
        getSampleStyleSheet()["BodyText"].clone(
            "ReportBody", fontName="Helvetica", fontSize=9, leading=13, spaceAfter=5
        )
    )
    styles.add(
        getSampleStyleSheet()["Heading2"].clone(
            "ReportHeading",
            fontName="Helvetica-Bold",
            fontSize=14,
            leading=18,
            textColor=colors.HexColor("#20252d"),
            spaceBefore=12,
            spaceAfter=7,
        )
    )
    styles.add(
        getSampleStyleSheet()["Heading3"].clone(
            "FindingTitle",
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=14,
            textColor=colors.HexColor("#20252d"),
            spaceBefore=8,
            spaceAfter=4,
        )
    )
    styles.add(
        getSampleStyleSheet()["BodyText"].clone(
            "TechnicalEvidence",
            fontName="Courier",
            fontSize=7.5,
            leading=10,
            textColor=colors.HexColor("#59616d"),
            leftIndent=8,
            spaceAfter=5,
        )
    )

    def safe(value: object) -> str:
        return escape(redact_sensitive_text(str(value)))

    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    category_order = {
        "security": 0,
        "prompt_injection": 1,
        "agent_safety": 1,
        "evaluation_testing": 2,
        "code_quality": 3,
    }
    ordered = sorted(
        findings,
        key=lambda item: (
            severity_order.get(item.severity, 5),
            category_order.get(item.category, 9),
            item.file_path or "",
            item.start_line or 0,
        ),
    )
    by_severity = {
        severity: sum(item.severity == severity for item in findings)
        for severity in ("critical", "high", "medium", "low", "info")
    }
    by_category = {
        category: [item for item in ordered if item.category in categories]
        for category, categories in {
            "Security risks": {"security"},
            "AI agent safety": {"prompt_injection", "agent_safety"},
            "Reliability and testing": {"evaluation_testing"},
            "Code quality": {"code_quality"},
        }.items()
    }
    critical_high = by_severity["critical"] + by_severity["high"]
    important = len(by_category["Security risks"]) + len(by_category["AI agent safety"])
    if critical_high:
        overall = (
            f"{critical_high} critical or high-severity finding(s) need attention first. "
            "Review their locations and suggested fixes below."
        )
    elif important:
        overall = (
            f"{important} security or AI-agent finding(s) were recorded. "
            "Review these before lower-priority code-quality suggestions."
        )
    elif findings:
        overall = (
            "No critical or high-severity security findings were recorded. "
            "This does not prove the project is safe."
        )
    else:
        overall = "No findings were recorded. This does not prove the project is safe."

    report_date = scan.created_at.strftime("%Y-%m-%d %H:%M UTC") if scan.created_at else "Unknown"
    automatic_review_status = agent_review.status if agent_review else "unavailable"
    story = [
        Paragraph("Security review", styles["Title"]),
        Paragraph(safe(project_name), styles["ReportHeading"]),
        Paragraph(
            f"Analysis status: <b>{safe(scan.status.replace('_', ' '))}</b> &nbsp; "
            f"Report date: {safe(report_date)}",
            styles["ReportBody"],
        ),
        Paragraph(
            f"Scan ID: {safe(scan.id)} &nbsp; Report generated: "
            f"{safe(datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC'))} &nbsp; "
            f"Automatic AI review: <b>{safe(automatic_review_status)}</b>",
            styles["ReportBody"],
        ),
        Paragraph(
            f"This report summarizes findings saved for {safe(project_name)}. "
            "Imported source may no longer be retained after analysis.",
            styles["ReportBody"],
        ),
        Paragraph("Overall result", styles["ReportHeading"]),
        Paragraph(safe(overall), styles["ReportBody"]),
        Paragraph(f"<b>{len(findings)}</b> total finding(s)", styles["ReportBody"]),
    ]
    severity_rows = [
        ["Critical", "High", "Medium", "Low", "Informational"],
        [str(by_severity[key]) for key in ("critical", "high", "medium", "low", "info")],
    ]
    severity_table = Table(severity_rows, colWidths=[(letter[0] - 96) / 5] * 5, repeatRows=1)
    severity_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f7e9eb")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#20252d")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#d9dde3")),
                ("INNERGRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d9dde3")),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.extend([severity_table, Spacer(1, 10)])

    story.append(PageBreak())
    story.append(Paragraph("Scope and methodology", styles["ReportHeading"]))
    story.append(
        Paragraph(
            "HalluciNot inspects Python source statically and does not execute submitted project "
            "code. The deterministic analyzer creates the saved findings. A LangGraph Supervisor "
            "may route those findings to specialist agents for explanation; their interpretations "
            "do not change the original findings or severity.",
            styles["ReportBody"],
        )
    )
    story.append(Paragraph("Specialist review", styles["ReportHeading"]))
    if agent_review:
        result_by_agent = {item.agent: item for item in agent_review.agent_results}
        activity_by_agent = {
            event.agent: event for event in agent_review.activity if event.kind == "agent"
        }
        selected = set(agent_review.routed_agents)
        specialist_labels = {
            "security_analysis": "Security Analysis",
            "ai_agent_risk": "AI Agent Risk",
            "quality_evaluation": "Quality Evaluation",
        }
        for agent, label in specialist_labels.items():
            result = result_by_agent.get(agent)
            activity = activity_by_agent.get(agent)
            status = (
                result.status
                if result
                else (
                    activity.status
                    if activity
                    else "incomplete"
                    if agent in selected
                    else "skipped"
                )
            )
            summary_text = (
                result.summary
                if result
                else (
                    activity.message
                    if activity
                    else "The specialist was routed but no validated result was stored."
                    if agent in selected
                    else "The Supervisor did not select this specialist for the stored review."
                )
            )
            story.append(
                Paragraph(
                    f"<b>{safe(label)} — {safe(status)}:</b> {safe(summary_text)}",
                    styles["ReportBody"],
                )
            )
    else:
        story.append(
            Paragraph(
                "No stored automatic specialist review is available. Deterministic findings remain "
                "the report source of truth.",
                styles["ReportBody"],
            )
        )

    coverage = coverage_response(scan.coverage)
    story.append(Paragraph("Analysis completion and limits", styles["ReportHeading"]))
    if not coverage.detail_available:
        story.append(
            Paragraph(
                "Analysis coverage status: unknown. Detailed per-check coverage is unavailable "
                "for this scan; "
                "category coverage is unknown. "
                f"Scan lifecycle status: {safe(scan.status)}.",
                styles["ReportBody"],
            )
        )
    else:
        story.append(
            Paragraph(
                f"Analysis coverage status: "
                f"{safe(coverage.overall_status.replace('_', ' '))}. "
                f"Scan lifecycle status: {safe(scan.status.replace('_', ' '))}.",
                styles["ReportBody"],
            )
        )
        coverage_labels = {
            "security": "Security",
            "prompt_injection": "AI-agent prompt safety",
            "agent_safety": "AI-agent tool safety",
            "evaluation_testing": "Reliability and testing",
            "code_quality": "Code quality",
        }
        for category, label in coverage_labels.items():
            category_summary = coverage.categories.get(category)
            category_status = category_summary.status if category_summary else "unknown"
            story.append(
                Paragraph(
                    f"{safe(label)}: {safe(category_status.replace('_', ' '))}",
                    styles["ReportBody"],
                )
            )
        incomplete_checks = [
            check
            for check in coverage.checks
            if check.status in {"skipped", "failed", "not_applicable"}
        ]
        for check in incomplete_checks:
            story.append(
                Paragraph(
                    f"<b>{safe(check.name)} - {safe(check.status.replace('_', ' '))}:</b> "
                    f"{safe(check.explanation)}",
                    styles["ReportBody"],
                )
            )
    if coverage.limitations:
        story.append(Paragraph("Limitations", styles["ReportHeading"]))
        story.extend(
            Paragraph(f"- {safe(note)}", styles["ReportBody"]) for note in coverage.limitations
        )
    if scan.warnings:
        story.append(Paragraph("Scan warnings", styles["ReportHeading"]))
        story.extend(
            Paragraph(f"- {safe(str(note)[:1000])}", styles["ReportBody"])
            for note in scan.warnings[:50]
        )
    priority = [item for item in ordered if item.severity in {"critical", "high", "medium"}]
    story.append(Paragraph("Highest-priority issues", styles["ReportHeading"]))
    if not priority:
        story.append(
            Paragraph(
                "No medium-or-higher findings were recorded. "
                "This does not prove that the project is safe.",
                styles["ReportBody"],
            )
        )
    else:
        for finding in priority[:5]:
            presentation = finding_presentation(finding)
            where = finding.file_path or "Project-wide"
            if finding.start_line:
                where += f":{finding.start_line}"
            story.append(
                Paragraph(
                    f"<b>{safe(finding.severity.upper())} - {safe(presentation['title'])}</b> "
                    f"({safe(where)})<br/>{safe(presentation['action'])}",
                    styles["ReportBody"],
                )
            )

    story.append(Paragraph("AI-agent safety observations", styles["ReportHeading"]))
    ai_findings = by_category["AI agent safety"]
    if ai_findings:
        story.append(
            Paragraph(
                f"{len(ai_findings)} finding(s) were recorded in this category.",
                styles["ReportBody"],
            )
        )
        for finding in ai_findings[:10]:
            presentation = finding_presentation(finding)
            story.append(
                Paragraph(
                    f"- <b>{safe(presentation['title'])}</b> - {safe(presentation['what'])}",
                    styles["ReportBody"],
                )
            )
    else:
        story.append(
            Paragraph(
                "No AI-agent safety findings were recorded by the checks that ran. "
                "This does not prove that the agent is safe.",
                styles["ReportBody"],
            )
        )

    story.append(Paragraph("Recommended actions", styles["ReportHeading"]))
    action_number = 0
    for category in (
        "Security risks",
        "AI agent safety",
        "Reliability and testing",
        "Code quality",
    ):
        items = by_category[category]
        if not items:
            continue
        presentation = finding_presentation(items[0])
        action_number += 1
        story.append(
            Paragraph(
                f"<b>{action_number}. {safe(category)} ({len(items)} finding(s)):</b> "
                f"{safe(presentation['action'])}",
                styles["ReportBody"],
            )
        )

    story.append(PageBreak())
    story.append(Paragraph("Complete findings reference", styles["ReportHeading"]))
    if not ordered:
        story.append(Paragraph("There are no individual findings to list.", styles["ReportBody"]))
    for finding in ordered:
        presentation = finding_presentation(finding)
        location = finding.file_path or "Project-wide"
        if finding.start_line:
            location += f":{finding.start_line}"
        if finding.end_line and finding.end_line != finding.start_line:
            location += f"-{finding.end_line}"
        story.extend(
            [
                Spacer(1, 7),
                Paragraph(safe(presentation["title"][:240]), styles["FindingTitle"]),
                Paragraph(
                    f"<b>{safe(finding.severity.upper())}</b> | "
                    f"{safe(CATEGORY_NAMES.get(finding.category, finding.category))} | "
                    f"{safe(finding.classification.replace('_', ' '))} | {safe(location[:1000])}",
                    styles["ReportBody"],
                ),
                Paragraph(
                    f"<b>What it means:</b> {safe(presentation['what'])}",
                    styles["ReportBody"],
                ),
                Paragraph(
                    f"<b>Why it matters:</b> {safe(presentation['why'])}", styles["ReportBody"]
                ),
                Paragraph(
                    f"<b>How to fix it:</b> {safe(presentation['action'])}",
                    styles["ReportBody"],
                ),
                Paragraph(
                    f"<b>Technical details:</b> Rule {safe(finding.rule_id)} | "
                    f"{safe(finding.source_tool)} | {safe(finding.confidence)} confidence | "
                    f"{safe(finding.classification)}",
                    styles["TechnicalEvidence"],
                ),
            ]
        )
        if finding.evidence:
            evidence_text = safe(finding.evidence).replace("\r\n", "\n").replace("\r", "\n")
            evidence_text = evidence_text.replace("\n", "<br/>")
            story.append(
                Paragraph(f"<b>Evidence:</b><br/>{evidence_text}", styles["TechnicalEvidence"])
            )
    story.extend(
        [
            Spacer(1, 12),
            Paragraph("Static analysis limits", styles["ReportHeading"]),
            Paragraph(
                "This report describes code patterns and missing safeguards identified by static "
                "checks. It does not prove exploitability, runtime behavior, or that the project "
                "is completely secure. "
                "Review important findings in the context of how the application is deployed "
                "and used.",
                styles["ReportBody"],
            ),
        ]
    )
    document.build(
        story,
        onFirstPage=_draw_report_header,
        onLaterPages=_draw_report_header,
        canvasmaker=NumberedCanvas,
    )
    return output.getvalue()


@router.get("/{scan_id}/report.pdf")
async def scan_report(scan_id: UUID, request: Request, session: SessionDep) -> Response:
    scan = await session.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.owner_id == request.state.auth_user.id)
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan was not found.")
    if scan.status not in {"completed", "completed_with_warnings", "failed", "interrupted"}:
        raise HTTPException(status_code=409, detail="The report is available after the scan ends.")
    project = await session.get(Project, scan.project_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project was not found.")
    findings = list(
        (
            await session.scalars(
                select(Finding)
                .where(Finding.scan_id == scan_id)
                .order_by(Finding.severity, Finding.file_path)
            )
        ).all()
    )
    app_state = getattr(getattr(request, "app", None), "state", None)
    checkpointer = getattr(app_state, "agent_checkpointer", None)
    agent_review = await scan_agent_review(checkpointer, scan) if checkpointer is not None else None
    return Response(
        render_report(project.name, scan, findings, agent_review),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="hallucinot-{scan_id}.pdf"'},
    )
