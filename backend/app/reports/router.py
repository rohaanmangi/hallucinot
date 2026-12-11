import json
from io import BytesIO
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_session
from app.db.models.finding import Finding
from app.db.models.project import Project
from app.db.models.scan import Scan

router = APIRouter(prefix="/api/v1/scans", tags=["reports"])
SessionDep = Annotated[AsyncSession, Depends(get_session)]


def render_report(project_name: str, scan: Scan, findings: list[Finding]) -> bytes:
    from xml.sax.saxutils import escape

    output = BytesIO()
    document = SimpleDocTemplate(output, pagesize=letter, title="HalluciNot scan report")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("HalluciNot Code Audit", styles["Title"]),
        Paragraph(escape(project_name), styles["Heading2"]),
        Paragraph(f"Scan status: {escape(scan.status)}", styles["BodyText"]),
        Paragraph(f"Scan ID: {scan.id}", styles["BodyText"]),
        Paragraph(
            f"Created: {scan.created_at.isoformat() if scan.created_at else 'Unknown'}",
            styles["BodyText"],
        ),
        Paragraph(
            f"Analyzer version: {escape(scan.analyzer_version or 'Unavailable')}",
            styles["BodyText"],
        ),
        Paragraph(
            "Static analysis identifies patterns and potential risks. It does not prove runtime "
            "security or exploitability.",
            styles["BodyText"],
        ),
        Spacer(1, 14),
    ]
    if scan.tool_versions:
        story.append(Paragraph("Analyzer versions", styles["Heading2"]))
        tool_versions = ", ".join(
            f"{escape(str(name))}: {escape(str(value))}"
            for name, value in sorted(scan.tool_versions.items())
        )
        story.append(Paragraph(tool_versions[:4000], styles["BodyText"]))
    if scan.coverage:
        story.append(Paragraph("Coverage and limitations", styles["Heading2"]))
        coverage_text = json.dumps(scan.coverage, sort_keys=True, ensure_ascii=True)[:12000]
        story.append(Paragraph(escape(coverage_text).replace("\n", "<br/>"), styles["Code"]))
    if scan.warnings:
        story.append(Paragraph("Scan warnings", styles["Heading2"]))
        story.extend(
            Paragraph(f"• {escape(str(note)[:1000])}", styles["BodyText"])
            for note in scan.warnings[:50]
        )
    story.extend([Spacer(1, 12), Paragraph(f"Findings ({len(findings)})", styles["Heading2"])])
    rows = [["Severity", "Category", "Finding", "Location"]]
    for finding in findings:
        location = finding.file_path or "Project"
        if finding.start_line:
            location += f":{finding.start_line}"
        rows.append(
            [
                finding.severity.upper(),
                finding.category.replace("_", " "),
                Paragraph(escape(finding.title), styles["BodyText"]),
                Paragraph(escape(location), styles["Code"]),
            ]
        )
    table = Table(rows, repeatRows=1, colWidths=[65, 90, 220, 105])
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#172e34")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5d6")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(table)
    for finding in findings:
        location = finding.file_path or "Project"
        if finding.start_line:
            location += f":{finding.start_line}"
        story.extend(
            [
                Spacer(1, 12),
                Paragraph(escape(finding.title[:240]), styles["Heading3"]),
                Paragraph(
                    f"{escape(finding.severity.upper())} · "
                    f"{escape(finding.category.replace('_', ' '))} · "
                    f"{escape(finding.classification.replace('_', ' '))} · "
                    f"{escape(finding.confidence)} confidence · "
                    f"{escape(finding.source_tool)} · {escape(location[:1000])}",
                    styles["BodyText"],
                ),
                Paragraph(escape(finding.description[:2000]), styles["BodyText"]),
                Paragraph("Evidence", styles["Heading4"]),
                Paragraph(
                    escape((finding.evidence or "No source excerpt available.")[:1000]),
                    styles["Code"],
                ),
                Paragraph("Suggested remediation", styles["Heading4"]),
                Paragraph(escape(finding.remediation[:2000]), styles["BodyText"]),
            ]
        )
    document.build(story)
    return output.getvalue()


@router.get("/{scan_id}/report.pdf")
async def scan_report(scan_id: UUID, session: SessionDep) -> Response:
    scan = await session.get(Scan, scan_id)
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
    return Response(
        render_report(project.name, scan, findings),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="hallucinot-{scan_id}.pdf"'},
    )
