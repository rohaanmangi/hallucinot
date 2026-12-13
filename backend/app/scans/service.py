import asyncio
import logging
from datetime import UTC, datetime
from uuid import UUID

from fastapi import FastAPI
from langgraph.graph import END, START, StateGraph
from sqlalchemy import select

from app.agent.state import ScanFinding, ScanWorkflowState
from app.agent.tools import specialists_for_findings
from app.analysis.engine import analyze_project
from app.db.models.finding import Finding
from app.db.models.project import Project
from app.db.models.scan import Scan
from app.projects.importers import project_source_directory, remove_project_source
from app.scans.activity import build_activity_graph, persist_scan_activity
from app.scans.agent_review import run_scan_agent_review

logger = logging.getLogger(__name__)


def enqueue_scan(app: FastAPI, scan_id: UUID) -> None:
    current = app.state.scan_tasks.get(scan_id)
    if current is not None and not current.done():
        return
    task = asyncio.create_task(execute_scan(app, scan_id), name=f"scan-{scan_id}")
    app.state.scan_tasks[scan_id] = task

    def clear_finished_task(finished_task: asyncio.Task) -> None:
        if app.state.scan_tasks.get(scan_id) is finished_task:
            app.state.scan_tasks.pop(scan_id, None)

    task.add_done_callback(clear_finished_task)


async def _mark_scan_failed(app: FastAPI, scan_id: UUID, message: str) -> None:
    async with app.state.session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "interrupted" if "interrupted" in message.casefold() else "failed"
        scan.error_summary = message
        scan.completed_at = datetime.now(UTC)
        await session.commit()


async def _analyze_and_persist(
    app: FastAPI,
    scan_id: UUID,
    owner_id: UUID,
    emit_activity,
) -> dict[str, object] | None:
    settings = app.state.settings
    async with app.state.session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return None
        if scan.owner_id != owner_id:
            return None
        project = await session.get(Project, scan.project_id)
        if project is None:
            scan.status = "failed"
            scan.error_summary = "The project record is unavailable."
            scan.completed_at = datetime.now(UTC)
            await session.commit()
            return None
        source_root = project_source_directory(settings, project.storage_key)
        storage_key = project.storage_key
        if source_root is None:
            scan.status = "failed"
            scan.error_summary = "The imported source is unavailable; import the project again."
            scan.completed_at = datetime.now(UTC)
            await session.commit()
            return None
        scan.status = "running"
        scan.started_at = datetime.now(UTC)
        scan.coverage = {"stage": "inventory"}
        scan.warnings = []
        await session.commit()

    await emit_activity(
        "python_analysis:started",
        "python_analysis",
        "running",
        "Static Python analysis is running. Repository code is inspected, never executed.",
    )
    try:
        result = await asyncio.wait_for(
            asyncio.to_thread(analyze_project, source_root, settings),
            timeout=settings.scan_timeout_seconds,
        )
    except Exception:
        await emit_activity(
            "python_analysis:failed",
            "python_analysis",
            "failed",
            "Static Python analysis could not complete.",
            error_summary="Analysis failed before findings could be persisted.",
        )
        await emit_activity(
            "findings_persistence:skipped",
            "findings_persistence",
            "skipped",
            "Finding persistence was skipped because analysis did not complete.",
        )
        raise
    await emit_activity(
        "python_analysis:completed",
        "python_analysis",
        "completed",
        "Static Python analysis completed.",
        finding_count=len(result.findings),
    )
    await emit_activity(
        "findings_persistence:started",
        "findings_persistence",
        "running",
        "Saving deterministic findings for this scan.",
        finding_count=len(result.findings),
    )

    try:
        async with app.state.session_factory() as session:
            scan = await session.get(Scan, scan_id)
            if scan is None:
                raise RuntimeError("The scan record disappeared before finding persistence.")
            project = await session.get(Project, scan.project_id)
            if project is None:
                scan.status = "failed"
                scan.error_summary = "The project record is unavailable."
                scan.completed_at = datetime.now(UTC)
                await session.commit()
                raise RuntimeError("The project record disappeared before finding persistence.")
            for item in result.findings:
                session.add(
                    Finding(
                        scan_id=scan.id,
                        category=item.category,
                        rule_id=item.rule_id,
                        title=item.title,
                        severity=item.severity,
                        confidence=item.confidence,
                        classification=item.classification,
                        description=item.description,
                        remediation=item.remediation,
                        file_path=item.file_path,
                        start_line=item.start_line,
                        end_line=item.end_line,
                        evidence=item.evidence,
                        source_tool=item.source_tool,
                        fingerprint=item.fingerprint,
                    )
                )
            await session.flush()
            stored_findings = list(
                (
                    await session.scalars(
                        select(Finding)
                        .where(Finding.scan_id == scan.id)
                        .order_by(Finding.severity, Finding.file_path, Finding.start_line)
                    )
                ).all()
            )
            review_findings: list[ScanFinding] = [
                {
                    "id": str(item.id),
                    "category": item.category,
                    "rule_id": item.rule_id,
                    "title": item.title,
                    "severity": item.severity,
                    "confidence": item.confidence,
                    "classification": item.classification,
                    "description": item.description,
                    "remediation": item.remediation,
                    "file_path": item.file_path,
                    "start_line": item.start_line,
                    "end_line": item.end_line,
                    "evidence": item.evidence,
                    "source_tool": item.source_tool,
                }
                for item in stored_findings
            ]
            owner_id = scan.owner_id
            project_id = project.id
            repository = {
                "name": project.name,
                "source_type": project.source_type,
                "source_reference": project.source_reference,
                "source_revision": project.source_revision,
            }
            project.detected_frameworks = result.detected_frameworks
            project.storage_key = None
            scan.analyzer_version = "0.1.0"
            scan.tool_versions = result.tool_versions
            scan.coverage = result.coverage
            scan.warnings = result.warnings
            # Findings are committed before any optional provider work.
            scan.status = "running"
            scan.error_summary = None
            await session.commit()
    except Exception:
        await emit_activity(
            "findings_persistence:failed",
            "findings_persistence",
            "failed",
            "Deterministic findings could not be saved.",
            finding_count=len(result.findings),
            error_summary="Finding persistence failed; specialist review was not started.",
        )
        raise
    await emit_activity(
        "findings_persistence:completed",
        "findings_persistence",
        "completed",
        "Deterministic findings were saved.",
        finding_count=len(review_findings),
    )
    await asyncio.to_thread(remove_project_source, settings, storage_key)
    severity_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    for finding in review_findings:
        severity = str(finding["severity"])
        category = str(finding["category"])
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        category_counts[category] = category_counts.get(category, 0) + 1
    return {
        "user_id": str(owner_id),
        "project_id": str(project_id),
        "repository_metadata": repository,
        "findings": review_findings,
        "coverage": result.coverage,
        "warnings": list(result.warnings),
        "scan_summary": {
            "finding_count": len(review_findings),
            "severity_counts": severity_counts,
            "category_counts": category_counts,
        },
    }


async def _finish_scan(app: FastAPI, scan_id: UUID, warnings: list[str]) -> None:
    async with app.state.session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        scan.warnings = warnings
        scan.status = "completed_with_warnings" if warnings else "completed"
        scan.completed_at = datetime.now(UTC)
        await session.commit()


async def execute_scan(app: FastAPI, scan_id: UUID) -> None:
    current_stage = "python_scanning"
    owner_id: UUID | None = None
    activity_persistence_failed = False
    try:
        activity_graph = build_activity_graph(app.state.agent_checkpointer)
    except Exception as error:
        activity_graph = None
        activity_persistence_failed = True
        logger.warning(
            "Scan activity graph setup failed: scan_id=%s exception_type=%s",
            str(scan_id),
            type(error).__name__[:80],
        )
    reviewer_event_keys: set[str] = set()
    reviewer_specialist_statuses: dict[str, str] = {}

    async def record_activity(
        event_key: str,
        stage: str,
        status: str,
        message: str,
        *,
        specialist: str | None = None,
        finding_count: int | None = None,
        review_status: str | None = None,
        error_summary: str | None = None,
    ) -> None:
        nonlocal activity_persistence_failed
        if owner_id is None:
            activity_persistence_failed = True
            return
        if activity_graph is None:
            activity_persistence_failed = True
            return
        try:
            await persist_scan_activity(
                activity_graph,
                app.state.agent_checkpointer,
                scan_id,
                owner_id,
                event_key=event_key,
                stage=stage,
                status=status,  # type: ignore[arg-type]
                message=message,
                specialist=specialist,
                finding_count=finding_count,
                review_status=review_status,
                error_summary=error_summary,
            )
        except Exception as error:
            activity_persistence_failed = True
            logger.warning(
                "Scan activity could not be persisted: scan_id=%s exception_type=%s",
                str(scan_id),
                type(error).__name__[:80],
            )

    async def record_reviewer_event(event: dict[str, object]) -> None:
        event_key = event.get("event_key")
        stage = event.get("stage")
        status = event.get("status")
        message = event.get("message")
        if not all(isinstance(value, str) for value in (event_key, stage, status, message)):
            return
        reviewer_event_keys.add(event_key)
        specialist = event.get("specialist")
        if stage == "specialist" and isinstance(specialist, str):
            reviewer_specialist_statuses[specialist] = status
        error_summary = event.get("error_summary")
        finding_count = event.get("finding_count")
        await record_activity(
            event_key,
            stage,
            status,
            message,
            specialist=specialist if isinstance(specialist, str) else None,
            finding_count=finding_count if isinstance(finding_count, int) else None,
            error_summary=error_summary if isinstance(error_summary, str) else None,
        )

    async def supervisor_initialize(state: ScanWorkflowState) -> dict[str, object]:
        nonlocal owner_id
        async with app.state.session_factory() as session:
            scan = await session.get(Scan, UUID(state["scan_id"]))
            if scan is None:
                return {
                    "workflow_status": "failed",
                    "error": "The scan record is unavailable.",
                }
            owner_id = scan.owner_id
            project_id = scan.project_id
            project = await session.get(Project, project_id)
            if project is None:
                return {
                    "user_id": str(owner_id),
                    "workflow_status": "failed",
                    "error": "The project record is unavailable.",
                }
            metadata = {
                "name": project.name,
                "source_type": project.source_type,
                "source_reference": project.source_reference,
                "source_revision": project.source_revision,
            }
        await record_activity(
            "scan_initialized:completed",
            "scan_initialized",
            "completed",
            "The scan workflow started.",
        )
        return {
            "user_id": str(owner_id),
            "project_id": str(project_id),
            "repository_metadata": metadata,
            "workflow_status": "running",
            "activity": [
                {
                    "stage": "supervisor",
                    "status": "completed",
                    "message": "The Supervisor started the deterministic Python scan workflow.",
                }
            ],
        }

    async def python_scan_and_persist(state: ScanWorkflowState) -> dict[str, object]:
        nonlocal current_stage
        try:
            async with app.state.scan_semaphore:
                scan_result = await _analyze_and_persist(
                    app, UUID(state["scan_id"]), UUID(state["user_id"]), record_activity
                )
        except TimeoutError:
            await record_activity(
                "python_analysis:failed",
                "python_analysis",
                "failed",
                "Static Python analysis exceeded its configured time limit.",
                error_summary="Analysis timed out before the scan completed.",
            )
            return {"workflow_status": "failed", "error": "The scan exceeded its time limit."}
        except Exception:
            return {
                "workflow_status": "failed",
                "error": "Static analysis or finding persistence failed.",
            }
        if scan_result is None:
            await record_activity(
                "python_analysis:failed",
                "python_analysis",
                "failed",
                "The scan could not start from the imported project source.",
                error_summary="The project record or imported source is unavailable.",
            )
            await record_activity(
                "findings_persistence:skipped",
                "findings_persistence",
                "skipped",
                "Finding persistence was skipped because no analysis result was produced.",
            )
            return {
                "workflow_status": "failed",
                "activity": state.get("activity", [])
                + [
                    {
                        "stage": "python_scanning",
                        "status": "failed",
                        "message": "The scan could not start from the imported project source.",
                    }
                ],
            }
        current_stage = "post_scan"
        return {
            **scan_result,
            "workflow_status": "running",
            "activity": state.get("activity", [])
            + [
                {
                    "stage": "python_scanning",
                    "status": "completed",
                    "message": "Deterministic analysis completed and findings were saved.",
                }
            ],
        }

    async def supervisor_route_review(state: ScanWorkflowState) -> dict[str, object]:
        await record_activity(
            "supervisor_routing:started",
            "supervisor_routing",
            "running",
            "The Supervisor is matching stored finding categories to specialist reviews.",
            finding_count=len(state.get("findings", [])),
        )
        findings = state.get("findings", [])
        if not findings:
            await record_activity(
                "supervisor_routing:skipped",
                "supervisor_routing",
                "skipped",
                "No findings were stored, so specialist routing was skipped.",
                finding_count=0,
                review_status="skipped_no_findings",
            )
            for specialist in ("security_analysis", "ai_agent_risk", "quality_evaluation"):
                await record_activity(
                    f"specialist:{specialist}:skipped",
                    "specialist",
                    "skipped",
                    "No stored findings required this specialist.",
                    specialist=specialist,
                )
            await record_activity(
                "synthesis:skipped",
                "synthesis",
                "skipped",
                "No specialist review was needed because no findings were stored.",
            )
            return {
                "route_decision": [],
                "specialist_statuses": {},
                "review_status": "skipped_no_findings",
                "activity": state.get("activity", [])
                + [
                    {
                        "stage": "supervisor_routing",
                        "status": "skipped",
                        "message": "No findings were stored; specialist model calls were skipped.",
                    }
                ],
            }
        eligible = specialists_for_findings(findings)
        await record_activity(
            "supervisor_routing:completed",
            "supervisor_routing",
            "completed" if eligible else "skipped",
            (
                f"The Supervisor selected {', '.join(eligible)} based on stored finding categories."
                if eligible
                else "No specialist category matched the stored findings."
            ),
            finding_count=len(findings),
            review_status="pending" if eligible else "skipped_no_applicable_findings",
        )
        for specialist in ("security_analysis", "ai_agent_risk", "quality_evaluation"):
            if specialist not in eligible:
                await record_activity(
                    f"specialist:{specialist}:skipped",
                    "specialist",
                    "skipped",
                    "No findings matched this specialist's category.",
                    specialist=specialist,
                )
        if not eligible:
            await record_activity(
                "synthesis:skipped",
                "synthesis",
                "skipped",
                "Supervisor synthesis was skipped because no specialist had matching findings.",
            )
        event = {
            "stage": "supervisor_routing",
            "status": "completed" if eligible else "skipped",
            "message": (
                f"Routed matching stored findings to: {', '.join(eligible)}."
                if eligible
                else "No specialist category matched the stored findings; model calls were skipped."
            ),
        }
        return {
            "route_decision": eligible,
            "specialist_statuses": {name: "pending" for name in eligible},
            "activity": state.get("activity", []) + [event],
            "review_status": "pending" if eligible else "skipped_no_applicable_findings",
        }

    async def run_specialist_review(state: ScanWorkflowState) -> dict[str, object]:
        nonlocal current_stage
        current_stage = "specialist_review"
        findings = state.get("findings", [])
        await record_activity(
            "automatic_review:started",
            "automatic_review",
            "running",
            "The automatic evidence-based specialist review started.",
            finding_count=len(findings),
            review_status="running",
        )
        if not findings:
            status = "skipped_no_findings"
        else:
            status = await run_scan_agent_review(
                app,
                UUID(state["scan_id"]),
                UUID(state["user_id"]),
                findings,
                state.get("coverage", {}),
                selected_agents=state.get("route_decision", []),
                activity_callback=record_reviewer_event,
            )
        specialist_statuses: dict[str, str] = {}
        values: dict[str, object] = {}
        try:
            saved = await app.state.agent_checkpointer.aget_tuple(
                {"configurable": {"thread_id": state["scan_id"]}}
            )
            values = saved.checkpoint.get("channel_values", {}) if saved else {}
            specialist_statuses = {
                item["agent"]: item["status"]
                for item in values.get("agent_results", [])
                if isinstance(item, dict)
                and isinstance(item.get("agent"), str)
                and isinstance(item.get("status"), str)
            }
        except Exception:
            specialist_statuses = {}
        for name in state.get("route_decision", []):
            if specialist_statuses.get(name) in {"completed", "failed", "incomplete", "skipped"}:
                continue
            observed_status = reviewer_specialist_statuses.get(name)
            observed_mapping = {
                "completed": "completed",
                "partial": "incomplete",
                "failed": "failed",
            }
            if observed_status in observed_mapping:
                specialist_statuses[name] = observed_mapping[observed_status]
                continue
            fallback_status = "skipped" if status == "not_configured" else "failed"
            specialist_statuses[name] = fallback_status
            await record_activity(
                f"specialist:{name}:{fallback_status}",
                "specialist",
                fallback_status,
                (
                    "The specialist was not run because a model is not configured."
                    if fallback_status == "skipped"
                    else "The specialist result could not be confirmed from saved review state."
                ),
                specialist=name,
                error_summary=(
                    "Specialist execution status was unavailable."
                    if fallback_status == "failed"
                    else None
                ),
            )
        specialist_outputs = values.get("agent_analyses", {})
        final_review = values.get("response", "")
        review_event_status = {
            "completed": "completed",
            "incomplete": "partial",
            "not_configured": "skipped",
            "skipped_no_findings": "skipped",
        }.get(status, "failed")
        if not any(key.startswith("synthesis:") for key in reviewer_event_keys):
            synthesis_status = "skipped" if status in {"not_configured", "incomplete"} else "failed"
            await record_activity(
                f"synthesis:{synthesis_status}",
                "synthesis",
                synthesis_status,
                (
                    "Supervisor synthesis was skipped because specialist model execution "
                    "was unavailable."
                    if synthesis_status == "skipped"
                    else "Supervisor synthesis could not be confirmed."
                ),
                error_summary=(
                    "Synthesis status was unavailable." if synthesis_status == "failed" else None
                ),
            )
        await record_activity(
            "automatic_review:finished",
            "automatic_review",
            review_event_status,
            f"Automatic scan review status: {status.replace('_', ' ')}.",
            review_status=status,
            finding_count=len(findings),
            error_summary=(
                "Automatic specialist review did not complete." if status == "failed" else None
            ),
        )
        return {
            "review_status": status,
            "specialist_statuses": specialist_statuses,
            "specialist_outputs": specialist_outputs,
            "final_review": final_review if isinstance(final_review, str) else "",
            "activity": state.get("activity", [])
            + [
                {
                    "stage": "specialist_review",
                    "status": review_event_status,
                    "message": (
                        "The nested Supervisor and selected specialist graph finished."
                        if status in {"completed", "incomplete"}
                        else f"Automatic review status: {status}."
                    ),
                }
            ],
        }

    async def persist_final_status(state: ScanWorkflowState) -> dict[str, object]:
        nonlocal current_stage
        warnings = list(state.get("warnings", []))
        activity_warning = (
            "Some scan activity could not be saved; scan findings and review status remain "
            "available."
        )
        review_status = state.get("review_status", "failed")
        if state.get("workflow_status") == "failed":
            message = state.get("error") or "Analysis could not be completed."
            try:
                await _mark_scan_failed(app, UUID(state["scan_id"]), message)
            except Exception:
                pass
            await record_activity(
                "final_status:failed",
                "final_status",
                "failed",
                "The deterministic scan could not be completed.",
                review_status="failed",
                error_summary=message,
            )
            return {"workflow_status": "failed"}
        if review_status == "incomplete":
            warnings.append("The automatic AI review was incomplete; see reviewer activity.")
        elif review_status == "not_configured":
            warnings.append(
                "The automatic AI review was skipped because a model is not configured."
            )
        elif review_status == "failed":
            warnings.append(
                "The automatic AI review could not be confirmed; stored scan findings remain "
                "available."
            )
        elif review_status == "skipped_no_applicable_findings":
            warnings.append(
                "The automatic AI review was skipped because no specialist category matched "
                "the stored findings."
            )
        try:
            current_stage = "persist_final_status"
            if activity_persistence_failed:
                warnings.append(
                    "Some scan activity could not be saved; scan findings and review status "
                    "remain available."
                )
            await _finish_scan(app, UUID(state["scan_id"]), warnings)
        except Exception:
            try:
                await _mark_scan_failed(
                    app,
                    UUID(state["scan_id"]),
                    "Scan findings were saved, but the final review status could not be recorded.",
                )
            except Exception:
                pass
            await record_activity(
                "final_status:failed",
                "final_status",
                "failed",
                "Scan findings were saved, but the final scan status could not be recorded.",
                review_status="failed",
                error_summary="Final scan status persistence failed.",
            )
            return {"workflow_status": "failed"}
        final_status = (
            "partial"
            if review_status in {"incomplete", "failed", "not_configured"}
            else "completed"
        )
        await record_activity(
            "final_status:saved",
            "final_status",
            final_status,
            "Scan lifecycle status was saved."
            if final_status == "completed"
            else "Deterministic scan completed; automatic AI review is partial or unavailable.",
            finding_count=state.get("scan_summary", {}).get("finding_count")
            if isinstance(state.get("scan_summary", {}).get("finding_count"), int)
            else None,
            review_status=review_status,
        )
        if activity_persistence_failed and activity_warning not in warnings:
            warnings.append(activity_warning)
            try:
                await _finish_scan(app, UUID(state["scan_id"]), warnings)
            except Exception:
                pass
        return {
            "workflow_status": "incomplete"
            if review_status in {"incomplete", "failed", "not_configured"}
            else "completed",
            "warnings": warnings,
            "activity": state.get("activity", [])
            + [
                {
                    "stage": "persist_final_review",
                    "status": "completed",
                    "message": "The final scan lifecycle status was saved.",
                }
            ],
        }

    workflow = StateGraph(ScanWorkflowState)
    workflow.add_node("supervisor_initialize", supervisor_initialize)
    workflow.add_node("python_scan_and_persist", python_scan_and_persist)
    workflow.add_node("supervisor_route_review", supervisor_route_review)
    workflow.add_node("specialist_review", run_specialist_review)
    workflow.add_node("persist_final_status", persist_final_status)
    workflow.add_edge(START, "supervisor_initialize")
    workflow.add_edge("supervisor_initialize", "python_scan_and_persist")
    workflow.add_conditional_edges(
        "python_scan_and_persist",
        lambda state: "finalize" if state.get("workflow_status") == "failed" else "route",
        {"route": "supervisor_route_review", "finalize": "persist_final_status"},
    )
    workflow.add_conditional_edges(
        "supervisor_route_review",
        lambda state: (
            "finalize"
            if state.get("workflow_status") == "failed"
            else "specialist_review"
            if state.get("review_status") == "pending"
            else "finalize"
        ),
        {"specialist_review": "specialist_review", "finalize": "persist_final_status"},
    )
    workflow.add_edge("specialist_review", "persist_final_status")
    workflow.add_edge("persist_final_status", END)

    try:
        await workflow.compile().ainvoke({"scan_id": str(scan_id), "thread_id": str(scan_id)})
    except asyncio.CancelledError:
        if current_stage == "python_scanning":
            try:
                await _mark_scan_failed(app, scan_id, "The scan was interrupted during shutdown.")
            except Exception:
                pass
            await record_activity(
                "final_status:interrupted",
                "final_status",
                "failed",
                "The scan was interrupted before completion.",
                review_status="interrupted",
                error_summary="The backend stopped during scan execution.",
            )
        else:
            try:
                await _finish_scan(
                    app,
                    scan_id,
                    ["The automatic AI review was interrupted; deterministic findings are saved."],
                )
            except Exception:
                pass
            await record_activity(
                "final_status:review_interrupted",
                "final_status",
                "partial",
                "Deterministic findings were saved, but automatic review was interrupted.",
                review_status="interrupted",
                error_summary="The backend stopped during automatic review.",
            )
        raise
    except TimeoutError:
        try:
            await _mark_scan_failed(
                app,
                scan_id,
                "The scan exceeded its time limit. The imported source remains "
                "available for retry.",
            )
        except Exception:
            pass
        if owner_id is not None:
            await record_activity(
                "final_status:failed",
                "final_status",
                "failed",
                "The scan exceeded its configured time limit.",
                review_status="failed",
                error_summary="Analysis timed out before completion.",
            )
        return
    except Exception:
        try:
            await _mark_scan_failed(
                app, scan_id, "Analysis could not be completed. Review the scan warning and retry."
            )
        except Exception:
            pass
        if owner_id is not None:
            await record_activity(
                f"workflow_failed:{current_stage}",
                "final_status",
                "failed",
                "The scan workflow could not complete.",
                review_status="failed",
                error_summary="An internal scan workflow step failed.",
            )
        return
