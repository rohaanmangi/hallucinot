import asyncio
from datetime import UTC, datetime
from uuid import UUID

from fastapi import FastAPI

from app.analysis.engine import analyze_project
from app.db.models.finding import Finding
from app.db.models.project import Project
from app.db.models.scan import Scan
from app.projects.importers import project_source_directory, remove_project_source


def enqueue_scan(app: FastAPI, scan_id: UUID) -> None:
    task = asyncio.create_task(execute_scan(app, scan_id), name=f"scan-{scan_id}")
    app.state.scan_tasks[scan_id] = task
    task.add_done_callback(lambda _task: app.state.scan_tasks.pop(scan_id, None))


async def _mark_scan_failed(app: FastAPI, scan_id: UUID, message: str) -> None:
    async with app.state.session_factory() as session:
        scan = await session.get(Scan, scan_id)
        if scan is None:
            return
        scan.status = "interrupted" if "interrupted" in message.casefold() else "failed"
        scan.error_summary = message
        scan.completed_at = datetime.now(UTC)
        await session.commit()


async def execute_scan(app: FastAPI, scan_id: UUID) -> None:
    async with app.state.scan_semaphore:
        settings = app.state.settings
        storage_key: str | None = None
        source_root = None
        try:
            async with app.state.session_factory() as session:
                scan = await session.get(Scan, scan_id)
                if scan is None:
                    return
                project = await session.get(Project, scan.project_id)
                if project is None:
                    scan.status = "failed"
                    scan.error_summary = "The project record is unavailable."
                    scan.completed_at = datetime.now(UTC)
                    await session.commit()
                    return
                source_root = project_source_directory(settings, project.storage_key)
                storage_key = project.storage_key
                if source_root is None:
                    scan.status = "failed"
                    scan.error_summary = (
                        "The imported source is unavailable; import the project again."
                    )
                    scan.completed_at = datetime.now(UTC)
                    await session.commit()
                    return
                scan.status = "running"
                scan.started_at = datetime.now(UTC)
                scan.coverage = {"stage": "inventory"}
                scan.warnings = []
                await session.commit()

            result = await asyncio.wait_for(
                asyncio.to_thread(analyze_project, source_root, settings),
                timeout=settings.scan_timeout_seconds,
            )

            async with app.state.session_factory() as session:
                scan = await session.get(Scan, scan_id)
                if scan is None:
                    return
                project = await session.get(Project, scan.project_id)
                if project is None:
                    scan.status = "failed"
                    scan.error_summary = "The project record is unavailable."
                    scan.completed_at = datetime.now(UTC)
                    await session.commit()
                    return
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
                project.detected_frameworks = result.detected_frameworks
                project.storage_key = None
                scan.analyzer_version = "0.1.0"
                scan.tool_versions = result.tool_versions
                scan.coverage = result.coverage
                scan.warnings = result.warnings
                scan.status = "completed_with_warnings" if result.warnings else "completed"
                scan.error_summary = None
                scan.completed_at = datetime.now(UTC)
                await session.commit()
            await asyncio.to_thread(remove_project_source, settings, storage_key)
        except asyncio.CancelledError:
            try:
                await _mark_scan_failed(app, scan_id, "The scan was interrupted during shutdown.")
            except Exception:
                pass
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
        except Exception:
            try:
                await _mark_scan_failed(
                    app,
                    scan_id,
                    "Analysis could not be completed. Review the scan warning and retry.",
                )
            except Exception:
                pass
