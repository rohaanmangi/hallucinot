"""Safely inspect and optionally remove project-owned HalluciNot demo data.

Run from backend: ``uv run python -m scripts.clean_demo_data``.
The script prints a scope report and requires an exact confirmation phrase.
"""

import asyncio
import sys
from collections import Counter

from sqlalchemy import text

from app.core.config import get_settings
from app.core.database import create_engine
from app.projects.importers import project_source_directory, remove_project_source


async def main() -> None:
    settings = get_settings()
    engine = create_engine(settings)
    try:
        async with engine.connect() as connection:
            counts = {}
            for table in (
                "users",
                "user_sessions",
                "login_attempts",
                "projects",
                "scans",
                "findings",
            ):
                counts[table] = await connection.scalar(text(f"SELECT count(*) FROM {table}"))
            scan_uuids = list((await connection.scalars(text("SELECT id FROM scans"))).all())
            project_ids = list((await connection.scalars(text("SELECT id FROM projects"))).all())
            scan_ids = [str(value) for value in scan_uuids]
            schema = await connection.scalar(text("SELECT current_schema()"))
            project_storage_keys = list(
                (
                    await connection.scalars(
                        text("SELECT storage_key FROM projects WHERE storage_key IS NOT NULL")
                    )
                ).all()
            )
            source_paths = [
                path
                for key in project_storage_keys
                if (path := project_source_directory(settings, key)) is not None
            ]
            report_tables = await connection.scalars(
                text(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema=:s "
                    "AND table_name ILIKE '%report%'"
                ),
                {"s": schema},
            )
            report_tables = list(report_tables.all())
            report_counts = {
                table: await connection.scalar(text(f'SELECT count(*) FROM "{table}"'))
                for table in report_tables
            }

        # Inspect existing checkpoint tables directly. Opening the application's
        # checkpointer calls setup(), which can create or migrate those tables.
        threads = set()
        checkpoint_counts = Counter()
        async with engine.connect() as connection:
            checkpoint_table = await connection.scalar(
                text("SELECT to_regclass(:name)"), {"name": f"{schema}.checkpoints"}
            )
            if checkpoint_table and scan_ids:
                checkpoint_rows = await connection.execute(
                    text(
                        f'SELECT DISTINCT thread_id FROM "{schema}"."checkpoints" '
                        "WHERE checkpoint #>> '{channel_values,scan_id}' = ANY(:scan_ids) "
                        "OR thread_id = ANY(:activity_threads)"
                    ),
                    {
                        "scan_ids": scan_ids,
                        "activity_threads": [f"scan-activity:{scan_id}" for scan_id in scan_ids],
                    },
                )
                threads = {row[0] for row in checkpoint_rows.all()}
            for table in ("checkpoints", "checkpoint_blobs", "checkpoint_writes"):
                exists = await connection.scalar(
                    text("SELECT to_regclass(:name)"), {"name": f"{schema}.{table}"}
                )
                if exists and threads:
                    checkpoint_counts[table] = await connection.scalar(
                        text(
                            f'SELECT count(*) FROM "{schema}"."{table}" WHERE thread_id = ANY(:ids)'
                        ),
                        {"ids": list(threads)},
                    )
        print("HalluciNot demo cleanup scope (read-only preview)")
        print(f"Projects: {counts['projects']} ({len(project_ids)} IDs)")
        print(f"Scans: {counts['scans']} ({len(scan_ids)} IDs)")
        print(f"Findings: {counts['findings']}")
        print(f"Imported project source directories: {len(source_paths)}")
        print(
            f"Scan-specific checkpoint threads: {len(threads)}; "
            f"checkpoint rows: {dict(checkpoint_counts)}"
        )
        print(f"Report tables: {report_counts or 'none in application schema'}")
        print(
            f"Preserved users: {counts['users']}; sessions: {counts['user_sessions']}; "
            f"login attempts: {counts['login_attempts']}"
        )
        if not project_ids:
            print("No project records to delete.")
            return
        try:
            answer = input("Type DELETE HALLUCINOT PROJECT DATA to continue: ")
        except EOFError:
            answer = ""
        if answer != "DELETE HALLUCINOT PROJECT DATA":
            print("Cancelled; no application records changed.")
            return

        async with engine.begin() as connection:
            # Delete only checkpoint rows whose thread IDs were validated above.
            if threads:
                ids = list(threads)
                for table in ("checkpoint_writes", "checkpoint_blobs", "checkpoints"):
                    if checkpoint_counts.get(table) is not None:
                        await connection.execute(
                            text(f'DELETE FROM "{schema}"."{table}" WHERE thread_id = ANY(:ids)'),
                            {"ids": ids},
                        )
            if scan_uuids:
                for table in report_tables:
                    columns = await connection.execute(
                        text(
                            "SELECT column_name FROM information_schema.columns "
                            "WHERE table_schema=:s AND table_name=:t"
                        ),
                        {"s": schema, "t": table},
                    )
                    names = {row[0] for row in columns}
                    if "scan_id" in names:
                        qualified_table = f'"{schema}"."{table}"'
                        await connection.execute(
                            text(f"DELETE FROM {qualified_table} WHERE scan_id = ANY(:ids)"),
                            {"ids": scan_uuids},
                        )
                await connection.execute(
                    text("DELETE FROM findings WHERE scan_id = ANY(:ids)"),
                    {"ids": scan_uuids},
                )
                await connection.execute(
                    text("DELETE FROM scans WHERE id = ANY(:ids)"), {"ids": scan_uuids}
                )
            await connection.execute(
                text("DELETE FROM projects WHERE id = ANY(:ids)"), {"ids": project_ids}
            )
        for source_path in source_paths:
            # Only remove validated directories referenced by the targeted projects.
            remove_project_source(settings, source_path.name)
        print("Deletion committed.")
        async with engine.connect() as connection:
            remaining = {
                table: await connection.scalar(text(f"SELECT count(*) FROM {table}"))
                for table in ("projects", "scans", "findings")
            }
            preserved = {
                table: await connection.scalar(text(f"SELECT count(*) FROM {table}"))
                for table in ("users", "user_sessions", "login_attempts")
            }
            print(f"Verified remaining project data: {remaining}")
            print(f"Verified preserved authentication records: {preserved}")
            if threads:
                ids = list(threads)
                remaining_threads = await connection.scalar(
                    text(
                        f'SELECT count(DISTINCT thread_id) FROM "{schema}"."checkpoints" '
                        "WHERE thread_id = ANY(:ids)"
                    ),
                    {"ids": ids},
                )
                print(f"Verified remaining targeted checkpoint threads: {remaining_threads}")
                for table in checkpoint_counts:
                    qualified_table = f'"{schema}"."{table}"'
                    remaining_count = await connection.scalar(
                        text(f"SELECT count(*) FROM {qualified_table} WHERE thread_id = ANY(:ids)"),
                        {"ids": ids},
                    )
                    print(
                        f"Verified remaining {table} rows for targeted threads: {remaining_count}"
                    )
                    global_count = await connection.scalar(
                        text(f"SELECT count(*) FROM {qualified_table}")
                    )
                    print(f"Preserved global {table} rows (all threads): {global_count}")
            for table in report_tables:
                if "scan_id" in {
                    row[0]
                    for row in (
                        await connection.execute(
                            text(
                                "SELECT column_name FROM information_schema.columns "
                                "WHERE table_schema=:s AND table_name=:t"
                            ),
                            {"s": schema, "t": table},
                        )
                    ).all()
                }:
                    qualified_table = f'"{schema}"."{table}"'
                    remaining_count = await connection.scalar(
                        text(f"SELECT count(*) FROM {qualified_table}")
                    )
                    print(f"Verified remaining {table}: {remaining_count}")
            print(
                "Verified remaining imported source directories: "
                f"{sum(path.exists() for path in source_paths)}"
            )
    finally:
        await engine.dispose()


if __name__ == "__main__":
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    asyncio.run(main())
