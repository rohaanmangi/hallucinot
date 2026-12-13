"""Read-only ownership checks to run before completing the ownership migration."""

from dataclasses import dataclass

from sqlalchemy import create_engine, inspect, text

from app.core.config import get_settings


@dataclass(frozen=True)
class OwnershipSnapshot:
    owner_columns_present: bool
    users_table_present: bool
    projects: int
    scans: int
    projects_without_owner: int = 0
    scans_without_owner: int = 0
    scans_with_different_owner: int = 0
    projects_with_invalid_owner: int = 0
    scans_with_invalid_owner: int = 0
    scans_without_project: int = 0


@dataclass(frozen=True)
class PreflightResult:
    safe_to_finish_migration: bool
    issues: tuple[str, ...]
    next_step: str


def evaluate_ownership(snapshot: OwnershipSnapshot) -> PreflightResult:
    """Evaluate a database snapshot without changing schema or application data."""
    if not snapshot.owner_columns_present:
        if snapshot.projects or snapshot.scans:
            return PreflightResult(
                False,
                ("ownership columns are not installed while legacy projects/scans exist",),
                "Apply only the additive revision b7814d8ac019, then explicitly map every "
                "project to its intended user and assign the same owner to its scans. "
                "Run this preflight again before upgrading to head.",
            )
        return PreflightResult(
            True,
            (),
            "This is an empty installation; the ownership migration can be applied.",
        )

    issues: list[str] = []
    if not snapshot.users_table_present:
        issues.append("users table is missing")
    for count, description in (
        (snapshot.projects_without_owner, "projects have no owner"),
        (snapshot.scans_without_owner, "scans have no owner"),
        (snapshot.scans_with_different_owner, "scans have an owner different from their project"),
        (snapshot.projects_with_invalid_owner, "projects reference a missing user"),
        (snapshot.scans_with_invalid_owner, "scans reference a missing user"),
        (snapshot.scans_without_project, "scans reference a missing project"),
    ):
        if count:
            issues.append(f"{count} {description}")
    if issues:
        return PreflightResult(
            False,
            tuple(issues),
            "Choose and verify an explicit owner mapping for each legacy project, assign its "
            "scans to that same user, repair invalid references without deleting records, "
            "then run this preflight again. No records were changed.",
        )
    return PreflightResult(
        True,
        (),
        "Project and scan ownership is consistent; completing the ownership migration is safe.",
    )


def read_snapshot(connection) -> OwnershipSnapshot:
    inspector = inspect(connection)
    tables = set(inspector.get_table_names())
    if not {"projects", "scans"}.issubset(tables):
        return OwnershipSnapshot(False, "users" in tables, 0, 0)

    project_columns = {column["name"] for column in inspector.get_columns("projects")}
    scan_columns = {column["name"] for column in inspector.get_columns("scans")}
    if "owner_id" not in project_columns or "owner_id" not in scan_columns:
        projects, scans = connection.execute(
            text("SELECT (SELECT count(*) FROM projects), (SELECT count(*) FROM scans)")
        ).one()
        return OwnershipSnapshot(False, "users" in tables, projects, scans)

    users_present = "users" in tables
    projects_without_owner = connection.execute(
        text("SELECT count(*) FROM projects WHERE owner_id IS NULL")
    ).scalar_one()
    scans_without_owner = connection.execute(
        text("SELECT count(*) FROM scans WHERE owner_id IS NULL")
    ).scalar_one()
    scans_with_different_owner = connection.execute(
        text(
            "SELECT count(*) FROM scans s JOIN projects p ON p.id = s.project_id "
            "WHERE s.owner_id IS DISTINCT FROM p.owner_id"
        )
    ).scalar_one()
    scans_without_project = connection.execute(
        text(
            "SELECT count(*) FROM scans s LEFT JOIN projects p ON p.id=s.project_id "
            "WHERE p.id IS NULL"
        )
    ).scalar_one()
    projects_with_invalid_owner = 0
    scans_with_invalid_owner = 0
    if users_present:
        projects_with_invalid_owner = connection.execute(
            text(
                "SELECT count(*) FROM projects p LEFT JOIN users u ON u.id=p.owner_id "
                "WHERE p.owner_id IS NOT NULL AND u.id IS NULL"
            )
        ).scalar_one()
        scans_with_invalid_owner = connection.execute(
            text(
                "SELECT count(*) FROM scans s LEFT JOIN users u ON u.id=s.owner_id "
                "WHERE s.owner_id IS NOT NULL AND u.id IS NULL"
            )
        ).scalar_one()
    projects, scans = connection.execute(
        text("SELECT (SELECT count(*) FROM projects), (SELECT count(*) FROM scans)")
    ).one()
    return OwnershipSnapshot(
        owner_columns_present=True,
        users_table_present=users_present,
        projects=projects,
        scans=scans,
        projects_without_owner=projects_without_owner,
        scans_without_owner=scans_without_owner,
        scans_with_different_owner=scans_with_different_owner,
        projects_with_invalid_owner=projects_with_invalid_owner,
        scans_with_invalid_owner=scans_with_invalid_owner,
        scans_without_project=scans_without_project,
    )


def main() -> int:
    """Run the read-only preflight using the configured application database URL."""
    settings = get_settings()
    engine = create_engine(settings.database_url.get_secret_value(), hide_parameters=True)
    try:
        with engine.connect() as connection:
            snapshot = read_snapshot(connection)
    except Exception as error:
        print(
            "Ownership preflight could not inspect the database "
            f"({type(error).__name__}). Check connectivity and retry; no records were changed."
        )
        return 2
    finally:
        engine.dispose()

    result = evaluate_ownership(snapshot)
    if result.issues:
        print("Ownership preflight blocked:")
        for issue in result.issues:
            print(f"- {issue}")
    else:
        print("Ownership preflight passed.")
    print(result.next_step)
    return 0 if result.safe_to_finish_migration else 1


if __name__ == "__main__":
    raise SystemExit(main())
