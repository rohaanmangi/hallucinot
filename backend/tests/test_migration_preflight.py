import pytest

from app.migration_preflight import OwnershipSnapshot, evaluate_ownership


def test_clean_install_is_safe_to_migrate():
    result = evaluate_ownership(OwnershipSnapshot(False, False, 0, 0))

    assert result.safe_to_finish_migration
    assert result.issues == ()


@pytest.mark.parametrize(
    ("snapshot", "expected"),
    [
        (
            OwnershipSnapshot(False, False, 2, 1),
            "ownership columns are not installed while legacy projects/scans exist",
        ),
        (OwnershipSnapshot(True, True, 1, 0, projects_without_owner=1), "projects have no owner"),
        (OwnershipSnapshot(True, True, 1, 1, scans_without_owner=1), "scans have no owner"),
        (
            OwnershipSnapshot(True, True, 1, 1, scans_with_different_owner=1),
            "scans have an owner different from their project",
        ),
        (
            OwnershipSnapshot(True, True, 1, 1, projects_with_invalid_owner=1),
            "projects reference a missing user",
        ),
        (
            OwnershipSnapshot(True, True, 1, 1, scans_with_invalid_owner=1),
            "scans reference a missing user",
        ),
        (
            OwnershipSnapshot(True, True, 1, 1, scans_without_project=1),
            "scans reference a missing project",
        ),
        (OwnershipSnapshot(True, False, 1, 0), "users table is missing"),
    ],
)
def test_unsafe_legacy_states_are_blocked_without_assigning_owners(snapshot, expected):
    result = evaluate_ownership(snapshot)

    assert not result.safe_to_finish_migration
    assert any(expected in issue for issue in result.issues)
    assert "map" in result.next_step


def test_existing_correctly_owned_database_is_safe():
    result = evaluate_ownership(OwnershipSnapshot(True, True, 2, 4))

    assert result.safe_to_finish_migration
    assert result.issues == ()
