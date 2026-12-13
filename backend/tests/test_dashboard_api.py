from types import SimpleNamespace
from uuid import uuid4

from app.modules.dashboard.router import dashboard_summary


class CountSession:
    def __init__(self, counts: list[int]) -> None:
        self.counts = iter(counts)

    async def scalar(self, _statement):
        return next(self.counts)


async def test_dashboard_summary_uses_database_counts() -> None:
    request = SimpleNamespace(state=SimpleNamespace(auth_user=SimpleNamespace(id=uuid4())))
    result = await dashboard_summary(request, CountSession([12, 2, 8, 69, 3]))

    assert result == {
        "projects_total": 12,
        "scans_in_progress": 2,
        "scans_completed": 8,
        "findings_total": 69,
        "high_priority_findings": 3,
    }
