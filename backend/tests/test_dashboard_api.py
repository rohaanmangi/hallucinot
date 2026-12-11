from app.modules.dashboard.router import dashboard_summary


class CountSession:
    def __init__(self, counts: list[int]) -> None:
        self.counts = iter(counts)

    async def scalar(self, _statement):
        return next(self.counts)


async def test_dashboard_summary_uses_database_counts() -> None:
    result = await dashboard_summary(CountSession([12, 2, 8]))

    assert result == {
        "projects_total": 12,
        "scans_in_progress": 2,
        "scans_completed": 8,
    }
