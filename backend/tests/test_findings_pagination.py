from types import SimpleNamespace
from unittest.mock import AsyncMock
from uuid import uuid4

from sqlalchemy.dialects import postgresql

from app.scans.findings import findings_summary, list_findings


def make_request():
    return SimpleNamespace(state=SimpleNamespace(auth_user=SimpleNamespace(id=uuid4())))


async def test_findings_endpoint_applies_offset_for_complete_result_paging():
    session = SimpleNamespace(
        get=AsyncMock(return_value=object()),
        scalar=AsyncMock(return_value=uuid4()),
        scalars=AsyncMock(return_value=[]),
    )

    result = await list_findings(
        scan_id=uuid4(),
        request=make_request(),
        session=session,
        category=None,
        severity=None,
        classification=None,
        limit=500,
        offset=500,
    )

    statement = session.scalars.await_args.args[0]
    compiled = str(statement.compile(dialect=postgresql.dialect()))

    assert result == []
    assert "LIMIT" in compiled
    assert "OFFSET" in compiled
    assert statement._limit_clause.value == 500
    assert statement._offset_clause.value == 500


async def test_findings_endpoint_applies_combined_category_and_severity_filters():
    session = SimpleNamespace(
        get=AsyncMock(return_value=object()),
        scalar=AsyncMock(return_value=uuid4()),
        scalars=AsyncMock(return_value=[]),
    )
    await list_findings(
        scan_id=uuid4(),
        request=make_request(),
        session=session,
        category="ai_agent_safety",
        severity="medium",
        classification=None,
        limit=50,
        offset=0,
    )
    statement = session.scalars.await_args.args[0]
    compiled = str(statement.compile(dialect=postgresql.dialect()))
    assert "findings.category IN" in compiled
    assert "findings.severity =" in compiled


async def test_findings_endpoint_searches_entire_filtered_scan_and_supports_safe_sort_order():
    session = SimpleNamespace(
        scalar=AsyncMock(return_value=uuid4()),
        scalars=AsyncMock(return_value=[]),
    )
    await list_findings(
        scan_id=uuid4(),
        request=make_request(),
        session=session,
        category="security",
        severity=None,
        classification=None,
        search="sha1_%",
        sort="title",
        limit=50,
        offset=0,
    )
    statement = session.scalars.await_args.args[0]
    compiled = str(statement.compile(dialect=postgresql.dialect()))

    assert "findings.category =" in compiled
    assert "ILIKE" in compiled
    assert "lower(findings.title)" in compiled
    params = statement.compile(dialect=postgresql.dialect()).params
    assert r"%sha1\_\%%" in params.values()


async def test_filtered_findings_summary_returns_grouped_counts_and_zero_severities():
    scan_id = uuid4()
    session = SimpleNamespace(
        get=AsyncMock(return_value=object()),
        scalar=AsyncMock(return_value=uuid4()),
        execute=AsyncMock(
            return_value=SimpleNamespace(all=lambda: [("agent_safety", "medium", 2)])
        ),
    )
    summary = await findings_summary(
        scan_id, make_request(), session, category="ai_agent_safety", severity="medium"
    )
    statement = session.execute.await_args.args[0]
    compiled = str(statement.compile(dialect=postgresql.dialect()))
    assert "findings.category IN" in compiled
    assert "findings.severity =" in compiled
    assert summary["total"] == 2
    assert summary["by_severity"] == {"critical": 0, "high": 0, "medium": 2, "low": 0, "info": 0}
    assert summary["by_category"] == {"agent_safety": 2}
    assert summary["by_category_severity"]["agent_safety"]["medium"] == 2


async def test_filtered_findings_summary_applies_search_to_all_counts():
    session = SimpleNamespace(
        scalar=AsyncMock(return_value=uuid4()),
        execute=AsyncMock(return_value=SimpleNamespace(all=lambda: [("security", "high", 1)])),
    )
    summary = await findings_summary(
        uuid4(), make_request(), session, category=None, severity=None, search="B324"
    )
    statement = session.execute.await_args.args[0]
    compiled = str(statement.compile(dialect=postgresql.dialect()))

    assert "ILIKE" in compiled
    assert summary["total"] == 1
    assert summary["by_severity"]["high"] == 1
