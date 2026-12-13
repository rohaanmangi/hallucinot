"""Build compact, status-based scan coverage summaries."""

from collections.abc import Mapping, Sequence

CATEGORY_IDS = (
    "code_quality",
    "security",
    "prompt_injection",
    "agent_safety",
    "evaluation_testing",
)
CHECK_STATUSES = {"completed", "skipped", "failed", "not_applicable"}


def make_check(
    check_id: str,
    name: str,
    categories: Sequence[str],
    status: str,
    explanation: str,
) -> dict[str, object]:
    if status not in CHECK_STATUSES:
        raise ValueError(f"Unsupported coverage status: {status}")
    return {
        "id": check_id,
        "name": name,
        "categories": list(categories),
        "status": status,
        "explanation": explanation,
    }


def _summary_status(statuses: Sequence[str]) -> str:
    applicable = [status for status in statuses if status != "not_applicable"]
    if not applicable:
        return "not_applicable" if statuses else "unknown"
    if all(status == "completed" for status in applicable):
        return "completed"
    if "completed" in applicable:
        return "partial"
    if "failed" in applicable:
        return "failed"
    if "skipped" in applicable:
        return "skipped"
    return "unknown"


def build_coverage(
    checks: list[dict[str, object]],
    findings_by_category: Mapping[str, int],
    *,
    files: dict[str, int],
    dependencies_audited: int,
    tools: dict[str, str],
    limitations: list[str],
) -> dict[str, object]:
    categories: dict[str, dict[str, object]] = {}
    for category in CATEGORY_IDS:
        category_checks = [check for check in checks if category in check["categories"]]
        categories[category] = {
            "status": _summary_status([str(check["status"]) for check in category_checks]),
            "findings": findings_by_category.get(category, 0),
            "checks": [str(check["id"]) for check in category_checks],
        }
    return {
        "schema_version": 1,
        "detail_available": True,
        "overall_status": _summary_status([str(check["status"]) for check in checks]),
        "categories": categories,
        "checks": checks,
        "files": files,
        "dependencies_audited": dependencies_audited,
        "tools": tools,
        "limitations": limitations,
    }
