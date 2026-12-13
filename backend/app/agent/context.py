"""Build a compact, question-aware context for specialist model requests."""

import json
import re
from dataclasses import dataclass
from typing import TypedDict

from app.agent.state import ScanFinding
from app.analysis.redaction import redact_sensitive_text

DEFAULT_FINDING_CONTEXT_MAX_BYTES = 8 * 1024
MIN_FINDING_CONTEXT_MAX_BYTES = 1024
TRUNCATION_MARKER = " …[truncated]"

FIELD_LIMITS = {
    "id": 64,
    "rule_id": 120,
    "title": 180,
    "severity": 16,
    "category": 40,
    "file_path": 512,
    "classification": 40,
    "description": 900,
    "remediation": 700,
    "evidence": 800,
}
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
UUID_PATTERN = re.compile(
    r"(?<![0-9a-f])(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?![0-9a-f])",
    re.IGNORECASE,
)
RULE_PATTERN = re.compile(
    r"(?<![\w.-])(?:[A-Za-z][\w-]*\.)+[A-Za-z0-9][\w.-]*|(?<!\w)[A-Za-z]\d{2,5}(?!\w)"
)
PATH_PATTERN = re.compile(
    r"(?<![\w.-])(?:[\w.-]+[/\\])*[\w.-]+\.[A-Za-z0-9]{1,8}(?::(?P<line>\d+))?"
)
WORD_PATTERN = re.compile(r"[a-z0-9_]{2,}", re.IGNORECASE)
STOP_WORDS = {
    "about",
    "after",
    "also",
    "and",
    "are",
    "code",
    "could",
    "explain",
    "finding",
    "from",
    "high",
    "issue",
    "issues",
    "its",
    "low",
    "medium",
    "please",
    "project",
    "risk",
    "security",
    "show",
    "that",
    "the",
    "this",
    "what",
    "with",
}


class ContextMetadata(TypedDict):
    context_limited: bool
    findings_available: int
    findings_included: int
    findings_omitted: int
    findings_truncated: int
    requested_finding_unfit: bool
    max_bytes: int
    serialized_bytes: int


class FindingContextEnvelope(TypedDict):
    findings: list[dict[str, object]]
    context: ContextMetadata


@dataclass(frozen=True)
class FindingContext:
    serialized: str
    metadata: ContextMetadata


def _tokens(value: str) -> set[str]:
    return {token.casefold() for token in WORD_PATTERN.findall(value)} - STOP_WORDS


def _truncate(value: object, limit: int) -> tuple[str, bool]:
    text = redact_sensitive_text(str(value)) if value is not None else ""
    if len(text) <= limit:
        return text, False
    return text[: limit - len(TRUNCATION_MARKER)] + TRUNCATION_MARKER, True


def _project_finding(finding: ScanFinding) -> tuple[dict[str, object], bool]:
    projected: dict[str, object] = {}
    truncated_fields: list[str] = []
    for field, limit in FIELD_LIMITS.items():
        value = finding.get(field)
        if field in {
            "id",
            "rule_id",
            "title",
            "severity",
            "category",
            "classification",
            "description",
            "remediation",
            "evidence",
        }:
            projected[field], was_truncated = _truncate(value, limit)
            if was_truncated:
                truncated_fields.append(field)
        elif field == "file_path":
            if value is None:
                projected[field] = None
            else:
                projected[field], was_truncated = _truncate(value, limit)
                if was_truncated:
                    truncated_fields.append(field)
    projected["start_line"] = finding.get("start_line")
    projected["end_line"] = finding.get("end_line")
    if truncated_fields:
        projected["truncated_fields"] = truncated_fields
    return projected, bool(truncated_fields)


def _query_targets(question: str) -> tuple[set[str], set[str], list[tuple[str, int | None]]]:
    ids = {match.casefold() for match in UUID_PATTERN.findall(question)}
    rules = {match.casefold() for match in RULE_PATTERN.findall(question)}
    paths: list[tuple[str, int | None]] = []
    for match in PATH_PATTERN.finditer(question):
        raw_path = match.group(0)
        line_text = match.group("line")
        path = raw_path.rsplit(":", 1)[0] if line_text else raw_path
        paths.append((path.replace("\\", "/").casefold(), int(line_text) if line_text else None))
    return ids, rules, paths


def _rule_matches(finding_rule: str, requested_rule: str) -> bool:
    target = requested_rule.casefold()
    candidate = finding_rule.casefold()
    if candidate == target:
        return True
    return bool(re.fullmatch(r"[a-z]\d{2,5}", target) and candidate.rsplit(".", 1)[-1] == target)


def _path_matches(finding: ScanFinding, targets: list[tuple[str, int | None]]) -> bool:
    finding_path = (finding.get("file_path") or "").replace("\\", "/").casefold()
    if not finding_path:
        return False
    start = finding.get("start_line")
    end = finding.get("end_line") or start
    for path, line in targets:
        same_path = finding_path == path or finding_path.endswith(f"/{path}")
        if same_path and (line is None or (start is not None and start <= line <= (end or start))):
            return True
    return False


def _priority(
    finding: ScanFinding,
    original_index: int,
    question: str,
    targets: tuple[set[str], set[str], list[tuple[str, int | None]]],
) -> tuple[int, int, int, int, int, int]:
    ids, rules, paths = targets
    finding_id = str(finding.get("id", "")).casefold()
    rule_id = str(finding.get("rule_id", ""))
    title = str(finding.get("title", ""))
    explicit_id = int(finding_id in ids)
    explicit_rule = int(any(_rule_matches(rule_id, rule) for rule in rules))
    explicit_path = int(_path_matches(finding, paths))
    title_overlap = len(_tokens(question) & _tokens(f"{title} {rule_id}"))
    severity = SEVERITY_ORDER.get(str(finding.get("severity", "")).casefold(), 0)
    return explicit_id, explicit_rule, explicit_path, title_overlap, severity, -original_index


def _serialize_envelope(
    items: list[dict[str, object]],
    *,
    available: int,
    truncated: int,
    requested_unfit: bool,
    max_bytes: int,
) -> str:
    omitted = available - len(items)
    limited = omitted > 0 or truncated > 0 or requested_unfit
    envelope: FindingContextEnvelope = {
        "findings": items,
        "context": {
            "context_limited": limited,
            "findings_available": available,
            "findings_included": len(items),
            "findings_omitted": omitted,
            "findings_truncated": truncated,
            "requested_finding_unfit": requested_unfit,
            "max_bytes": max_bytes,
            "serialized_bytes": 0,
        },
    }
    for _ in range(4):
        serialized = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
        actual_bytes = len(serialized.encode("utf-8"))
        if envelope["context"]["serialized_bytes"] == actual_bytes:
            return serialized
        envelope["context"]["serialized_bytes"] = actual_bytes
    return json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))


def build_finding_context(
    findings: list[ScanFinding], question: str, max_bytes: int = DEFAULT_FINDING_CONTEXT_MAX_BYTES
) -> FindingContext:
    """Select and serialize a prioritized subset within an exact UTF-8 byte budget."""
    if max_bytes < MIN_FINDING_CONTEXT_MAX_BYTES:
        raise ValueError(f"max_bytes must be at least {MIN_FINDING_CONTEXT_MAX_BYTES} bytes")

    targets = _query_targets(question)
    ordered = sorted(
        enumerate(findings),
        key=lambda pair: _priority(pair[1], pair[0], question, targets),
        reverse=True,
    )
    target_ids, target_rules, target_paths = targets
    projected: list[tuple[ScanFinding, dict[str, object], bool, bool]] = []
    for _index, finding in ordered:
        item, truncated = _project_finding(finding)
        rule_id = str(finding.get("rule_id", ""))
        explicitly_requested = (
            str(finding.get("id", "")).casefold() in target_ids
            or any(_rule_matches(rule_id, rule) for rule in target_rules)
            or _path_matches(finding, target_paths)
        )
        projected.append((finding, item, truncated, explicitly_requested))

    included: list[dict[str, object]] = []
    included_truncated = 0
    requested_unfit = False
    for _finding, item, was_truncated, explicitly_requested in projected:
        trial_items = [*included, item]
        trial_truncated = included_truncated + int(was_truncated)
        trial = _serialize_envelope(
            trial_items,
            available=len(findings),
            truncated=trial_truncated,
            requested_unfit=False,
            max_bytes=max_bytes,
        )
        if len(trial.encode("utf-8")) <= max_bytes:
            included.append(item)
            included_truncated = trial_truncated
        elif explicitly_requested:
            requested_unfit = True

    serialized = _serialize_envelope(
        included,
        available=len(findings),
        truncated=included_truncated,
        requested_unfit=requested_unfit,
        max_bytes=max_bytes,
    )
    # The configured minimum is large enough for the metadata envelope. Keep a
    # defensive fallback so malformed configuration never emits oversized JSON.
    if len(serialized.encode("utf-8")) > max_bytes:
        serialized = _serialize_envelope(
            [],
            available=len(findings),
            truncated=0,
            requested_unfit=bool(findings),
            max_bytes=max_bytes,
        )
    metadata = json.loads(serialized)["context"]
    return FindingContext(serialized=serialized, metadata=metadata)
