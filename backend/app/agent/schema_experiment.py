"""Offline-testable, opt-in comparison of specialist structured-output schemas.

This module is deliberately not wired into the production graph or API. It performs
one specialist comparison only when explicitly called by a developer.
"""

from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel

from app.agent.provider import invoke_provider
from app.agent.schemas import SpecialistAnalysis, validate_specialist_analysis

EXPERIMENT_SPECIALIST_JSON_SCHEMA: dict[str, object] = {
    "title": "SimplifiedSpecialistAnalysis",
    "type": "object",
    "properties": {
        "observations": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string"},
                    "explanation": {"type": "string"},
                    "practical_impact": {"type": "string"},
                    "recommendations": {"type": "array", "items": {"type": "string"}},
                    "uncertainty": {"type": "string"},
                },
                "required": [
                    "finding_id",
                    "explanation",
                    "practical_impact",
                    "recommendations",
                    "uncertainty",
                ],
            },
        },
        "general_recommendations": {"type": "array", "items": {"type": "string"}},
        "limitations": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["observations", "general_recommendations", "limitations"],
}


@dataclass(frozen=True)
class SchemaAttempt:
    schema: Literal["production", "simplified"]
    status: Literal["completed", "incomplete"]
    analysis: SpecialistAnalysis | None = None
    failure_stage: (
        Literal["provider_request", "structured_output_or_local_validation", "evidence_validation"]
        | None
    ) = None
    error_type: str | None = None
    http_status: int | None = None


@dataclass(frozen=True)
class SchemaComparison:
    production: SchemaAttempt
    simplified: SchemaAttempt | None


def _http_status(error: BaseException) -> int | None:
    current: BaseException | None = error
    visited: set[int] = set()
    while current is not None and id(current) not in visited and len(visited) < 8:
        visited.add(id(current))
        status = getattr(current, "status_code", None)
        if status is None:
            status = getattr(getattr(current, "response", None), "status_code", None)
        if isinstance(status, int) and 100 <= status <= 599:
            return status
        current = current.__cause__ or current.__context__
    return None


def _attempt(model, schema, schema_name, messages, retrieved_findings) -> SchemaAttempt:
    try:
        result = invoke_provider(
            model.with_structured_output(schema), messages, retry_rate_limits=False
        )
    except Exception as error:
        http_status = _http_status(error)
        return SchemaAttempt(
            schema=schema_name,
            status="incomplete",
            failure_stage=(
                "provider_request"
                if http_status is not None
                else "structured_output_or_local_validation"
            ),
            error_type=type(error).__name__,
            http_status=http_status,
        )

    try:
        candidate = result.model_dump(mode="python") if isinstance(result, BaseModel) else result
        strict_analysis = SpecialistAnalysis.model_validate(candidate)
    except Exception as error:
        return SchemaAttempt(
            schema=schema_name,
            status="incomplete",
            failure_stage="structured_output_or_local_validation",
            error_type=type(error).__name__,
        )
    try:
        validated = validate_specialist_analysis(strict_analysis, retrieved_findings)
    except Exception as error:
        return SchemaAttempt(
            schema=schema_name,
            status="incomplete",
            failure_stage="evidence_validation",
            error_type=type(error).__name__,
        )
    return SchemaAttempt(schema=schema_name, status="completed", analysis=validated)


def compare_specialist_schemas(model, messages, retrieved_findings) -> SchemaComparison:
    """Compare existing and simplified schemas for one specialist request.

    No routing, retrieval, synthesis, or production graph behavior is invoked. Each
    result is locally checked against the unchanged production contract and evidence.
    """
    production = _attempt(model, SpecialistAnalysis, "production", messages, retrieved_findings)
    if not (
        production.status == "incomplete"
        and production.failure_stage == "provider_request"
        and production.http_status == 400
    ):
        return SchemaComparison(production=production, simplified=None)

    simplified = _attempt(
        model,
        EXPERIMENT_SPECIALIST_JSON_SCHEMA,
        "simplified",
        messages,
        retrieved_findings,
    )
    return SchemaComparison(production=production, simplified=simplified)
