from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from app.agent.schema_experiment import (
    EXPERIMENT_SPECIALIST_JSON_SCHEMA,
    compare_specialist_schemas,
)
from app.agent.schemas import SpecialistAnalysis


def _finding(identifier=None):
    return {
        "id": str(identifier or uuid4()),
        "category": "security",
        "rule_id": "python.dynamic-evaluation",
        "title": "Dynamic evaluation",
        "severity": "high",
        "file_path": "agent.py",
        "start_line": 12,
    }


def _analysis(identifier, **changes):
    return {
        "observations": [
            {
                "finding_id": str(identifier),
                "explanation": "Stored evidence identifies a code pattern.",
                "practical_impact": "Review the input before use.",
                "recommendations": ["Validate the value."],
                "uncertainty": "moderate",
            }
        ],
        "general_recommendations": [],
        "limitations": [],
        **changes,
    }


class FakeRunnable:
    def __init__(self, result, model):
        self.result = result
        self.model = model

    def invoke(self, _messages):
        self.model.provider_calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


class FakeModel:
    def __init__(self, results):
        self.results = iter(results)
        self.schemas = []
        self.provider_calls = 0

    def with_structured_output(self, schema):
        self.schemas.append(schema)
        return FakeRunnable(next(self.results), self)


class FakeBadRequest(Exception):
    status_code = 400


def test_schema_experiment_compares_one_specialist_without_changing_production_schema():
    finding = _finding()
    value = _analysis(finding["id"])
    model = FakeModel([value])

    result = compare_specialist_schemas(model, ["synthetic test messages"], [finding])

    assert result.production.status == "completed"
    assert result.simplified is None
    assert model.schemas == [SpecialistAnalysis]
    assert model.provider_calls == 1
    assert result.production.analysis.observations[0].finding_id == UUID(finding["id"])


def test_experiment_schema_omits_provider_constraints_but_keeps_required_fields():
    serialized = str(EXPERIMENT_SPECIALIST_JSON_SCHEMA)
    for unsupported_feature in (
        "$ref",
        "format",
        "enum",
        "minLength",
        "maxLength",
        "maxItems",
        "additionalProperties",
    ):
        assert unsupported_feature not in serialized
    observations = EXPERIMENT_SPECIALIST_JSON_SCHEMA["properties"]["observations"]
    assert "finding_id" in observations["items"]["required"]


@pytest.mark.parametrize(
    ("invalid_value", "expected_stage", "expected_exception"),
    [
        (
            _analysis("not-a-uuid"),
            "structured_output_or_local_validation",
            ValidationError.__name__,
        ),
        (
            _analysis(str(uuid4()), unexpected_field="must be rejected locally"),
            "structured_output_or_local_validation",
            ValidationError.__name__,
        ),
        (
            None,
            "evidence_validation",
            "ValueError",
        ),
    ],
)
def test_simplified_output_is_revalidated_by_production_contract(
    invalid_value, expected_stage, expected_exception
):
    finding = _finding()
    if invalid_value is None:
        invalid_value = _analysis(str(uuid4()))
    model = FakeModel([FakeBadRequest("synthetic schema rejection"), invalid_value])

    result = compare_specialist_schemas(model, [], [finding])

    assert result.production.status == "incomplete"
    assert result.production.http_status == 400
    assert result.simplified.status == "incomplete"
    assert len(model.schemas) == 2
    assert model.provider_calls == 2
    assert result.simplified.failure_stage == expected_stage
    assert result.simplified.error_type == expected_exception
    assert result.simplified.analysis is None


def test_duplicate_finding_ids_fail_simplified_schema_validation():
    finding = _finding()
    item = _analysis(finding["id"])["observations"][0]
    duplicate = {
        "observations": [item, item],
        "general_recommendations": [],
        "limitations": [],
    }
    model = FakeModel([FakeBadRequest("synthetic schema rejection"), duplicate])
    result = compare_specialist_schemas(model, [], [finding])

    assert result.production.status == "incomplete"
    assert result.simplified.status == "incomplete"
    assert result.production.failure_stage == "provider_request"
    assert result.simplified.failure_stage == "structured_output_or_local_validation"
    assert len(model.schemas) == 2
    assert model.provider_calls == 2


def test_duplicate_finding_ids_fail_production_validation_without_fallback_call():
    finding = _finding()
    item = _analysis(finding["id"])["observations"][0]
    duplicate = {
        "observations": [item, item],
        "general_recommendations": [],
        "limitations": [],
    }
    model = FakeModel([duplicate])

    result = compare_specialist_schemas(model, [], [finding])

    assert result.production.status == "incomplete"
    assert result.production.failure_stage == "structured_output_or_local_validation"
    assert result.simplified is None
    assert len(model.schemas) == 1
    assert model.provider_calls == 1


def test_provider_http_400_is_separated_from_local_validation():
    finding = _finding()
    value = _analysis(finding["id"])
    model = FakeModel([FakeBadRequest("synthetic provider failure"), value])
    result = compare_specialist_schemas(model, [], [finding])

    assert result.production.status == "incomplete"
    assert result.production.failure_stage == "provider_request"
    assert result.production.http_status == 400
    assert result.simplified.status == "completed"
    assert result.simplified.analysis.observations[0].finding_id == UUID(finding["id"])
    assert len(model.schemas) == 2
    assert model.provider_calls == 2


@pytest.mark.parametrize("status_code", [429, 500])
def test_non_400_provider_failures_stop_after_production_attempt(status_code):
    class FakeProviderError(Exception):
        pass

    error = FakeProviderError("synthetic provider failure")
    error.status_code = status_code
    model = FakeModel([error])

    result = compare_specialist_schemas(model, [], [_finding()])

    assert result.production.status == "incomplete"
    assert result.production.failure_stage == "provider_request"
    assert result.production.http_status == status_code
    assert result.simplified is None
    assert len(model.schemas) == 1
    assert model.provider_calls == 1


def test_production_local_validation_failure_stops_before_simplified_attempt():
    model = FakeModel([_analysis("not-a-uuid")])

    result = compare_specialist_schemas(model, [], [_finding()])

    assert result.production.status == "incomplete"
    assert result.production.failure_stage == "structured_output_or_local_validation"
    assert result.production.http_status is None
    assert result.simplified is None
    assert len(model.schemas) == 1
    assert model.provider_calls == 1


def test_statusless_provider_or_capacity_failure_stops_comparison():
    model = FakeModel([RuntimeError("synthetic provider failure")])

    result = compare_specialist_schemas(model, [], [_finding()])

    assert result.production.status == "incomplete"
    assert result.production.http_status is None
    assert result.simplified is None
    assert len(model.schemas) == 1
    assert model.provider_calls == 1
