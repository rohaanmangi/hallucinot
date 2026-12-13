import asyncio
import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from app.agent.model import AgentConfigurationError
from app.agent.schemas import RoutingDecision, SpecialistAnalysis, SupervisorSynthesis
from app.analysis.contracts import AnalysisResult, FindingDraft
from app.db.models.finding import Finding
from app.db.models.project import Project
from app.db.models.scan import Scan
from app.scans.activity import read_scan_activity
from app.scans.agent_review import run_scan_agent_review, scan_agent_review
from app.scans.service import execute_scan


def finding() -> dict[str, object]:
    return {
        "id": str(uuid4()),
        "category": "security",
        "rule_id": "python.dynamic-eval",
        "title": "Dynamic evaluation",
        "severity": "high",
        "confidence": "high",
        "classification": "potential_risk",
        "description": "Untrusted text may be evaluated.",
        "remediation": "Avoid dynamic evaluation of untrusted text.",
        "file_path": "agent.py",
        "start_line": 12,
        "end_line": 12,
        "evidence": "eval(user_input)",
        "source_tool": "hallucinot_ast",
    }


class ReviewModel:
    def __init__(self, *, fail_quality: bool = False) -> None:
        self.fail_quality = fail_quality
        self.specialists: list[str] = []
        self.route_calls = 0

    def with_structured_output(self, _schema):
        return self

    def invoke(self, messages):
        prompt = messages[0].content
        if "Supervisor. Select specialists" in prompt:
            self.route_calls += 1
            return RoutingDecision(
                agents=["security_analysis", "ai_agent_risk", "quality_evaluation"],
                reason="Complete scan review",
            )
        if "Supervisor. Combine specialist summaries" in prompt:
            ids = [
                finding_id for finding_id in [self.finding_id] if finding_id in messages[-1].content
            ]
            return SupervisorSynthesis(finding_order=ids)

        agent_by_prompt = {
            "You are the Security Analysis Agent.": "security_analysis",
            "You are the AI Agent Risk Agent.": "ai_agent_risk",
            "You are the Code Quality and Evaluation Agent.": "quality_evaluation",
        }
        agent = next(name for prefix, name in agent_by_prompt.items() if prompt.startswith(prefix))
        self.specialists.append(agent)
        if agent == "quality_evaluation" and self.fail_quality:
            raise RuntimeError("synthetic provider failure")
        envelope = json.loads(messages[-1].content.split("\n", 1)[1])
        refs = [item["id"] for item in envelope["findings"]]
        return SpecialistAnalysis(
            observations=[
                {
                    "finding_id": item_id,
                    "explanation": "The saved scan contains this finding.",
                    "practical_impact": "Review the source and its use.",
                    "recommendations": ["Review the stored remediation."],
                }
                for item_id in refs
            ]
        )


def make_app(checkpointer, model):
    settings = SimpleNamespace(agent_finding_context_max_bytes=8192)
    app = SimpleNamespace(state=SimpleNamespace(settings=settings, agent_checkpointer=checkpointer))
    return app, model


class ScanSession:
    def __init__(self, scan, project):
        self.scan = scan
        self.project = project
        self.pending = []
        self.findings = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def get(self, model, _key):
        return self.scan if model is Scan else self.project if model is Project else None

    def add(self, value):
        self.pending.append(value)

    async def flush(self):
        for item in self.pending:
            if isinstance(item, Finding) and item.id is None:
                item.id = uuid4()
                self.findings.append(item)

    async def scalars(self, _statement):
        return SimpleNamespace(all=lambda: list(self.findings))

    async def commit(self):
        return None


@pytest.mark.parametrize("partial", [False, True])
def test_scan_runs_and_persists_real_graph_review(monkeypatch, partial):
    from app.scans import agent_review

    scan_id, owner_id = uuid4(), uuid4()
    item = finding()
    model = ReviewModel(fail_quality=partial)
    model.finding_id = item["id"]
    checkpointer = InMemorySaver()
    app, _ = make_app(checkpointer, model)
    monkeypatch.setattr(agent_review, "create_chat_model", lambda _settings: model)
    graph_events = []

    status = asyncio.run(
        run_scan_agent_review(
            app,
            scan_id,
            owner_id,
            [
                item,
                {**item, "id": str(uuid4()), "category": "agent_safety", "rule_id": "agent.tool"},
                {**item, "id": str(uuid4()), "category": "code_quality", "rule_id": "ruff.F401"},
            ],
            {},
            activity_callback=lambda event: asyncio.sleep(0, result=graph_events.append(event)),
        )
    )

    assert status == ("incomplete" if partial else "completed")
    assert model.specialists == ["security_analysis", "ai_agent_risk", "quality_evaluation"]
    review = asyncio.run(
        scan_agent_review(checkpointer, SimpleNamespace(id=scan_id, owner_id=owner_id))
    )
    assert review is not None
    assert review.status == status
    assert review.thread_id == scan_id
    assert review.finding_refs[0].id == UUID(item["id"])
    assert len(review.agent_results) == 3
    assert [event["specialist"] for event in graph_events if event["stage"] == "specialist"] == [
        "security_analysis",
        "security_analysis",
        "ai_agent_risk",
        "ai_agent_risk",
        "quality_evaluation",
        "quality_evaluation",
    ]
    assert any(event["stage"] == "synthesis" for event in graph_events)
    if partial:
        assert sum(result.status == "completed" for result in review.agent_results) == 2
        assert "Quality Evaluation" in review.response
        assert (
            asyncio.run(
                scan_agent_review(
                    checkpointer,
                    SimpleNamespace(id=scan_id, owner_id=uuid4()),
                )
            )
            is None
        )
        assert (
            asyncio.run(
                scan_agent_review(
                    checkpointer,
                    SimpleNamespace(id=uuid4(), owner_id=owner_id),
                )
            )
            is None
        )


def test_scan_skips_provider_review_when_no_findings(monkeypatch):
    from app.scans import agent_review

    def unexpected_model(_settings):
        raise AssertionError("model must not be initialized for empty scan findings")

    monkeypatch.setattr(agent_review, "create_chat_model", unexpected_model)
    checkpointer = InMemorySaver()
    app, _ = make_app(checkpointer, None)
    status = asyncio.run(run_scan_agent_review(app, uuid4(), uuid4(), [], {}))
    assert status == "skipped_no_findings"


def test_scan_supervisor_preselects_only_matching_specialists(monkeypatch):
    from app.scans import agent_review

    scan_id, owner_id = uuid4(), uuid4()
    item = finding()
    model = ReviewModel()
    model.finding_id = item["id"]
    checkpointer = InMemorySaver()
    app, _ = make_app(checkpointer, model)
    monkeypatch.setattr(agent_review, "create_chat_model", lambda _settings: model)

    status = asyncio.run(
        run_scan_agent_review(
            app,
            scan_id,
            owner_id,
            [item],
            {},
            selected_agents=["security_analysis"],
        )
    )

    assert status == "completed"
    assert model.route_calls == 0
    assert model.specialists == ["security_analysis"]


def test_missing_model_configuration_does_not_fail_deterministic_scan(monkeypatch):
    from app.scans import agent_review

    monkeypatch.setattr(
        agent_review,
        "create_chat_model",
        lambda _settings: (_ for _ in ()).throw(AgentConfigurationError()),
    )
    app, _ = make_app(InMemorySaver(), None)
    status = asyncio.run(
        run_scan_agent_review(
            app,
            uuid4(),
            uuid4(),
            [finding()],
            {},
        )
    )
    assert status == "not_configured"


@pytest.mark.parametrize("activity_failure", [False, True])
@pytest.mark.parametrize("checkpoint_failure", [False, True])
def test_primary_scan_persists_findings_then_runs_agent_review(
    monkeypatch, tmp_path, activity_failure, checkpoint_failure
):
    from app.scans import service

    scan_id, owner_id = uuid4(), uuid4()
    scan = SimpleNamespace(
        id=scan_id,
        project_id=uuid4(),
        owner_id=owner_id,
        status="queued",
        warnings=[],
    )
    project = SimpleNamespace(
        id=scan.project_id,
        owner_id=owner_id,
        storage_key="project-key",
        name="Synthetic Project",
        source_type="github",
        source_reference="https://github.com/example/project",
        source_revision="synthetic-revision",
    )
    session = ScanSession(scan, project)
    calls = []
    workflow_order = []

    class Checkpointer(InMemorySaver):
        async def aget_tuple(self, config):
            if checkpoint_failure and config["configurable"]["thread_id"] == str(scan_id):
                raise RuntimeError("synthetic reviewer checkpoint read failure")
            return await super().aget_tuple(config)

    checkpointer = Checkpointer()
    app = SimpleNamespace(
        state=SimpleNamespace(
            scan_semaphore=asyncio.Semaphore(1),
            agent_checkpointer=checkpointer,
            settings=SimpleNamespace(
                scan_timeout_seconds=30,
                agent_finding_context_max_bytes=8192,
            ),
            session_factory=lambda: session,
        )
    )

    monkeypatch.setattr(service, "project_source_directory", lambda *_args: tmp_path)

    def deterministic_scan(*_args):
        workflow_order.append("python_scan")
        return AnalysisResult(
            findings=[
                FindingDraft(
                    category="security",
                    rule_id="python.dynamic-eval",
                    title="Dynamic evaluation",
                    severity="high",
                    confidence="high",
                    classification="potential_risk",
                    description="Untrusted text may be evaluated.",
                    remediation="Avoid dynamic evaluation of untrusted text.",
                    file_path="agent.py",
                    start_line=12,
                    end_line=12,
                    evidence="eval(user_input)",
                )
            ],
            warnings=[],
            tool_versions={},
            coverage={},
            detected_frameworks=[],
        )

    monkeypatch.setattr(service, "analyze_project", deterministic_scan)
    monkeypatch.setattr(service, "remove_project_source", lambda *_args: None)
    if activity_failure:

        async def fail_activity(*_args, **_kwargs):
            raise RuntimeError("synthetic activity persistence failure")

        monkeypatch.setattr(service, "persist_scan_activity", fail_activity)

    semaphore_was_released = []

    async def record_review(
        _app,
        _scan_id,
        _owner_id,
        findings,
        _coverage,
        selected_agents=None,
        activity_callback=None,
    ):
        workflow_order.append("specialist_review")
        calls.append(findings)
        assert selected_agents == ["security_analysis"]
        assert activity_callback is not None
        await activity_callback(
            {
                "event_key": "specialist:security_analysis:started",
                "stage": "specialist",
                "status": "running",
                "specialist": "security_analysis",
                "message": "Security review started.",
            }
        )
        await activity_callback(
            {
                "event_key": "specialist:security_analysis:finished",
                "stage": "specialist",
                "status": "completed",
                "specialist": "security_analysis",
                "message": "Security review completed.",
            }
        )
        await activity_callback(
            {
                "event_key": "synthesis:completed",
                "stage": "synthesis",
                "status": "completed",
                "message": "Supervisor synthesis completed.",
            }
        )
        semaphore_was_released.append(app.state.scan_semaphore._value == 1)
        return "completed"

    monkeypatch.setattr(service, "run_scan_agent_review", record_review)
    asyncio.run(execute_scan(app, scan_id))

    assert scan.status == ("completed_with_warnings" if activity_failure else "completed")
    assert len(session.findings) == 1
    assert len(calls) == 1
    assert calls[0][0]["id"] == str(session.findings[0].id)
    assert semaphore_was_released == [True]
    assert workflow_order == ["python_scan", "specialist_review"]
    if activity_failure:
        assert any("Some scan activity could not be saved" in warning for warning in scan.warnings)
    if not activity_failure:
        events = asyncio.run(read_scan_activity(app.state.agent_checkpointer, scan_id, owner_id))
        assert [event["stage"] for event in events["events"][:5]] == [
            "scan_initialized",
            "python_analysis",
            "python_analysis",
            "findings_persistence",
            "findings_persistence",
        ]
        assert any(event["stage"] == "specialist" for event in events["events"])
        assert any(event["stage"] == "final_status" for event in events["events"])
        security_statuses = [
            event["status"]
            for event in events["events"]
            if event.get("stage") == "specialist" and event.get("specialist") == "security_analysis"
        ]
        assert security_statuses == ["running", "completed"]
        assert "failed" not in security_statuses


def test_finding_persistence_failure_emits_failed_transition(monkeypatch, tmp_path):
    from app.scans import service

    scan_id, owner_id = uuid4(), uuid4()
    scan = SimpleNamespace(
        id=scan_id,
        project_id=uuid4(),
        owner_id=owner_id,
        status="queued",
        warnings=[],
    )
    project = SimpleNamespace(
        id=scan.project_id,
        storage_key="project-key",
        name="Synthetic Project",
        source_type="github",
        source_reference="https://github.com/example/project",
        source_revision="synthetic-revision",
        detected_frameworks=[],
    )

    class FailingPersistenceSession(ScanSession):
        def __init__(self, scan, project):
            super().__init__(scan, project)
            self.commit_count = 0

        async def commit(self):
            self.commit_count += 1
            if self.commit_count == 2:
                raise RuntimeError("synthetic database failure")

    session = FailingPersistenceSession(scan, project)
    app = SimpleNamespace(
        state=SimpleNamespace(
            settings=SimpleNamespace(scan_timeout_seconds=30),
            session_factory=lambda: session,
        )
    )
    events = []

    async def record(*args, **kwargs):
        events.append((args, kwargs))

    monkeypatch.setattr(service, "project_source_directory", lambda *_args: tmp_path)
    monkeypatch.setattr(
        service,
        "analyze_project",
        lambda *_args: AnalysisResult(
            findings=[], warnings=[], tool_versions={}, coverage={}, detected_frameworks=[]
        ),
    )

    with pytest.raises(RuntimeError, match="synthetic database failure"):
        asyncio.run(service._analyze_and_persist(app, scan_id, owner_id, record))

    assert [event[0][2] for event in events] == [
        "running",
        "completed",
        "running",
        "failed",
    ]
    assert events[-1][0][1] == "findings_persistence"


def test_scan_enqueue_does_not_start_duplicate_workflow(monkeypatch):
    from app.scans import service

    scan_id = uuid4()
    active = SimpleNamespace(done=lambda: False)
    app = SimpleNamespace(state=SimpleNamespace(scan_tasks={scan_id: active}))
    scheduled = []
    monkeypatch.setattr(
        service.asyncio, "create_task", lambda *args, **kwargs: scheduled.append(args)
    )

    service.enqueue_scan(app, scan_id)

    assert app.state.scan_tasks[scan_id] is active
    assert scheduled == []


def test_finished_scan_task_callback_does_not_remove_replacement_task(monkeypatch):
    from app.scans import service

    class FakeTask:
        def __init__(self, done):
            self.is_done = done
            self.callback = None

        def done(self):
            return self.is_done

        def add_done_callback(self, callback):
            self.callback = callback

    scan_id = uuid4()
    previous = FakeTask(done=False)
    replacement = FakeTask(done=False)
    scheduled = iter((previous, replacement))

    def create_task(coroutine, **_kwargs):
        coroutine.close()
        return next(scheduled)

    app = SimpleNamespace(state=SimpleNamespace(scan_tasks={}))
    monkeypatch.setattr(service.asyncio, "create_task", create_task)
    service.enqueue_scan(app, scan_id)
    previous.is_done = True
    service.enqueue_scan(app, scan_id)
    previous.callback(previous)

    assert app.state.scan_tasks[scan_id] is replacement
    replacement.callback(replacement)
    assert scan_id not in app.state.scan_tasks
