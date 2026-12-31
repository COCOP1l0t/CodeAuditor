from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from code_auditor import orchestrator
from code_auditor.checkpoint import CheckpointManager
from code_auditor.config import AnalysisUnit, AuditConfig
from code_auditor.db import AuditStore
from code_auditor.layout import stage1_paths, stage4_paths, stage_dir
from code_auditor.planner import (
    PIPELINE_STEPS,
    BlackboardView,
    Budget,
    DispatchPolicy,
    Intent,
    PlannerDecision,
    RunBlackboard,
    Scheduler,
    StaticPipelinePlanner,
    Subject,
    WorkItem,
    WorkItemStatus,
    pipeline_intents,
    resolve_planner_mode,
)
from code_auditor.stage_state import read_stage_state


def _intent(**overrides: object) -> Intent:
    values: dict[str, object] = {
        "intent_id": "stage3",
        "run_id": 0,
        "kind": "hunt",
        "stage": 3,
        "subject": Subject("analysis_unit", "AU-1"),
        "idempotency_key": "stage3",
    }
    values.update(overrides)
    return Intent(**values)  # type: ignore[arg-type]


def test_intent_rejects_unknown_kind() -> None:
    with pytest.raises(ValueError):
        _intent(kind="bogus", stage=3)


def test_intent_rejects_mismatched_stage() -> None:
    with pytest.raises(ValueError):
        _intent(kind="hunt", stage=4)


def test_intent_requires_idempotency_key() -> None:
    with pytest.raises(ValueError):
        _intent(idempotency_key="")


def test_intent_rejects_unknown_subject_type() -> None:
    with pytest.raises(ValueError):
        Subject("repo", "x")


def test_work_item_done_cannot_return_to_running() -> None:
    item = WorkItem.from_intent(_intent())
    item.transition(WorkItemStatus.RUNNING)
    item.transition(WorkItemStatus.DONE)
    with pytest.raises(ValueError):
        item.transition(WorkItemStatus.RUNNING)


def test_budget_defaults_derive_from_config_and_environment() -> None:
    config = AuditConfig(target="/src", output_dir="/out", max_parallel=3)

    defaults = Budget.from_config(config, env={})
    assert defaults.max_parallel == 3
    assert defaults.max_intents == 64
    assert defaults.max_depth == 2
    assert defaults.max_agent_calls == 0
    assert defaults.max_wall_seconds == 0.0

    overridden = Budget.from_config(
        config,
        env={
            "CODE_AUDITOR_MAX_INTENTS": "5",
            "CODE_AUDITOR_MAX_DEPTH": "1",
            "CODE_AUDITOR_MAX_AGENT_CALLS": "9",
            "CODE_AUDITOR_MAX_WALL_SECONDS": "12.5",
        },
    )
    assert overridden.max_intents == 5
    assert overridden.max_depth == 1
    assert overridden.max_agent_calls == 9
    assert overridden.max_wall_seconds == 12.5


def test_static_planner_emits_pipeline_order() -> None:
    planner = StaticPipelinePlanner(pipeline_intents())
    completed: set[str] = set()
    completed_intents: set[str] = set()
    kinds: list[str] = []

    while True:
        decision = planner.next(
            BlackboardView(
                completed_keys=frozenset(completed),
                completed_intents=frozenset(completed_intents),
            )
        )
        if decision.done:
            assert decision.decision_id == "decision-complete"
            break
        intent = decision.intents[0]
        kinds.append(intent.kind)
        completed.add(intent.idempotency_key)
        completed_intents.add(intent.intent_id)

    assert kinds == [kind for kind, _stage in PIPELINE_STEPS]
    assert completed == {"stage0", "stage1", "stage2", "stage3", "stage4", "stage5", "stage6"}


def test_dispatch_policy_blocks_duplicates_and_budget() -> None:
    budget = Budget(max_intents=1)
    policy = DispatchPolicy(budget)
    intent = _intent()

    allowed = policy.evaluate(intent, BlackboardView(completed_keys=frozenset({"stage3"})))
    assert not allowed.allowed
    assert "already completed" in allowed.reason

    budget.consume_intent()
    blocked = policy.evaluate(intent, BlackboardView())
    assert not blocked.allowed
    assert "budget" in blocked.reason


def test_blackboard_reemit_is_idempotent() -> None:
    blackboard = RunBlackboard(SimpleNamespace())
    intent = _intent()

    item = blackboard.start(intent)
    blackboard.complete(
        item,
        SimpleNamespace(detail="ok", artifacts=()),
    )
    policy = DispatchPolicy(Budget())
    denied = policy.evaluate(intent, blackboard.view())
    assert not denied.allowed
    assert not denied.record_drop
    assert blackboard.view().completed_keys == frozenset({"stage3"})


def test_resolve_planner_mode_defaults_to_legacy_and_rejects_unknown() -> None:
    assert resolve_planner_mode({}) == "legacy"
    assert resolve_planner_mode({"CODE_AUDITOR_PLANNER": "static"}) == "static"
    assert resolve_planner_mode({"CODE_AUDITOR_PLANNER": "nonsense"}) == "legacy"


class _FakeOps:
    def __init__(
        self,
        root: Path,
        calls: list[str],
        *,
        fail_context: bool = False,
        checkpoint_aware: bool = False,
        hunt_gate: asyncio.Event | None = None,
        task_errors: list[str] | None = None,
    ) -> None:
        self.root = root
        self.calls = calls
        self.fail_context = fail_context
        self.checkpoint_aware = checkpoint_aware
        self.hunt_gate = hunt_gate
        self.hunt_started = asyncio.Event()
        self.task_errors = list(task_errors or [])

    def _skipped(self, checkpoint: object, key: str) -> bool:
        return (
            self.checkpoint_aware
            and hasattr(checkpoint, "is_complete")
            and checkpoint.is_complete(key)
        )

    def _all_skipped(self, checkpoint: object, keys: list[str]) -> bool:
        return bool(keys) and all(self._skipped(checkpoint, key) for key in keys)

    async def setup(self, config: AuditConfig) -> None:
        self.calls.append("setup")
        Path(config.output_dir).mkdir(parents=True, exist_ok=True)
        for stage in range(1, 7):
            Path(stage_dir(config.output_dir, stage)).mkdir(parents=True, exist_ok=True)
        Path(stage4_paths(config.output_dir)["pending"]).mkdir(
            parents=True, exist_ok=True
        )

    async def context(self, config: AuditConfig, checkpoint: object) -> object:
        paths = stage1_paths(config.output_dir)
        if self._skipped(checkpoint, "stage1"):
            self.calls.append("context:skip")
        else:
            self.calls.append("context")
            if self.fail_context:
                raise RuntimeError("context failed")
            Path(paths["record"]).write_text("{}", encoding="utf-8")
            Path(paths["focus"]).write_text("focus", encoding="utf-8")
            Path(paths["criteria"]).write_text("criteria", encoding="utf-8")
        return SimpleNamespace(
            research_record_path=paths["record"],
            auditing_focus_path=paths["focus"],
            vuln_criteria_path=paths["criteria"],
        )

    async def decompose(
        self, config: AuditConfig, checkpoint: object, auditing_focus_path: str
    ) -> list[AnalysisUnit]:
        directory = Path(config.output_dir) / "stage2-analysis-units"
        if self._skipped(checkpoint, "stage2"):
            self.calls.append("decompose:skip")
        else:
            self.calls.append("decompose")
            for index in (1, 2):
                path = directory / f"AU-{index}.json"
                path.write_text(json.dumps({"id": f"AU-{index}"}), encoding="utf-8")
        return [
            AnalysisUnit(path.stem, str(path))
            for path in sorted(directory.glob("AU-*.json"))
        ]

    async def hunt(
        self,
        units: list[AnalysisUnit],
        config: AuditConfig,
        checkpoint: object,
        auditing_focus_path: str,
        vuln_criteria_path: str,
        progress: object | None = None,
    ) -> list[str]:
        if self._all_skipped(
            checkpoint, [f"stage3:{unit.id}" for unit in units]
        ):
            self.calls.append("hunt:skip")
        else:
            self.calls.append("hunt")
            config.task_errors.extend(self.task_errors)
            directory = Path(config.output_dir) / "stage3-findings"
            path = directory / "F-1.json"
            path.write_text("{}", encoding="utf-8")
            if self.hunt_gate is not None:
                self.hunt_started.set()
                await self.hunt_gate.wait()
        return [
            str(path)
            for path in sorted(
                (Path(config.output_dir) / "stage3-findings").glob("*.json")
            )
        ]

    async def evaluate(
        self,
        finding_files: list[str],
        config: AuditConfig,
        checkpoint: object,
        vuln_criteria_path: str,
        progress: object | None = None,
    ) -> list[str]:
        directory = Path(config.output_dir) / "stage4-vulnerabilities"
        if self._all_skipped(
            checkpoint,
            [f"stage4:{Path(path).name}" for path in finding_files],
        ):
            self.calls.append("evaluate:skip")
        else:
            self.calls.append("evaluate")
            for name, severity, score in (
                ("H-1.json", "High", 8.1),
                ("M-1.json", "Medium", 5.2),
            ):
                path = directory / name
                path.write_text(
                    json.dumps({"severity": severity, "cvss_score": score}),
                    encoding="utf-8",
                )
        return [
            str(path) for path in sorted(directory.glob("*.json"))
        ]

    async def reproduce(
        self,
        vuln_files: list[str],
        config: AuditConfig,
        checkpoint: object,
        progress: object | None = None,
    ) -> list[str]:
        if self._all_skipped(
            checkpoint, [f"stage5:{Path(path).name}" for path in vuln_files]
        ):
            self.calls.append("reproduce:skip")
        else:
            self.calls.append("reproduce")
            assert [Path(path).name for path in vuln_files] == ["H-1.json"]
            directory = Path(config.output_dir) / "stage5-pocs"
            path = directory / "H-1.report.md"
            path.write_text("reproduced", encoding="utf-8")
        return [
            str(path)
            for path in sorted((Path(config.output_dir) / "stage5-pocs").glob("*.md"))
        ]

    async def disclose(
        self,
        stage5_reports: list[str],
        config: AuditConfig,
        checkpoint: object,
        progress: object | None = None,
    ) -> list[str]:
        if self._all_skipped(
            checkpoint,
            [f"stage6:{Path(path).name}" for path in stage5_reports],
        ):
            self.calls.append("disclose:skip")
        else:
            self.calls.append("disclose")
            directory = Path(config.output_dir) / "stage6-disclosures"
            path = directory / "H-1.md"
            path.write_text("disclosure", encoding="utf-8")
        return [
            str(path)
            for path in sorted(
                (Path(config.output_dir) / "stage6-disclosures").glob("*.md")
            )
        ]


def _install_fake_stages(monkeypatch: pytest.MonkeyPatch, ops: _FakeOps) -> None:
    monkeypatch.setattr(orchestrator, "run_setup", ops.setup)
    monkeypatch.setattr(orchestrator, "run_stage1", ops.context)
    monkeypatch.setattr(orchestrator, "run_stage2", ops.decompose)
    monkeypatch.setattr(orchestrator, "run_stage3", ops.hunt)
    monkeypatch.setattr(orchestrator, "run_stage4", ops.evaluate)
    monkeypatch.setattr(orchestrator, "run_stage5", ops.reproduce)
    monkeypatch.setattr(orchestrator, "run_stage6", ops.disclose)


def _config(tmp_path: Path, name: str) -> AuditConfig:
    return AuditConfig(
        target=str(tmp_path / "src"),
        output_dir=str(tmp_path / name),
        sandbox_enabled=False,
        resume=False,
        trajectory_enabled=False,
    )


def _artifact_tree(root: Path) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root).as_posix()
        if relative == ".stage-state.json" or relative.startswith(".markers/"):
            continue
        if relative.startswith("trajectories/"):
            continue
        result[relative] = path.read_bytes()
    return result


async def test_legacy_and_static_modes_produce_identical_artifacts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    legacy_calls: list[str] = []
    legacy_ops = _FakeOps(tmp_path, legacy_calls)
    _install_fake_stages(monkeypatch, legacy_ops)
    monkeypatch.delenv("CODE_AUDITOR_PLANNER", raising=False)
    legacy_config = _config(tmp_path, "legacy")
    await orchestrator._run_audit_stages(legacy_config, reporter=None)

    static_calls: list[str] = []
    static_ops = _FakeOps(tmp_path, static_calls)
    _install_fake_stages(monkeypatch, static_ops)
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "static")
    static_config = _config(tmp_path, "static")
    await orchestrator._run_audit_stages(static_config, reporter=None)

    assert legacy_calls == static_calls == [
        "setup",
        "context",
        "decompose",
        "hunt",
        "evaluate",
        "reproduce",
        "disclose",
    ]
    assert _artifact_tree(Path(legacy_config.output_dir)) == _artifact_tree(
        Path(static_config.output_dir)
    )


async def test_static_mode_journals_decisions_and_work_items(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    config = _config(tmp_path, "out")
    run_id = store.create_run(config)
    config.planner_store = store
    config.audit_run_id = run_id

    ops = _FakeOps(tmp_path, [])
    _install_fake_stages(monkeypatch, ops)
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "static")
    await orchestrator._run_audit_stages(config, reporter=None)

    decisions = store.list_planner_decisions(run_id)
    assert [decision["decision_id"] for decision in decisions] == [
        "decision-stage0",
        "decision-stage1",
        "decision-stage2",
        "decision-stage3",
        "decision-stage4",
        "decision-stage5",
        "decision-stage6",
    ]
    items = store.list_work_items(run_id)
    assert [item["kind"] for item in items] == [
        "setup",
        "context",
        "decompose",
        "hunt",
        "evaluate",
        "reproduce",
        "disclose",
    ]
    assert all(item["status"] == "done" for item in items)
    assert len(store.list_planner_intents(run_id)) == 7

    await orchestrator._run_audit_stages(config, reporter=None)
    assert len(store.list_planner_decisions(run_id)) == 7
    assert len(store.list_work_items(run_id)) == 7


async def test_static_mode_marks_failed_work_item(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    config = _config(tmp_path, "out")
    run_id = store.create_run(config)
    config.planner_store = store
    config.audit_run_id = run_id

    ops = _FakeOps(tmp_path, [], fail_context=True)
    _install_fake_stages(monkeypatch, ops)
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "static")

    with pytest.raises(RuntimeError):
        await orchestrator._run_audit_stages(config, reporter=None)

    items = store.list_work_items(run_id)
    assert items[-1]["kind"] == "context"
    assert items[-1]["status"] == "failed"
    assert "context failed" in items[-1]["error"]


class _SequencePlanner:
    def __init__(self, decisions: list[PlannerDecision]) -> None:
        self._decisions = list(decisions)

    def next(self, view: BlackboardView) -> PlannerDecision:
        return self._decisions.pop(0)


async def test_scheduler_suppresses_completed_intent_without_clobbering() -> None:
    blackboard = RunBlackboard(SimpleNamespace())
    intent = _intent()
    item = blackboard.start(intent)
    blackboard.complete(item, SimpleNamespace(detail="ok", artifacts=()))

    planner = _SequencePlanner(
        [
            PlannerDecision("repeat", "repeat", (intent,)),
            PlannerDecision("done", "done", (), True),
        ]
    )
    budget = Budget()
    scheduler = Scheduler(
        planner=planner,
        workers={},
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )
    await scheduler.run()

    assert [work.status for work in blackboard.work_items()] == [
        WorkItemStatus.DONE
    ]
    assert blackboard.view().dropped_keys == frozenset()


async def test_static_mode_resume_reuses_checkpoints_and_journal_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    config = _config(tmp_path, "out")
    run_id = store.create_run(config)
    config.planner_store = store
    config.audit_run_id = run_id

    calls: list[str] = []
    ops = _FakeOps(tmp_path, calls)
    _install_fake_stages(monkeypatch, ops)
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "static")
    await orchestrator._run_audit_stages(config, reporter=None)

    first_state = read_stage_state(config.output_dir)
    checkpoint = CheckpointManager(config.output_dir, resume=True)
    checkpoint.mark_complete("stage2")
    for unit in ("AU-1", "AU-2"):
        checkpoint.mark_complete(f"stage3:{unit}")
    checkpoint.mark_complete("stage4:F-1.json")
    checkpoint.mark_complete("stage5:H-1.json")
    checkpoint.mark_complete("stage6:H-1.report.md")

    config.resume = True
    ops.checkpoint_aware = True
    calls.clear()
    await orchestrator._run_audit_stages(config, reporter=None)

    assert calls == [
        "setup",
        "context:skip",
        "decompose:skip",
        "hunt:skip",
        "evaluate:skip",
        "reproduce:skip",
        "disclose:skip",
    ]
    resumed_state = read_stage_state(config.output_dir)
    for stage in range(1, 6):
        assert resumed_state[stage]["started_at"] == first_state[stage]["started_at"]
        assert resumed_state[stage]["ended_at"] == first_state[stage]["ended_at"]

    assert len(store.list_planner_intents(run_id)) == 7
    assert len(store.list_planner_decisions(run_id)) == 7
    items = store.list_work_items(run_id)
    assert len(items) == 7
    assert all(item["status"] == "done" for item in items)


async def test_static_mode_cancel_skips_work_item_and_fails_stage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    config = _config(tmp_path, "out")
    run_id = store.create_run(config)
    config.planner_store = store
    config.audit_run_id = run_id

    gate = asyncio.Event()
    calls: list[str] = []
    ops = _FakeOps(tmp_path, calls, hunt_gate=gate)
    _install_fake_stages(monkeypatch, ops)
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "static")

    task = asyncio.create_task(
        orchestrator._run_audit_stages(config, reporter=None)
    )
    await asyncio.wait_for(ops.hunt_started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    items = store.list_work_items(run_id)
    assert items[-1]["kind"] == "hunt"
    assert items[-1]["status"] == "skipped"
    assert "reproduce" not in calls
    stage_state = read_stage_state(config.output_dir)
    assert stage_state[3]["status"] == "failed"
    assert "CancelledError" in stage_state[3]["error"]


async def test_task_errors_are_identical_between_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    errors = ["stage3: AU-1 agent failed"]

    legacy_calls: list[str] = []
    legacy_ops = _FakeOps(tmp_path, legacy_calls, task_errors=errors)
    _install_fake_stages(monkeypatch, legacy_ops)
    monkeypatch.delenv("CODE_AUDITOR_PLANNER", raising=False)
    legacy_config = _config(tmp_path, "legacy-errors")
    await orchestrator._run_audit_stages(legacy_config, reporter=None)

    static_calls: list[str] = []
    static_ops = _FakeOps(tmp_path, static_calls, task_errors=errors)
    _install_fake_stages(monkeypatch, static_ops)
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "static")
    static_config = _config(tmp_path, "static-errors")
    await orchestrator._run_audit_stages(static_config, reporter=None)

    assert legacy_config.task_errors == static_config.task_errors == errors


def test_retryable_failed_work_item_reopens_cleanly(tmp_path: Path) -> None:
    from code_auditor.checkpoint import CheckpointManager
    from code_auditor.planner.adapters import RunContext
    from code_auditor.planner.blackboard import RunBlackboard
    from code_auditor.planner.budget import Budget
    from code_auditor.planner.intent import Intent, Subject
    from code_auditor.planner.policy import DispatchPolicy
    from code_auditor.planner.work_item import WorkItemStatus
    from code_auditor.stage_state import StageStateStore

    config = _config(tmp_path, "retryable")
    ctx = RunContext(
        config=config,
        checkpoint=CheckpointManager(config.output_dir, False),
        stage_state=StageStateStore(config.output_dir),
    )
    bb = RunBlackboard(ctx)
    policy = DispatchPolicy(Budget())
    intent1 = Intent(
        intent_id="i-1",
        run_id=1,
        kind="hunt",
        stage=3,
        subject=Subject("analysis_unit", "AU-01"),
        idempotency_key="stage3:AU-01",
        constraints={"retryable": True},
    )
    item = bb.start(intent1)
    bb.fail(item, RuntimeError("transient"))
    assert "stage3:AU-01" in bb.view().failed_keys

    intent2 = Intent(
        intent_id="i-2",
        run_id=1,
        kind="hunt",
        stage=3,
        subject=Subject("analysis_unit", "AU-01"),
        idempotency_key="stage3:AU-01",
        constraints={"retryable": True},
    )
    assert policy.evaluate(intent2, bb.view()).allowed is True
    retried = bb.start(intent2)
    assert retried is item
    assert retried.status == WorkItemStatus.RUNNING
    assert retried.attempts == 2
    assert "stage3:AU-01" not in bb.view().failed_keys
    assert "stage3:AU-01" in bb.view().running_keys
