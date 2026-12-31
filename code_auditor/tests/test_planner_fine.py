from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from code_auditor import orchestrator
from code_auditor.checkpoint import CheckpointManager
from code_auditor.config import AnalysisUnit, AuditConfig
from code_auditor.db import AuditStore
from code_auditor.layout import stage1_paths, stage4_paths, stage_dir
from code_auditor.planner import (
    BlackboardView,
    Budget,
    DispatchPolicy,
    Intent,
    PlannerBudgetError,
    PlannerDecision,
    RunBlackboard,
    Scheduler,
    StaticPipelinePlanner,
    Subject,
    WorkerReport,
    WorkItemStatus,
    pipeline_intents,
    resolve_fine_stages,
    resolve_planner_mode,
)
from code_auditor.stage_state import read_stage_state


def _intent(**overrides: object) -> Intent:
    values: dict[str, object] = {
        "intent_id": "intent-1",
        "run_id": 1,
        "kind": "hunt",
        "stage": 3,
        "subject": Subject("analysis_unit", "AU-1"),
        "idempotency_key": "stage3:AU-1",
    }
    values.update(overrides)
    return Intent(**values)  # type: ignore[arg-type]


def _config(tmp_path: Path, name: str, *, max_parallel: int = 2) -> AuditConfig:
    return AuditConfig(
        target=str(tmp_path / "src"),
        output_dir=str(tmp_path / name),
        sandbox_enabled=False,
        max_parallel=max_parallel,
        resume=False,
        trajectory_enabled=False,
    )


# ---------------------------------------------------------------------------
# P0.5 Hardening tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("max_parallel", [1, 2])
async def test_budget_exhaustion_raises_planner_budget_error(
    max_parallel: int,
) -> None:
    intents = pipeline_intents(run_id=1)
    planner = StaticPipelinePlanner(intents)
    budget = Budget(max_intents=2, max_parallel=max_parallel)
    blackboard = RunBlackboard(SimpleNamespace())
    executed: list[str] = []

    async def _ok_worker(intent: Intent, _ctx: object) -> WorkerReport:
        executed.append(intent.idempotency_key)
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail="ok",
        )

    workers = {intent.kind: _ok_worker for intent in intents}
    scheduler = Scheduler(
        planner=planner,
        workers=workers,
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )

    with pytest.raises(PlannerBudgetError, match="budget exhausted"):
        await scheduler.run()

    assert executed == ["stage0", "stage1"]
    assert blackboard.view().completed_keys == frozenset({"stage0", "stage1"})
    assert blackboard.view().dropped_keys == frozenset()


def test_dispatch_policy_checks_depends_on_work_item_id_and_rejects_running_failed() -> None:
    policy = DispatchPolicy(Budget())

    # Producer completed with intent_id != idempotency_key.
    producer = _intent(
        intent_id="intent-opaque-001",
        kind="decompose",
        stage=2,
        subject=Subject("run", "audit"),
        idempotency_key="stage2",
    )
    consumer = _intent(
        intent_id="intent-opaque-002",
        kind="hunt",
        stage=3,
        subject=Subject("analysis_unit", "AU-1"),
        idempotency_key="stage3:AU-1",
        depends_on=("stage2",),
    )

    view_with_completed_key = BlackboardView(
        completed_keys=frozenset({producer.idempotency_key}),
        completed_intents=frozenset({producer.intent_id}),
    )
    assert policy.evaluate(consumer, view_with_completed_key).allowed is True

    # Missing dependency is rejected.
    missing_dep = policy.evaluate(consumer, BlackboardView())
    assert missing_dep.allowed is False
    assert "dependency not complete" in missing_dep.reason

    # Rejects already running key without recording a drop.
    running_gate = policy.evaluate(
        consumer,
        BlackboardView(
            completed_keys=frozenset({"stage2"}),
            running_keys=frozenset({"stage3:AU-1"}),
        ),
    )
    assert running_gate.allowed is False
    assert "already running" in running_gate.reason
    assert running_gate.record_drop is False

    # Rejects already failed key (non-retryable) without recording a drop.
    failed_gate = policy.evaluate(
        consumer,
        BlackboardView(
            completed_keys=frozenset({"stage2"}),
            failed_keys=frozenset({"stage3:AU-1"}),
        ),
    )
    assert failed_gate.allowed is False
    assert "already failed" in failed_gate.reason
    assert failed_gate.record_drop is False

    # Rejects when a dependency itself failed.
    dep_failed_gate = policy.evaluate(
        consumer,
        BlackboardView(failed_keys=frozenset({"stage2"})),
    )
    assert dep_failed_gate.allowed is False
    assert "dependency failed" in dep_failed_gate.reason


def test_blackboard_drop_does_not_overwrite_done_or_failed() -> None:
    blackboard = RunBlackboard(SimpleNamespace())

    done_intent = _intent(
        intent_id="i-done",
        idempotency_key="stage3:AU-1",
        subject=Subject("analysis_unit", "AU-1"),
    )
    done_item = blackboard.start(done_intent)
    blackboard.complete(
        done_item,
        WorkerReport(
            work_item_id=done_intent.idempotency_key,
            intent_id=done_intent.intent_id,
            status="ready",
            detail="completed",
        ),
    )
    blackboard.drop(done_intent, "late duplicate drop")
    assert done_item.status == WorkItemStatus.DONE
    assert done_intent.idempotency_key in blackboard.view().completed_keys
    assert done_intent.idempotency_key not in blackboard.view().dropped_keys

    failed_intent = _intent(
        intent_id="i-fail",
        idempotency_key="stage3:AU-2",
        subject=Subject("analysis_unit", "AU-2"),
    )
    failed_item = blackboard.start(failed_intent)
    blackboard.fail(failed_item, RuntimeError("boom"))
    blackboard.drop(failed_intent, "late duplicate drop")
    assert failed_item.status == WorkItemStatus.FAILED
    assert failed_intent.idempotency_key in blackboard.view().failed_keys
    assert failed_intent.idempotency_key not in blackboard.view().dropped_keys


def test_resolve_planner_mode_and_fine_stages() -> None:
    assert resolve_planner_mode({"CODE_AUDITOR_PLANNER": "fine"}) == "fine"
    assert resolve_planner_mode({"CODE_AUDITOR_PLANNER": "FINE"}) == "fine"
    assert resolve_planner_mode({"CODE_AUDITOR_PLANNER": "static"}) == "static"
    assert resolve_planner_mode({"CODE_AUDITOR_PLANNER": "legacy"}) == "legacy"

    assert resolve_fine_stages("3,4,5") == frozenset({3, 4, 5})
    assert resolve_fine_stages("3") == frozenset({3})
    assert resolve_fine_stages("stage3, stage5") == frozenset({3, 5})
    assert resolve_fine_stages("none") == frozenset()
    assert resolve_fine_stages("") == frozenset({3, 4, 5})


# ---------------------------------------------------------------------------
# P1 Concurrency & Lifecycle tests
# ---------------------------------------------------------------------------


class _BatchPlanner:
    def __init__(self, intents: list[Intent]) -> None:
        self._intents = tuple(intents)
        self._emitted = False

    def next(self, view: BlackboardView) -> PlannerDecision:
        if not self._emitted:
            self._emitted = True
            return PlannerDecision(
                decision_id="batch-1",
                reason="dispatch batch",
                intents=self._intents,
            )
        settled = view.completed_keys | view.failed_keys | view.dropped_keys
        if all(intent.idempotency_key in settled for intent in self._intents):
            return PlannerDecision(
                decision_id="batch-done",
                reason="all settled",
                intents=(),
                done=True,
            )
        return PlannerDecision(
            decision_id="batch-wait",
            reason="waiting",
            intents=(),
            done=False,
        )


async def test_concurrent_scheduler_bounds_max_parallel_and_completes_50_items() -> None:
    total = 50
    intents = [
        _intent(
            intent_id=f"intent-{i:02d}",
            subject=Subject("analysis_unit", f"AU-{i:02d}"),
            idempotency_key=f"stage3:AU-{i:02d}",
        )
        for i in range(total)
    ]

    in_flight = 0
    max_seen = 0
    completed: list[str] = []

    async def _worker(intent: Intent, _ctx: object) -> WorkerReport:
        nonlocal in_flight, max_seen
        in_flight += 1
        max_seen = max(max_seen, in_flight)
        await asyncio.sleep(0.002)
        completed.append(intent.idempotency_key)
        in_flight -= 1
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail="done",
        )

    budget = Budget(max_intents=total + 5, max_parallel=4)
    blackboard = RunBlackboard(SimpleNamespace())
    scheduler = Scheduler(
        planner=_BatchPlanner(intents),
        workers={"hunt": _worker},
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )
    await scheduler.run()

    assert len(completed) == total
    assert max_seen <= 4
    assert max_seen >= 2
    assert len(blackboard.view().completed_keys) == total


async def test_concurrent_scheduler_cancellation_marks_running_items_skipped() -> None:
    intents = [
        _intent(
            intent_id=f"intent-{i}",
            subject=Subject("analysis_unit", f"AU-{i}"),
            idempotency_key=f"stage3:AU-{i}",
        )
        for i in range(6)
    ]

    started_count = 0
    all_started = asyncio.Event()
    release_gate = asyncio.Event()

    async def _blocking_worker(intent: Intent, _ctx: object) -> WorkerReport:
        nonlocal started_count
        started_count += 1
        if started_count >= 3:
            all_started.set()
        await release_gate.wait()
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
        )

    budget = Budget(max_intents=20, max_parallel=3)
    blackboard = RunBlackboard(SimpleNamespace())
    scheduler = Scheduler(
        planner=_BatchPlanner(intents),
        workers={"hunt": _blocking_worker},
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )

    task = asyncio.create_task(scheduler.run())
    await asyncio.wait_for(all_started.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    items = blackboard.work_items()
    assert len(items) == 3
    assert all(item.status == WorkItemStatus.SKIPPED for item in items)
    assert blackboard.view().running_keys == frozenset()


async def test_continue_on_item_error_records_task_errors_and_continues(
    tmp_path: Path,
) -> None:
    config = _config(tmp_path, "err-out", max_parallel=3)
    intents = [
        _intent(
            intent_id="i-s3-ok",
            kind="hunt",
            stage=3,
            subject=Subject("analysis_unit", "AU-1"),
            idempotency_key="stage3:AU-1",
        ),
        _intent(
            intent_id="i-s3-bad",
            kind="hunt",
            stage=3,
            subject=Subject("analysis_unit", "AU-2"),
            idempotency_key="stage3:AU-2",
        ),
        _intent(
            intent_id="i-s4-bad",
            kind="evaluate",
            stage=4,
            subject=Subject("finding", "F-bad.json"),
            idempotency_key="stage4:F-bad.json",
        ),
        _intent(
            intent_id="i-s5-bad",
            kind="reproduce",
            stage=5,
            subject=Subject("vulnerability", "V-bad"),
            idempotency_key="stage5:V-bad",
        ),
        _intent(
            intent_id="i-s5-ok",
            kind="reproduce",
            stage=5,
            subject=Subject("vulnerability", "V-ok"),
            idempotency_key="stage5:V-ok",
        ),
    ]

    async def _worker(intent: Intent, _ctx: object) -> WorkerReport:
        if "bad" in intent.intent_id:
            raise RuntimeError(f"boom in {intent.subject.id}")
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail="ok",
        )

    budget = Budget(max_intents=20, max_parallel=3)
    blackboard = RunBlackboard(SimpleNamespace(config=config))
    scheduler = Scheduler(
        planner=_BatchPlanner(intents),
        workers={"hunt": _worker, "evaluate": _worker, "reproduce": _worker},
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
        continue_on_item_error=True,
    )
    await scheduler.run()

    view = blackboard.view()
    assert view.completed_keys == frozenset({"stage3:AU-1", "stage5:V-ok"})
    assert view.failed_keys == frozenset(
        {"stage3:AU-2", "stage4:F-bad.json", "stage5:V-bad"}
    )
    assert len(config.task_errors) == 3
    joined = "\n".join(config.task_errors)
    assert "stage3" in joined and "AU-2" in joined
    assert "stage4" in joined and "F-bad.json" in joined
    assert "stage5" in joined and "V-bad" in joined


# ---------------------------------------------------------------------------
# P1 End-to-End Fine-Grained Pipeline tests
# ---------------------------------------------------------------------------


class _SpyReporter:
    def __init__(self) -> None:
        self.begun: list[int] = []
        self.ended: list[int] = []
        self.failed: list[int] = []

    def begin_stage(self, stage: int, description: str) -> None:
        del description
        self.begun.append(stage)

    def stage_progress(
        self,
        stage: int,
        items_done: int = 0,
        items_total: int = 0,
        detail: str = "",
    ) -> None:
        del stage, items_done, items_total, detail

    def end_stage(self, stage: int) -> None:
        self.ended.append(stage)

    def fail_stage(self, stage: int, error: BaseException) -> None:
        del error
        self.failed.append(stage)


class _FakeFineOps:
    def __init__(self, *, emit_sidecar: bool = True) -> None:
        self.emit_sidecar = emit_sidecar
        self.hunt_units_called: list[str] = []
        self.eval_findings_called: list[str] = []
        self.dedupe_called: list[list[str]] = []
        self.repro_vulns_called: list[str] = []
        self.disclose_reports_received: list[list[str]] = []

    async def setup(self, config: AuditConfig) -> None:
        Path(config.output_dir).mkdir(parents=True, exist_ok=True)
        for stage in range(1, 7):
            Path(stage_dir(config.output_dir, stage)).mkdir(
                parents=True, exist_ok=True
            )
        Path(stage4_paths(config.output_dir)["pending"]).mkdir(
            parents=True, exist_ok=True
        )

    async def context(self, config: AuditConfig, checkpoint: Any) -> Any:
        del checkpoint
        paths = stage1_paths(config.output_dir)
        Path(paths["record"]).write_text("{}", encoding="utf-8")
        Path(paths["focus"]).write_text("focus", encoding="utf-8")
        Path(paths["criteria"]).write_text("criteria", encoding="utf-8")
        return SimpleNamespace(
            research_record_path=paths["record"],
            auditing_focus_path=paths["focus"],
            vuln_criteria_path=paths["criteria"],
        )

    async def decompose(
        self, config: AuditConfig, checkpoint: Any, auditing_focus_path: str
    ) -> list[AnalysisUnit]:
        del checkpoint, auditing_focus_path
        directory = Path(config.output_dir) / "stage2-analysis-units"
        units: list[AnalysisUnit] = []
        for idx in (1, 2):
            path = directory / f"AU-{idx}.json"
            path.write_text(json.dumps({"id": f"AU-{idx}"}), encoding="utf-8")
            units.append(AnalysisUnit(f"AU-{idx}", str(path)))
        return units

    async def hunt_unit(
        self,
        unit_path: str,
        unit_index: int,
        total_units: int,
        config: AuditConfig,
        checkpoint: Any,
    ) -> list[str]:
        del unit_index, total_units, checkpoint
        au_id = Path(unit_path).stem
        self.hunt_units_called.append(au_id)
        findings_dir = Path(config.output_dir) / "stage3-findings"
        findings_dir.mkdir(parents=True, exist_ok=True)

        if au_id == "AU-1":
            f1 = findings_dir / "AU-1-F-1.json"
            f2 = findings_dir / "AU-1-F-fp.json"
            f1.write_text(json.dumps({"title": "High bug"}), encoding="utf-8")
            f2.write_text(json.dumps({"title": "False positive"}), encoding="utf-8")
            if self.emit_sidecar:
                sidecar_dir = Path(config.output_dir) / "stage3-observations"
                sidecar_dir.mkdir(parents=True, exist_ok=True)
                sidecar_payload = {
                    "observations": [
                        {
                            "file_path": "src/auth/login.py",
                            "function_name": "verify_token",
                            "lines": "10-42",
                            "kind": "trust_boundary",
                            "conclusion": "Accepts untrusted JWT header directly",
                            "evidence": ["src/auth/login.py:18"],
                        }
                    ],
                    "followups": [
                        {
                            "kind": "trace_flow",
                            "subject_type": "flow",
                            "subject_id": "flow-jwt",
                            "depth": 1,
                            "depends_on": ["stage3:AU-1"],
                            "inputs": {"target": "src/auth/login.py:verify_token"},
                        },
                        {
                            "kind": "trace_flow",
                            "subject_type": "flow",
                            "subject_id": "flow-too-deep",
                            "depth": 3,
                            "depends_on": ["stage3:AU-1"],
                            "inputs": {"target": "src/auth/deep.py:chain"},
                        },
                    ],
                }
                (sidecar_dir / "AU-1.json").write_text(
                    json.dumps(sidecar_payload), encoding="utf-8"
                )
            return [str(f1), str(f2)]

        if au_id == "AU-2":
            f3 = findings_dir / "AU-2-F-1.json"
            f3.write_text(json.dumps({"title": "Low bug"}), encoding="utf-8")
            return [str(f3)]

        return []

    async def evaluate_finding(
        self,
        finding_path: str,
        config: AuditConfig,
        checkpoint: Any,
    ) -> str | None:
        del checkpoint
        fname = Path(finding_path).name
        self.eval_findings_called.append(fname)
        if "fp" in fname:
            return None
        pending_dir = Path(stage4_paths(config.output_dir)["pending"])
        pending_dir.mkdir(parents=True, exist_ok=True)
        out_path = pending_dir / fname
        if fname.startswith("AU-1"):
            payload = {"id": "H-01", "severity": "High", "cvss_score": 8.2}
        else:
            payload = {"id": "L-01", "severity": "Low", "cvss_score": 3.1}
        out_path.write_text(json.dumps(payload), encoding="utf-8")
        return str(out_path)

    async def dedupe_stage4(
        self,
        pending_files: list[str],
        config: AuditConfig,
        checkpoint: Any,
    ) -> list[str]:
        del checkpoint
        self.dedupe_called.append(list(pending_files))
        vuln_dir = Path(stage_dir(config.output_dir, 4))
        vuln_dir.mkdir(parents=True, exist_ok=True)
        promoted: list[str] = []
        for src in sorted(pending_files):
            data = json.loads(Path(src).read_text(encoding="utf-8"))
            dst = vuln_dir / f"{data['id']}.json"
            dst.write_text(json.dumps(data), encoding="utf-8")
            promoted.append(str(dst))
        return promoted

    async def reproduce_vuln(
        self,
        vuln_path: str,
        config: AuditConfig,
        checkpoint: Any,
    ) -> str | None:
        del checkpoint
        data = json.loads(Path(vuln_path).read_text(encoding="utf-8"))
        vuln_id = str(data["id"])
        self.repro_vulns_called.append(vuln_id)
        poc_dir = Path(stage_dir(config.output_dir, 5)) / vuln_id
        poc_dir.mkdir(parents=True, exist_ok=True)
        report = poc_dir / "report.md"
        report.write_text(f"# PoC {vuln_id}\n", encoding="utf-8")
        return str(report)

    async def disclose(
        self,
        stage5_reports: list[str],
        config: AuditConfig,
        checkpoint: Any,
        progress: object | None = None,
    ) -> list[str]:
        del checkpoint, progress
        self.disclose_reports_received.append(list(stage5_reports))
        out_dir = Path(stage_dir(config.output_dir, 6))
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / "H-01.md"
        out.write_text("# Disclosure H-01\n", encoding="utf-8")
        return [str(out)]

    async def unused_coarse(self, *args: Any, **kwargs: Any) -> list[str]:
        raise AssertionError("Coarse stage 3/4/5 should not be called in full fine mode")


def _install_fake_fine_ops(
    monkeypatch: pytest.MonkeyPatch, ops: _FakeFineOps
) -> None:
    monkeypatch.setattr(orchestrator, "run_setup", ops.setup)
    monkeypatch.setattr(orchestrator, "run_stage1", ops.context)
    monkeypatch.setattr(orchestrator, "run_stage2", ops.decompose)
    monkeypatch.setattr(orchestrator, "run_stage3", ops.unused_coarse)
    monkeypatch.setattr(orchestrator, "run_stage4", ops.unused_coarse)
    monkeypatch.setattr(orchestrator, "run_stage5", ops.unused_coarse)
    monkeypatch.setattr(orchestrator, "run_stage6", ops.disclose)
    monkeypatch.setattr(orchestrator, "default_hunt_unit", ops.hunt_unit)
    monkeypatch.setattr(
        orchestrator, "default_evaluate_finding", ops.evaluate_finding
    )
    monkeypatch.setattr(orchestrator, "default_dedupe_stage4", ops.dedupe_stage4)
    monkeypatch.setattr(
        orchestrator, "default_reproduce_vuln", ops.reproduce_vuln
    )


async def test_fine_grained_pipeline_e2e_observations_followups_and_stages(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    config = _config(tmp_path, "fine-out", max_parallel=2)
    run_id = store.create_run(config)
    config.planner_store = store
    config.audit_run_id = run_id

    ops = _FakeFineOps(emit_sidecar=True)
    _install_fake_fine_ops(monkeypatch, ops)
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "fine")
    monkeypatch.setenv("CODE_AUDITOR_PLANNER_STAGES", "3,4,5")
    monkeypatch.setenv("CODE_AUDITOR_MAX_DEPTH", "2")

    reporter = _SpyReporter()
    await orchestrator._run_audit_stages(config, reporter=reporter)

    # Per-AU hunt, per-finding evaluate, dedupe barrier, severity-gated reproduce, coarse disclose.
    assert sorted(ops.hunt_units_called) == ["AU-1", "AU-2"]
    assert sorted(ops.eval_findings_called) == [
        "AU-1-F-1.json",
        "AU-1-F-fp.json",
        "AU-2-F-1.json",
    ]
    assert len(ops.dedupe_called) == 1
    assert ops.repro_vulns_called == ["H-01"]
    assert len(ops.disclose_reports_received) == 1
    assert [Path(p).parent.name for p in ops.disclose_reports_received[0]] == [
        "H-01"
    ]

    # Work items in SQLite: fine keys, dropped FP does not fail run, trace_flow ran.
    items_by_id = {
        item["work_item_id"]: item for item in store.list_work_items(run_id)
    }
    assert items_by_id["stage3:AU-1"]["status"] == "done"
    assert items_by_id["stage3:AU-2"]["status"] == "done"
    assert items_by_id["stage3:trace_flow:flow-jwt"]["status"] == "done"
    assert "stage3:trace_flow:flow-too-deep" not in items_by_id
    assert items_by_id["stage4:AU-1-F-1.json"]["status"] == "done"
    assert items_by_id["stage4:AU-1-F-fp.json"]["status"] == "dropped"
    assert items_by_id["stage4:AU-2-F-1.json"]["status"] == "done"
    assert items_by_id["stage4:dedupe"]["status"] == "done"
    assert items_by_id["stage5:H-01"]["status"] == "done"
    assert "stage5:L-01" not in items_by_id
    assert items_by_id["stage6"]["status"] == "done"

    # Suppressed candidates recorded in planner_decisions (depth-exceeded followup + Low vuln).
    decisions = store.list_planner_decisions(run_id)
    all_suppressed = [
        entry for dec in decisions for entry in dec.get("suppressed") or []
    ]
    assert any(
        entry.get("subject_id") == "flow-too-deep"
        and "max_depth" in str(entry.get("reason", ""))
        for entry in all_suppressed
    )
    assert any(
        entry.get("vuln_id") == "L-01"
        and "selection policy" in str(entry.get("reason", ""))
        for entry in all_suppressed
    )

    # Stage lifecycle recorded cleanly for stages 0..6 without duplicate resets.
    assert reporter.failed == []
    for stage in range(7):
        assert reporter.begun.count(stage) == 1
        assert reporter.ended.count(stage) == 1
    stage_state = read_stage_state(config.output_dir)
    for stage in range(7):
        assert stage_state[stage]["status"] == "done"

    # Observations & work edges persisted in SQLite.
    obs_rows = store.list_observations(run_id)
    assert len(obs_rows) == 1
    assert obs_rows[0]["kind"] == "trust_boundary"
    assert obs_rows[0]["payload"]["file_path"] == "src/auth/login.py"

    edges = store.list_work_edges(run_id)
    edge_tuples = {(e["src_id"], e["dst_id"], e["relation"]) for e in edges}
    assert ("stage2", "stage3:AU-1", "depends_on") in edge_tuples
    assert ("stage3:AU-1", "stage3:trace_flow:flow-jwt", "depends_on") in edge_tuples

    # Deterministic read-only markdown mirror rendered under output_dir/observations/.
    mirror_files = sorted(
        (Path(config.output_dir) / "observations").rglob("*.md")
    )
    assert len(mirror_files) == 1
    mirror_text = mirror_files[0].read_text(encoding="utf-8")
    assert "Read-only mirror" in mirror_text
    assert "# src/auth/login.py" in mirror_text
    assert "## verify_token" in mirror_text
    assert "Accepts untrusted JWT header directly" in mirror_text


async def test_fine_grained_pipeline_resume_skips_completed_fine_checkpoints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    config = _config(tmp_path, "resume-out", max_parallel=2)
    run_id = store.create_run(config)
    config.planner_store = store
    config.audit_run_id = run_id

    # Seed Stage 3/4/5 fine checkpoints before running in resume mode.
    Path(config.output_dir).mkdir(parents=True, exist_ok=True)
    checkpoint = CheckpointManager(config.output_dir, resume=True)
    checkpoint.mark_complete("stage3:AU-1")
    checkpoint.mark_complete("stage4:AU-2-F-1.json")

    config.resume = True
    ops = _FakeFineOps(emit_sidecar=False)
    _install_fake_fine_ops(monkeypatch, ops)
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "fine")
    monkeypatch.setenv("CODE_AUDITOR_PLANNER_STAGES", "3,4,5")

    await orchestrator._run_audit_stages(config, reporter=None)

    # AU-1 was checkpointed so only AU-2 should be hunted.
    assert ops.hunt_units_called == ["AU-2"]
    # AU-2-F-1.json was checkpointed so evaluate_finding should be skipped.
    assert ops.eval_findings_called == []
    # Dedupe and disclose still settle cleanly.
    assert len(ops.dedupe_called) == 1
    assert len(ops.disclose_reports_received) == 1
