from __future__ import annotations

import json
import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from code_auditor import orchestrator
from code_auditor.config import AnalysisUnit, AuditConfig
from code_auditor.db import AuditStore
from code_auditor.layout import stage1_paths, stage4_paths, stage_dir
from code_auditor.planner import (
    Budget,
    DispatchPolicy,
    DynamicPlanner,
    Intent,
    PlannerBudgetError,
    PlannerJournal,
    ReplayPlanner,
    RunBlackboard,
    Scheduler,
    WorkerReport,
    normalize_decisions_for_determinism,
    normalize_work_items_for_determinism,
    replay_from_store,
    resolve_planner_mode,
)
from code_auditor.stage_state import read_stage_state


def _config(
    tmp_path: Path,
    name: str,
    *,
    max_parallel: int = 2,
    target_au_count: int = 5,
) -> AuditConfig:
    return AuditConfig(
        target=str(tmp_path / "src"),
        output_dir=str(tmp_path / name),
        max_parallel=max_parallel,
        target_au_count=target_au_count,
        resume=False,
        trajectory_enabled=False,
    )


def _make_store_blackboard(
    tmp_path: Path,
    db_name: str = "audits.db",
    *,
    config: AuditConfig | None = None,
) -> tuple[AuditStore, int, RunBlackboard]:
    store = AuditStore(str(tmp_path / db_name))
    cfg = config or _config(tmp_path, "out", max_parallel=1)
    run_id = store.create_run(cfg)
    journal = PlannerJournal(store, run_id)
    blackboard = RunBlackboard(SimpleNamespace(config=cfg), journal=journal)
    return store, run_id, blackboard


def _all_suppressed(decisions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [entry for dec in decisions for entry in (dec.get("suppressed") or [])]


def test_resolve_planner_mode_dynamic() -> None:
    assert resolve_planner_mode({"CODE_AUDITOR_PLANNER": "dynamic"}) == "dynamic"
    assert resolve_planner_mode({"CODE_AUDITOR_PLANNER": "DYNAMIC"}) == "dynamic"


# ---------------------------------------------------------------------------
# Rule 1: dynamic_trace_flow
# ---------------------------------------------------------------------------


async def test_dynamic_rule1_trace_flow_chain_accumulates_depth_and_suppresses_deeper_hops(
    tmp_path: Path,
) -> None:
    store, run_id, blackboard = _make_store_blackboard(tmp_path)
    au_path = tmp_path / "AU-1.json"
    au_path.write_text(json.dumps({"id": "AU-1"}), encoding="utf-8")

    observed_depths: dict[str, int] = {}
    observed_deps: dict[str, tuple[str, ...]] = {}

    async def _worker(intent: Intent, _ctx: object) -> WorkerReport:
        observed_deps[intent.idempotency_key] = intent.depends_on
        if "depth" in intent.inputs:
            observed_depths[intent.idempotency_key] = int(intent.inputs["depth"])

        if intent.kind == "decompose":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=(str(au_path),),
            )
        if intent.idempotency_key == "stage3:AU-1":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                followups=(
                    {
                        "kind": "trace_flow",
                        "subject_type": "flow",
                        "subject_id": "hop-1",
                        "inputs": {"target": "a.py:f1"},
                    },
                ),
            )
        if intent.idempotency_key == "stage3:trace_flow:hop-1":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                followups=(
                    {
                        "kind": "trace_flow",
                        "subject_type": "flow",
                        "subject_id": "hop-2",
                        "inputs": {"target": "b.py:f2"},
                    },
                ),
            )
        if intent.idempotency_key == "stage3:trace_flow:hop-2":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                followups=(
                    {
                        "kind": "trace_flow",
                        "subject_type": "flow",
                        "subject_id": "hop-3",
                        "inputs": {"target": "c.py:f3"},
                    },
                ),
            )
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
        )

    budget = Budget(max_intents=32, max_depth=2, max_parallel=1)
    planner = DynamicPlanner(run_id=run_id, budget=budget)
    workers = {
        k: _worker
        for k in (
            "setup",
            "context",
            "decompose",
            "hunt",
            "trace_flow",
            "evaluate",
            "dedupe",
            "reproduce",
            "disclose",
        )
    }
    scheduler = Scheduler(
        planner=planner,
        workers=workers,
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )
    await scheduler.run()

    assert observed_depths["stage3:AU-1"] == 0
    assert observed_depths["stage3:trace_flow:hop-1"] == 1
    assert observed_depths["stage3:trace_flow:hop-2"] == 2
    assert "stage3:trace_flow:hop-3" not in observed_depths

    assert observed_deps["stage3:trace_flow:hop-1"] == ("stage3:AU-1",)
    assert observed_deps["stage3:trace_flow:hop-2"] == ("stage3:trace_flow:hop-1",)

    decisions = store.list_planner_decisions(run_id)
    assert any(dec.get("rule") == "dynamic_trace_flow" for dec in decisions)
    suppressed = _all_suppressed(decisions)
    assert any(
        entry.get("subject_id") == "hop-3"
        and entry.get("depth") == 3
        and entry.get("rule") == "dynamic_trace_flow"
        and "max_depth" in str(entry.get("reason", ""))
        for entry in suppressed
    )


# ---------------------------------------------------------------------------
# Rule 2: dynamic_split_au
# ---------------------------------------------------------------------------


async def test_dynamic_rule2_split_au_hunts_children_and_enforces_target_au_count(
    tmp_path: Path,
) -> None:
    store, run_id, blackboard = _make_store_blackboard(tmp_path)
    root_au = tmp_path / "AU-big.json"
    child_a = tmp_path / "AU-big-a.json"
    child_b = tmp_path / "AU-big-b.json"
    for p in (root_au, child_a, child_b):
        p.write_text(json.dumps({"id": p.stem}), encoding="utf-8")

    hunted: list[str] = []
    deps_seen: dict[str, tuple[str, ...]] = {}

    async def _worker(intent: Intent, _ctx: object) -> WorkerReport:
        deps_seen[intent.idempotency_key] = intent.depends_on
        if intent.kind == "decompose":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=(str(root_au),),
            )
        if intent.kind == "hunt":
            hunted.append(intent.subject.id)
            if intent.subject.id == "AU-big":
                return WorkerReport(
                    work_item_id=intent.idempotency_key,
                    intent_id=intent.intent_id,
                    status="ready",
                    followups=(
                        {
                            "kind": "split_au",
                            "subject_id": "AU-big-split-1",
                            "inputs": {"child_au_paths": [str(child_a), str(child_b)]},
                        },
                        {
                            "kind": "split_au",
                            "subject_id": "AU-big-split-2",
                            "inputs": {"child_au_paths": [str(tmp_path / "AU-extra.json")]},
                        },
                    ),
                )
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
            )
        if intent.kind == "split_au":
            children = tuple(intent.inputs.get("child_au_paths") or ())
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=children,
            )
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
        )

    budget = Budget(max_intents=32, max_depth=2, max_parallel=1)
    # 1 root AU + 1 allowed split hits target_au_count=2; second split must be suppressed.
    planner = DynamicPlanner(run_id=run_id, budget=budget, target_au_count=2)
    workers = {
        k: _worker
        for k in (
            "setup",
            "context",
            "decompose",
            "hunt",
            "split_au",
            "evaluate",
            "dedupe",
            "reproduce",
            "disclose",
        )
    }
    scheduler = Scheduler(
        planner=planner,
        workers=workers,
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )
    await scheduler.run()

    assert hunted == ["AU-big", "AU-big-a", "AU-big-b"]
    assert deps_seen["stage3:AU-big-a"] == ("stage2:split_au:AU-big-split-1",)
    assert deps_seen["stage3:AU-big-b"] == ("stage2:split_au:AU-big-split-1",)
    assert "stage2:split_au:AU-big-split-2" not in deps_seen

    decisions = store.list_planner_decisions(run_id)
    assert any(dec.get("rule") == "dynamic_split_au" for dec in decisions)
    suppressed = _all_suppressed(decisions)
    assert any(
        entry.get("subject_id") == "AU-big-split-2"
        and entry.get("rule") == "dynamic_split_au"
        and entry.get("reason") == "target_au_count reached"
        for entry in suppressed
    )


# ---------------------------------------------------------------------------
# Rule 3: dynamic_stage4_variant
# ---------------------------------------------------------------------------


async def test_dynamic_rule3_stage4_variant_runs_before_dedupe_and_passes_artifacts(
    tmp_path: Path,
) -> None:
    store, run_id, blackboard = _make_store_blackboard(tmp_path)
    au_path = tmp_path / "AU-1.json"
    finding_orig = tmp_path / "AU-1-F-1.json"
    finding_var = tmp_path / "AU-1-F-1-var.json"
    pending_orig = tmp_path / "pending-orig.json"
    pending_var = tmp_path / "pending-var.json"
    for p, payload in (
        (au_path, {"id": "AU-1"}),
        (finding_orig, {"title": "Orig"}),
        (finding_var, {"title": "Variant"}),
        (pending_orig, {"id": "H-01", "severity": "High"}),
        (pending_var, {"id": "H-02", "severity": "High"}),
    ):
        p.write_text(json.dumps(payload), encoding="utf-8")

    order: list[str] = []
    dedupe_inputs: dict[str, Any] = {}
    dedupe_deps: tuple[str, ...] = ()
    dedupe_stage4_artifacts: tuple[str, ...] = ()

    async def _worker(intent: Intent, _ctx: object) -> WorkerReport:
        nonlocal dedupe_inputs, dedupe_deps, dedupe_stage4_artifacts
        order.append(intent.idempotency_key)
        if intent.kind == "decompose":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=(str(au_path),),
            )
        if intent.kind == "hunt":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=(str(finding_orig),),
            )
        if intent.idempotency_key == "stage4:AU-1-F-1.json":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=(str(pending_orig),),
                followups=(
                    {
                        "kind": "variant",
                        "variant_id": "V-var-1",
                        "finding_path": str(finding_var),
                    },
                ),
            )
        if intent.idempotency_key == "stage4:variant:V-var-1":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=(str(pending_var),),
            )
        if intent.kind == "dedupe":
            dedupe_inputs = dict(intent.inputs)
            dedupe_deps = intent.depends_on
            dedupe_stage4_artifacts = blackboard.view().artifacts_for_stage(4)
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=dedupe_stage4_artifacts,
            )
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
        )

    budget = Budget(max_intents=32, max_depth=2, max_parallel=1)
    planner = DynamicPlanner(run_id=run_id, budget=budget)
    workers = {
        k: _worker
        for k in (
            "setup",
            "context",
            "decompose",
            "hunt",
            "evaluate",
            "dedupe",
            "reproduce",
            "disclose",
        )
    }
    scheduler = Scheduler(
        planner=planner,
        workers=workers,
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )
    await scheduler.run()

    assert "stage4:variant:V-var-1" in order
    assert "stage4:dedupe" in order
    assert order.index("stage4:variant:V-var-1") < order.index("stage4:dedupe")

    assert "stage4:AU-1-F-1.json" in dedupe_deps
    assert "stage4:variant:V-var-1" in dedupe_deps
    assert str(finding_var) in dedupe_inputs.get("finding_paths", [])
    assert str(pending_orig) in dedupe_stage4_artifacts
    assert str(pending_var) in dedupe_stage4_artifacts

    decisions = store.list_planner_decisions(run_id)
    assert any(dec.get("rule") == "dynamic_stage4_variant" for dec in decisions)


# ---------------------------------------------------------------------------
# Rule 4: dynamic_stage5_retest
# ---------------------------------------------------------------------------


async def test_dynamic_rule4_stage5_retest_on_drop_and_fail_hands_off_to_disclose(
    tmp_path: Path,
) -> None:
    cfg = _config(tmp_path, "retest-out", max_parallel=1)
    store, run_id, blackboard = _make_store_blackboard(tmp_path, config=cfg)

    vuln_drop = tmp_path / "H-01.json"
    vuln_fail = tmp_path / "H-02.json"
    report_1 = tmp_path / "poc-H-01.md"
    report_2 = tmp_path / "poc-H-02.md"
    vuln_drop.write_text(json.dumps({"id": "H-01", "severity": "High"}), encoding="utf-8")
    vuln_fail.write_text(json.dumps({"id": "H-02", "severity": "High"}), encoding="utf-8")
    report_1.write_text("# PoC H-01", encoding="utf-8")
    report_2.write_text("# PoC H-02", encoding="utf-8")

    retest_strategies: dict[str, str] = {}
    disclose_intent_seen: list[Intent] = []

    async def _worker(intent: Intent, _ctx: object) -> WorkerReport:
        if intent.kind == "dedupe":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=(str(vuln_drop), str(vuln_fail)),
            )
        if intent.idempotency_key == "stage5:H-01":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="dropped",
                detail="initial harness failed to reproduce",
            )
        if intent.idempotency_key == "stage5:H-02":
            raise RuntimeError("transient PoC crash")
        if intent.kind == "retest":
            retest_strategies[intent.idempotency_key] = str(
                intent.inputs.get("strategy") or ""
            )
            artifact = str(report_1) if intent.subject.id == "H-01" else str(report_2)
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=(artifact,),
            )
        if intent.kind == "disclose":
            disclose_intent_seen.append(intent)
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
        )

    budget = Budget(max_intents=32, max_depth=3, max_parallel=1)
    planner = DynamicPlanner(run_id=run_id, budget=budget, max_retest_attempts=2)
    workers = {
        k: _worker
        for k in (
            "setup",
            "context",
            "decompose",
            "hunt",
            "evaluate",
            "dedupe",
            "reproduce",
            "retest",
            "disclose",
        )
    }
    scheduler = Scheduler(
        planner=planner,
        workers=workers,
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
        continue_on_item_error=True,
    )
    await scheduler.run()

    assert retest_strategies == {
        "stage5:H-01:retest:1": "alternate_harness",
        "stage5:H-02:retest:1": "alternate_harness",
    }
    assert len(disclose_intent_seen) == 1
    disclose_intent = disclose_intent_seen[0]
    assert set(disclose_intent.inputs.get("stage5_reports", ())) == {
        str(report_1),
        str(report_2),
    }
    assert set(disclose_intent.depends_on) == {
        "stage5:H-01:retest:1",
        "stage5:H-02:retest:1",
    }

    decisions = store.list_planner_decisions(run_id)
    assert any(dec.get("rule") == "dynamic_stage5_retest" for dec in decisions)


async def test_dynamic_rule4_stage5_retest_exhaustion_settles_without_loop(
    tmp_path: Path,
) -> None:
    store, run_id, blackboard = _make_store_blackboard(tmp_path)
    vuln = tmp_path / "H-99.json"
    vuln.write_text(json.dumps({"id": "H-99", "severity": "High"}), encoding="utf-8")

    stage5_keys: list[str] = []

    async def _worker(intent: Intent, _ctx: object) -> WorkerReport:
        if intent.kind == "dedupe":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                artifacts=(str(vuln),),
            )
        if intent.kind in {"reproduce", "retest"}:
            stage5_keys.append(intent.idempotency_key)
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="dropped",
                detail="cannot reproduce",
            )
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
        )

    budget = Budget(max_intents=32, max_depth=4, max_parallel=1)
    planner = DynamicPlanner(run_id=run_id, budget=budget, max_retest_attempts=2)
    workers = {
        k: _worker
        for k in (
            "setup",
            "context",
            "decompose",
            "hunt",
            "evaluate",
            "dedupe",
            "reproduce",
            "retest",
            "disclose",
        )
    }
    scheduler = Scheduler(
        planner=planner,
        workers=workers,
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )
    await scheduler.run()

    # Initial reproduce (attempt 1) + 1 retest (attempt 2) reaches max_retest_attempts=2.
    assert stage5_keys == ["stage5:H-99", "stage5:H-99:retest:1"]
    assert "stage6" in blackboard.view().completed_keys

    decisions = store.list_planner_decisions(run_id)
    suppressed = _all_suppressed(decisions)
    assert any(
        entry.get("vuln_id") == "H-99"
        and entry.get("rule") == "dynamic_stage5_retest"
        and "max_retest_attempts" in str(entry.get("reason", ""))
        for entry in suppressed
    )


# ---------------------------------------------------------------------------
# Budget & Stop Rules
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("max_parallel", [1, 2])
async def test_budget_stop_max_intents_records_decision_in_sqlite(
    tmp_path: Path, max_parallel: int
) -> None:
    store, run_id, blackboard = _make_store_blackboard(
        tmp_path, db_name=f"max-intents-{max_parallel}.db"
    )

    async def _ok_worker(intent: Intent, _ctx: object) -> WorkerReport:
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
        )

    budget = Budget(max_intents=2, max_parallel=max_parallel)
    planner = DynamicPlanner(run_id=run_id, budget=budget)
    workers = {
        k: _ok_worker
        for k in ("setup", "context", "decompose", "hunt", "evaluate", "dedupe", "reproduce", "disclose")
    }
    scheduler = Scheduler(
        planner=planner,
        workers=workers,
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )

    with pytest.raises(PlannerBudgetError, match="budget exhausted"):
        await scheduler.run()

    decisions = store.list_planner_decisions(run_id)
    stop_decisions = [dec for dec in decisions if dec.get("rule") == "budget_stop"]
    assert len(stop_decisions) == 1
    stop = stop_decisions[0]
    assert stop["budget"]["max_intents"] == 2
    assert stop["budget"]["intents_used"] == 2
    assert stop["budget"]["exhausted"] is True
    assert stop["suppressed"]


@pytest.mark.parametrize("max_parallel", [1, 2])
async def test_budget_stop_max_wall_seconds_records_decision_in_sqlite(
    tmp_path: Path, max_parallel: int
) -> None:
    store, run_id, blackboard = _make_store_blackboard(
        tmp_path, db_name=f"max-wall-{max_parallel}.db"
    )
    budget = Budget(max_intents=64, max_wall_seconds=0.05, max_parallel=max_parallel)

    async def _worker(intent: Intent, _ctx: object) -> WorkerReport:
        if intent.kind == "setup":
            # Deterministically expire wall-clock budget after stage 0 completes.
            budget.started_at -= 1.0
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
        )

    planner = DynamicPlanner(run_id=run_id, budget=budget)
    workers = {
        k: _worker
        for k in ("setup", "context", "decompose", "hunt", "evaluate", "dedupe", "reproduce", "disclose")
    }
    scheduler = Scheduler(
        planner=planner,
        workers=workers,
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
    )

    with pytest.raises(PlannerBudgetError, match="budget exhausted"):
        await scheduler.run()

    decisions = store.list_planner_decisions(run_id)
    stop_decisions = [dec for dec in decisions if dec.get("rule") == "budget_stop"]
    assert len(stop_decisions) == 1
    stop = stop_decisions[0]
    assert stop["budget"]["max_wall_seconds"] == pytest.approx(0.05)
    assert stop["budget"]["exhausted"] is True
    assert stop["budget"]["intents_used"] == 1


# ---------------------------------------------------------------------------
# End-to-End CODE_AUDITOR_PLANNER=dynamic + Replay & Determinism
# ---------------------------------------------------------------------------


class _FakeDynamicOps:
    """Fake stage operations exercising all four P2 dynamic rules end-to-end."""

    def __init__(self) -> None:
        self.hunt_units_called: list[str] = []
        self.eval_findings_called: list[str] = []
        self.dedupe_called: list[list[str]] = []
        self.repro_calls: list[tuple[str, str | None]] = []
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
        au_dir = Path(config.output_dir) / "stage2-analysis-units"
        au_dir.mkdir(parents=True, exist_ok=True)
        au1 = au_dir / "AU-1.json"
        au1.write_text(json.dumps({"id": "AU-1"}), encoding="utf-8")
        return [AnalysisUnit("AU-1", str(au1))]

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
        sidecar_dir = Path(config.output_dir) / "stage3-observations"
        sidecar_dir.mkdir(parents=True, exist_ok=True)

        if au_id == "AU-1":
            f1 = findings_dir / "AU-1-F-1.json"
            f1.write_text(json.dumps({"title": "Primary bug"}), encoding="utf-8")

            au_dir = Path(config.output_dir) / "stage2-analysis-units"
            child_au = au_dir / "AU-1a.json"
            child_au.write_text(json.dumps({"id": "AU-1a"}), encoding="utf-8")

            # Seed sidecar for AU-1 (observation + trace_flow hop-1 + 2 split_au requests)
            (sidecar_dir / "AU-1.json").write_text(
                json.dumps(
                    {
                        "observations": [
                            {
                                "file_path": "src/api/auth.py",
                                "function_name": "parse_session",
                                "lines": "12-30",
                                "kind": "trust_boundary",
                                "conclusion": "Unvalidated session cookie reaches SQL query",
                                "evidence": ["src/api/auth.py:19"],
                            }
                        ],
                        "followups": [
                            {
                                "kind": "trace_flow",
                                "subject_type": "flow",
                                "subject_id": "flow-hop-1",
                                "inputs": {"target": "src/api/auth.py:parse_session"},
                            },
                            {
                                "kind": "split_au",
                                "subject_type": "analysis_unit",
                                "subject_id": "AU-1-split-ok",
                                "inputs": {"child_au_paths": [str(child_au)]},
                            },
                            {
                                "kind": "split_au",
                                "subject_type": "analysis_unit",
                                "subject_id": "AU-1-split-over",
                                "inputs": {"child_au_paths": [str(au_dir / "AU-1b.json")]},
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )
            # Sidecar for trace_flow hop-1 -> emits hop-2 (depth 2, allowed)
            (sidecar_dir / "flow-hop-1.json").write_text(
                json.dumps(
                    {
                        "followups": [
                            {
                                "kind": "trace_flow",
                                "subject_type": "flow",
                                "subject_id": "flow-hop-2",
                                "inputs": {"target": "src/api/db.py:query"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            # Sidecar for trace_flow hop-2 -> emits hop-3 (depth 3, suppressed by max_depth=2)
            (sidecar_dir / "flow-hop-2.json").write_text(
                json.dumps(
                    {
                        "followups": [
                            {
                                "kind": "trace_flow",
                                "subject_type": "flow",
                                "subject_id": "flow-hop-3",
                                "inputs": {"target": "src/api/db.py:exec"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            return [str(f1)]

        if au_id == "AU-1a":
            f_child = findings_dir / "AU-1a-F-1.json"
            f_child.write_text(json.dumps({"title": "Child AU bug"}), encoding="utf-8")
            return [str(f_child)]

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
        pending_dir = Path(stage4_paths(config.output_dir)["pending"])
        pending_dir.mkdir(parents=True, exist_ok=True)
        out_path = pending_dir / fname

        if fname == "AU-1-F-1.json":
            # Write variant finding + stage4 sidecar triggering dynamic_stage4_variant
            variant_finding = Path(config.output_dir) / "stage3-findings" / "AU-1-F-1-var.json"
            variant_finding.write_text(
                json.dumps({"title": "Sibling variant bug"}), encoding="utf-8"
            )
            s4_sidecar_dir = Path(config.output_dir) / "stage4-observations"
            s4_sidecar_dir.mkdir(parents=True, exist_ok=True)
            (s4_sidecar_dir / "AU-1-F-1.json").write_text(
                json.dumps(
                    {
                        "followups": [
                            {
                                "kind": "variant",
                                "variant_id": "V-var-1",
                                "finding_path": str(variant_finding),
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            payload = {"id": "H-01", "severity": "High", "cvss_score": 8.5}
        elif fname == "AU-1-F-1-var.json":
            payload = {"id": "H-02", "severity": "High", "cvss_score": 8.1}
        else:
            payload = {"id": "L-01", "severity": "Low", "cvss_score": 3.0}

        out_path.write_text(json.dumps(payload), encoding="utf-8")
        return str(out_path)

    async def dedupe_stage4(
        self,
        pending_files: list[str],
        config: AuditConfig,
        checkpoint: Any,
    ) -> list[str]:
        del checkpoint
        self.dedupe_called.append(sorted(pending_files))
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
        *,
        strategy: str | None = None,
    ) -> str | None:
        del checkpoint
        data = json.loads(Path(vuln_path).read_text(encoding="utf-8"))
        vuln_id = str(data["id"])
        self.repro_calls.append((vuln_id, strategy))

        if vuln_id == "H-01":
            # First attempt fails (dropped); retest with alternate_harness succeeds.
            if strategy is None:
                return None
            poc_dir = Path(stage_dir(config.output_dir, 5)) / vuln_id
            poc_dir.mkdir(parents=True, exist_ok=True)
            report = poc_dir / "report.md"
            report.write_text(f"# PoC {vuln_id} ({strategy})\n", encoding="utf-8")
            return str(report)

        # H-02 fails every attempt until max_retest_attempts exhausts.
        return None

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
        raise AssertionError("Coarse stage 3/4/5 should not be called in dynamic mode")


def _install_fake_dynamic_ops(
    monkeypatch: pytest.MonkeyPatch, ops: _FakeDynamicOps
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


async def test_dynamic_pipeline_e2e_via_run_audit_all_four_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    config = _config(tmp_path, "dynamic-out", max_parallel=1, target_au_count=2)
    run_id = store.create_run(config)
    config.planner_store = store
    config.audit_run_id = run_id

    ops = _FakeDynamicOps()
    _install_fake_dynamic_ops(monkeypatch, ops)
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "dynamic")
    monkeypatch.setenv("CODE_AUDITOR_PLANNER_STAGES", "3,4,5")
    monkeypatch.setenv("CODE_AUDITOR_MAX_DEPTH", "2")

    await orchestrator.run_audit(config)

    # Rule 2: root AU-1 + child AU-1a hunted.
    assert ops.hunt_units_called == ["AU-1", "AU-1a"]
    # Rule 3: primary, child, and variant evaluated; dedupe received all 3 pending artifacts.
    assert set(ops.eval_findings_called) == {
        "AU-1-F-1.json",
        "AU-1a-F-1.json",
        "AU-1-F-1-var.json",
    }
    assert len(ops.dedupe_called) == 1
    assert {Path(p).name for p in ops.dedupe_called[0]} == {
        "AU-1-F-1.json",
        "AU-1a-F-1.json",
        "AU-1-F-1-var.json",
    }
    # Rule 4: H-01 retried and succeeded with alternate_harness; H-02 exhausted.
    assert ("H-01", None) in ops.repro_calls
    assert ("H-01", "alternate_harness") in ops.repro_calls
    assert ("H-02", None) in ops.repro_calls
    assert ("H-02", "alternate_harness") in ops.repro_calls
    # Stage 6 received H-01's retest report.
    assert len(ops.disclose_reports_received) == 1
    assert [Path(p).parent.name for p in ops.disclose_reports_received[0]] == ["H-01"]

    # Verify work items in SQLite.
    items_by_id = {
        item["work_item_id"]: item for item in store.list_work_items(run_id)
    }
    assert items_by_id["stage3:AU-1"]["status"] == "done"
    assert items_by_id["stage3:trace_flow:flow-hop-1"]["status"] == "done"
    assert items_by_id["stage3:trace_flow:flow-hop-2"]["status"] == "done"
    assert "stage3:trace_flow:flow-hop-3" not in items_by_id
    assert items_by_id["stage2:split_au:AU-1-split-ok"]["status"] == "done"
    assert "stage2:split_au:AU-1-split-over" not in items_by_id
    assert items_by_id["stage3:AU-1a"]["status"] == "done"
    assert items_by_id["stage4:variant:V-var-1"]["status"] == "done"
    assert items_by_id["stage4:dedupe"]["status"] == "done"
    assert items_by_id["stage5:H-01"]["status"] == "dropped"
    assert items_by_id["stage5:H-01:retest:1"]["status"] == "done"
    assert items_by_id["stage5:H-02"]["status"] == "dropped"
    assert items_by_id["stage5:H-02:retest:1"]["status"] == "dropped"
    assert items_by_id["stage6"]["status"] == "done"

    # All 4 dynamic rules + expected suppressions recorded in planner_decisions.
    decisions = store.list_planner_decisions(run_id)
    rules = {dec.get("rule") for dec in decisions}
    assert {
        "dynamic_trace_flow",
        "dynamic_split_au",
        "dynamic_stage4_variant",
        "dynamic_stage5_retest",
    }.issubset(rules)

    suppressed = _all_suppressed(decisions)
    assert any(
        e.get("subject_id") == "flow-hop-3" and "max_depth" in str(e.get("reason", ""))
        for e in suppressed
    )
    assert any(
        e.get("subject_id") == "AU-1-split-over"
        and e.get("reason") == "target_au_count reached"
        for e in suppressed
    )
    assert any(
        e.get("vuln_id") == "H-02"
        and "max_retest_attempts" in str(e.get("reason", ""))
        for e in suppressed
    )

    # Observations persisted in SQLite and rendered to markdown mirror.
    obs_rows = store.list_observations(run_id)
    assert len(obs_rows) == 1
    assert obs_rows[0]["kind"] == "trust_boundary"
    mirror_files = sorted(
        (Path(config.output_dir) / "observations").rglob("*.md")
    )
    assert len(mirror_files) == 1
    mirror_text = mirror_files[0].read_text(encoding="utf-8")
    assert "Read-only mirror" in mirror_text
    assert "Unvalidated session cookie reaches SQL query" in mirror_text

    # Work edges capture dynamic dependency chain.
    edges = {
        (e["src_id"], e["dst_id"], e["relation"])
        for e in store.list_work_edges(run_id)
    }
    assert ("stage3:AU-1", "stage3:trace_flow:flow-hop-1", "depends_on") in edges
    assert (
        "stage3:trace_flow:flow-hop-1",
        "stage3:trace_flow:flow-hop-2",
        "depends_on",
    ) in edges
    assert ("stage2:split_au:AU-1-split-ok", "stage3:AU-1a", "depends_on") in edges
    assert ("stage4:AU-1-F-1.json", "stage4:variant:V-var-1", "depends_on") in edges
    assert ("stage4:variant:V-var-1", "stage4:dedupe", "depends_on") in edges
    assert ("stage5:H-01:retest:1", "stage6", "depends_on") in edges

    stage_state = read_stage_state(config.output_dir)
    for stage in range(7):
        assert stage_state[stage]["status"] == "done"


async def test_dynamic_determinism_and_replay_from_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "dynamic")
    monkeypatch.setenv("CODE_AUDITOR_PLANNER_STAGES", "3,4,5")
    monkeypatch.setenv("CODE_AUDITOR_MAX_DEPTH", "2")

    out_dir = tmp_path / "deterministic-out"

    async def _run_once(db_name: str) -> tuple[AuditStore, int]:
        if out_dir.exists():
            shutil.rmtree(out_dir)
        store = AuditStore(str(tmp_path / db_name))
        config = _config(tmp_path, "deterministic-out", max_parallel=1, target_au_count=2)
        run_id = store.create_run(config)
        config.planner_store = store
        config.audit_run_id = run_id

        ops = _FakeDynamicOps()
        _install_fake_dynamic_ops(monkeypatch, ops)
        await orchestrator.run_audit(config)
        return store, run_id

    store_1, run_id_1 = await _run_once("run1.db")
    store_2, run_id_2 = await _run_once("run2.db")

    decisions_1 = store_1.list_planner_decisions(run_id_1)
    decisions_2 = store_2.list_planner_decisions(run_id_2)
    items_1 = store_1.list_work_items(run_id_1)
    items_2 = store_2.list_work_items(run_id_2)

    assert normalize_decisions_for_determinism(
        decisions_1
    ) == normalize_decisions_for_determinism(decisions_2)
    assert normalize_work_items_for_determinism(
        items_1
    ) == normalize_work_items_for_determinism(items_2)

    # Static replay summary matches the original dispatch order (and both runs agree).
    replay_result = replay_from_store(store_1, run_id_1)
    replay_result_2 = replay_from_store(store_2, run_id_2)
    original_work_item_order = tuple(
        item["work_item_id"] for item in sorted(items_1, key=lambda r: r["id"])
    )
    assert replay_result.work_item_order == original_work_item_order
    assert replay_result_2.work_item_order == replay_result.work_item_order

    # Driving ReplayPlanner through Scheduler reproduces the exact same work_item_order.
    replayed_order: list[str] = []

    async def _recording_worker(intent: Intent, _ctx: object) -> WorkerReport:
        replayed_order.append(intent.idempotency_key)
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail="replayed",
        )

    replay_planner = ReplayPlanner.from_store(store_1, run_id_1)
    replay_budget = Budget(max_intents=128, max_depth=4, max_parallel=1)
    replay_blackboard = RunBlackboard(SimpleNamespace())
    workers = {
        kind: _recording_worker
        for kind in (
            "setup",
            "context",
            "decompose",
            "hunt",
            "trace_flow",
            "split_au",
            "evaluate",
            "dedupe",
            "reproduce",
            "retest",
            "disclose",
        )
    }
    replay_scheduler = Scheduler(
        planner=replay_planner,
        workers=workers,
        blackboard=replay_blackboard,
        policy=DispatchPolicy(replay_budget),
        budget=replay_budget,
    )
    await replay_scheduler.run()

    assert tuple(replayed_order) == replay_result.work_item_order
    assert tuple(replayed_order) == original_work_item_order
