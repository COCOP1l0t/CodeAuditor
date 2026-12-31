from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from code_auditor import orchestrator
from code_auditor.config import AnalysisUnit, AuditConfig
from code_auditor.db import AuditStore
from code_auditor.layout import stage1_paths, stage4_paths, stage_dir
from code_auditor.planner import (
    Budget,
    DispatchPolicy,
    Intent,
    ModelPool,
    OutboxApprovalError,
    OutboxGate,
    OutboxStatus,
    PlannerDecision,
    PlannerJournal,
    RunBlackboard,
    Scheduler,
    Subject,
    UsageLedger,
    WorkerReport,
)
from code_auditor.planner.adapters import _config_for_intent
from code_auditor.web import create_app
from code_auditor.web.settings import WebSettings


def _config(
    tmp_path: Path,
    name: str = "out",
    *,
    model: str | None = "default-model",
    max_parallel: int = 2,
) -> AuditConfig:
    return AuditConfig(
        target=str(tmp_path / "src"),
        output_dir=str(tmp_path / name),
        sandbox_enabled=False,
        model=model,
        max_parallel=max_parallel,
        resume=False,
        trajectory_enabled=False,
    )


def _intent(
    kind: str,
    stage: int,
    key: str,
    *,
    intent_id: str | None = None,
    subject_type: str = "run",
    subject_id: str = "1",
    constraints: dict[str, Any] | None = None,
    depends_on: tuple[str, ...] = (),
) -> Intent:
    return Intent(
        intent_id=intent_id or f"intent-{key}",
        run_id=1,
        kind=kind,
        stage=stage,
        subject=Subject(type=subject_type, id=subject_id),
        constraints=dict(constraints or {}),
        depends_on=depends_on,
        idempotency_key=key,
    )


# ---------------------------------------------------------------------------
# 1. Multi-Model Worker Pool & Attribution
# ---------------------------------------------------------------------------


def test_model_pool_routing_env_vars_json_and_explicit_override(
    tmp_path: Path,
) -> None:
    cfg = _config(tmp_path, model="base-model")

    # Triage & PoC env vars route their respective tiers; hunt falls back to default.
    pool = ModelPool.from_config(
        cfg,
        env={
            "CODE_AUDITOR_TRIAGE_MODEL": "cheap-triage",
            "CODE_AUDITOR_POC_MODEL": "strong-poc",
        },
    )
    for triage_kind, stage in (
        ("context", 1),
        ("decompose", 2),
        ("evaluate", 4),
        ("dedupe", 4),
    ):
        spec = pool.resolve(_intent(triage_kind, stage, f"k-{triage_kind}"))
        assert spec.model == "cheap-triage"
        assert spec.tier == "triage"

    for poc_kind, stage in (("reproduce", 5), ("retest", 5), ("disclose", 6)):
        spec = pool.resolve(_intent(poc_kind, stage, f"k-{poc_kind}"))
        assert spec.model == "strong-poc"
        assert spec.tier == "poc"

    hunt_spec = pool.resolve(_intent("hunt", 3, "k-hunt"))
    assert hunt_spec.model == "base-model"
    assert hunt_spec.tier == "default"

    # CODE_AUDITOR_MODEL_POOL JSON overrides env vars and supports dict specs + default.
    pool_json = ModelPool.from_config(
        cfg,
        env={
            "CODE_AUDITOR_TRIAGE_MODEL": "cheap-triage",
            "CODE_AUDITOR_POC_MODEL": "strong-poc",
            "CODE_AUDITOR_MODEL_POOL": json.dumps(
                {
                    "default": "json-default",
                    "evaluate": "json-eval-cheap",
                    "reproduce": {
                        "model": "json-poc-max",
                        "tier": "poc-max",
                        "reasoning_effort": "high",
                    },
                }
            ),
        },
    )
    assert pool_json.resolve(_intent("evaluate", 4, "k-eval")).model == "json-eval-cheap"
    assert pool_json.resolve(_intent("decompose", 2, "k-dec")).model == "cheap-triage"
    repro_spec = pool_json.resolve(_intent("reproduce", 5, "k-rep"))
    assert repro_spec.model == "json-poc-max"
    assert repro_spec.tier == "poc-max"
    assert repro_spec.reasoning_effort == "high"
    assert pool_json.resolve(_intent("hunt", 3, "k-hunt")).model == "json-default"

    # Explicit intent.constraints["model"] overrides pool defaults & routes.
    override_intent = _intent(
        "reproduce",
        5,
        "k-override",
        constraints={"model": "explicit-override", "reasoning_effort": "medium"},
    )
    override_spec = pool_json.resolve(override_intent)
    assert override_spec.model == "explicit-override"
    assert override_spec.tier == "poc-max"
    assert override_spec.reasoning_effort == "medium"


async def test_config_for_intent_does_not_mutate_shared_config_under_concurrency(
    tmp_path: Path,
) -> None:
    shared = _config(tmp_path, model="shared-base")
    intents = [
        _intent("decompose", 2, "s2", constraints={"model": "triage-a"}),
        _intent("hunt", 3, "s3", constraints={"model": "hunt-b"}),
        _intent("reproduce", 5, "s5", constraints={"model": "poc-c"}),
        _intent("disclose", 6, "s6", constraints={"model": "poc-d"}),
        _intent("setup", 0, "s0"),
    ]

    async def _derive(intent: Intent) -> tuple[str, str | None, bool]:
        cfg = _config_for_intent(shared, intent)
        await asyncio.sleep(0.01)
        return intent.idempotency_key, cfg.model, cfg is shared

    results = {
        key: (model_name, is_same)
        for key, model_name, is_same in await asyncio.gather(
            *(_derive(i) for i in intents)
        )
    }

    assert results["s2"] == ("triage-a", False)
    assert results["s3"] == ("hunt-b", False)
    assert results["s5"] == ("poc-c", False)
    assert results["s6"] == ("poc-d", False)
    assert results["s0"] == ("shared-base", True)

    # Shared AuditConfig remains completely untouched.
    assert shared.model == "shared-base"


class _BatchPlanner:
    """Minimal planner that emits a fixed list of intents once, then finishes."""

    def __init__(self, intents: tuple[Intent, ...]) -> None:
        self._intents = intents
        self._emitted = False

    def next(self, _view: object) -> PlannerDecision:
        if self._emitted:
            return PlannerDecision(decision_id="d-done", reason="done", done=True)
        self._emitted = True
        return PlannerDecision(
            decision_id="d-batch",
            reason="dispatch mixed model batch",
            intents=self._intents,
        )


async def test_scheduler_model_pool_usage_ledger_and_sqlite_attribution(
    tmp_path: Path,
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    cfg = _config(tmp_path, model="default-model", max_parallel=2)
    run_id = store.create_run(cfg)
    journal = PlannerJournal(store, run_id)
    blackboard = RunBlackboard(SimpleNamespace(config=cfg), journal=journal)

    pool = ModelPool.from_config(
        cfg,
        env={
            "CODE_AUDITOR_TRIAGE_MODEL": "cheap-triage",
            "CODE_AUDITOR_POC_MODEL": "strong-poc",
        },
    )
    ledger = UsageLedger()

    intents = (
        _intent(
            "evaluate",
            4,
            "stage4:F-1",
            intent_id="i-eval-ready",
            subject_type="finding",
            subject_id="F-1",
        ),
        _intent(
            "evaluate",
            4,
            "stage4:F-2",
            intent_id="i-eval-drop",
            subject_type="finding",
            subject_id="F-2",
        ),
        _intent(
            "reproduce",
            5,
            "stage5:V-1",
            intent_id="i-repro-ready",
            subject_type="vulnerability",
            subject_id="V-1",
        ),
        _intent(
            "reproduce",
            5,
            "stage5:V-2",
            intent_id="i-repro-fail",
            subject_type="vulnerability",
            subject_id="V-2",
        ),
        _intent(
            "reproduce",
            5,
            "stage5:V-3",
            intent_id="i-repro-override",
            subject_type="vulnerability",
            subject_id="V-3",
            constraints={"model": "override-model"},
        ),
    )

    seen_models: dict[str, str] = {}

    async def _worker(intent: Intent, _ctx: object) -> WorkerReport:
        seen_models[intent.intent_id] = str(intent.constraints.get("model") or "")
        if intent.intent_id == "i-eval-ready":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                usage={"input_tokens": 100, "output_tokens": 50, "cost_usd": 0.01},
            )
        if intent.intent_id == "i-eval-drop":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="dropped",
                detail="false positive",
                usage={"input_tokens": 80, "output_tokens": 20, "cost_usd": 0.005},
            )
        if intent.intent_id == "i-repro-ready":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                usage={"input_tokens": 500, "output_tokens": 250, "cost_usd": 0.12},
            )
        if intent.intent_id == "i-repro-fail":
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="failed",
                error="sandbox crash",
                usage={"input_tokens": 200, "output_tokens": 40, "cost_usd": 0.04},
            )
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            usage={"input_tokens": 300, "output_tokens": 100, "cost_usd": 0.07},
        )

    budget = Budget(max_intents=20, max_parallel=2)
    scheduler = Scheduler(
        planner=_BatchPlanner(intents),
        workers={"evaluate": _worker, "reproduce": _worker},
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
        continue_on_item_error=True,
        model_pool=pool,
        usage_ledger=ledger,
    )
    await scheduler.run()

    assert seen_models == {
        "i-eval-ready": "cheap-triage",
        "i-eval-drop": "cheap-triage",
        "i-repro-ready": "strong-poc",
        "i-repro-fail": "strong-poc",
        "i-repro-override": "override-model",
    }

    rows = store.list_intent_metrics(run_id)
    assert len(rows) == 5
    by_id = {row["intent_id"]: row for row in rows}
    assert by_id["i-eval-ready"]["status"] == "ready"
    assert by_id["i-eval-drop"]["status"] == "dropped"
    assert by_id["i-repro-ready"]["status"] == "ready"
    assert by_id["i-repro-fail"]["status"] == "failed"
    assert by_id["i-repro-override"]["model"] == "override-model"
    for row in rows:
        assert float(row["latency_ms"]) >= 0.0

    summary = store.summarize_intent_metrics_by_model(run_id)
    assert set(summary.keys()) == {"cheap-triage", "strong-poc", "override-model"}

    assert summary["cheap-triage"]["intents"] == 2
    assert summary["cheap-triage"]["input_tokens"] == 180
    assert summary["cheap-triage"]["output_tokens"] == 70
    assert summary["cheap-triage"]["cost_usd"] == pytest.approx(0.015)
    assert summary["cheap-triage"]["total_latency_ms"] >= 0.0

    assert summary["strong-poc"]["intents"] == 2
    assert summary["strong-poc"]["input_tokens"] == 700
    assert summary["strong-poc"]["output_tokens"] == 290
    assert summary["strong-poc"]["cost_usd"] == pytest.approx(0.16)
    assert summary["strong-poc"]["total_latency_ms"] >= 0.0

    assert summary["override-model"]["intents"] == 1
    assert summary["override-model"]["input_tokens"] == 300
    assert summary["override-model"]["output_tokens"] == 100
    assert summary["override-model"]["cost_usd"] == pytest.approx(0.07)

    # In-memory UsageLedger summary matches SQLite aggregation.
    ledger_summary = ledger.summary_by_model()
    for model_name, expected in summary.items():
        assert ledger_summary[model_name]["intents"] == expected["intents"]
        assert ledger_summary[model_name]["input_tokens"] == expected["input_tokens"]
        assert ledger_summary[model_name]["output_tokens"] == expected["output_tokens"]
        assert ledger_summary[model_name]["cost_usd"] == pytest.approx(
            expected["cost_usd"]
        )


# ---------------------------------------------------------------------------
# 2. HITL Outbox Approval Boundary
# ---------------------------------------------------------------------------


def test_outbox_propose_is_idempotent_and_never_resets_decided_actions(
    tmp_path: Path,
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    run_id = store.create_run(_config(tmp_path))
    gate = OutboxGate(store, run_id)

    a1 = gate.propose(
        "disclose:V-1",
        "disclosure_send",
        "/tmp/V-1.md",
        payload={"disclosure_path": "/tmp/V-1.md"},
        work_item_id="stage6",
    )
    assert a1.status == OutboxStatus.PENDING

    approved = gate.approve("disclose:V-1", reviewer="alice", note="looks good")
    assert approved.status == OutboxStatus.APPROVED
    assert approved.reviewer == "alice"

    # Re-proposing an approved action must not reset it back to pending.
    reproposed_approved = gate.propose(
        "disclose:V-1",
        "disclosure_send",
        "/tmp/V-1-changed.md",
        payload={"disclosure_path": "/tmp/V-1-changed.md"},
    )
    assert reproposed_approved.status == OutboxStatus.APPROVED
    assert reproposed_approved.reviewer == "alice"
    assert reproposed_approved.target == "/tmp/V-1.md"

    # Same guarantee for rejected actions.
    gate.propose("disclose:V-2", "disclosure_send", "/tmp/V-2.md")
    rejected = gate.reject("disclose:V-2", reviewer="bob", note="false alarm")
    assert rejected.status == OutboxStatus.REJECTED

    reproposed_rejected = gate.propose(
        "disclose:V-2", "disclosure_send", "/tmp/V-2.md"
    )
    assert reproposed_rejected.status == OutboxStatus.REJECTED
    assert reproposed_rejected.reviewer == "bob"


async def test_outbox_execute_gates_and_failure_recording_sync_and_async(
    tmp_path: Path,
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    run_id = store.create_run(_config(tmp_path))
    gate = OutboxGate(store, run_id)

    calls: list[str] = []

    def _sync_exec(action) -> dict[str, str]:
        calls.append(f"sync:{action.action_id}")
        return {"sent": action.target}

    async def _async_exec(action) -> dict[str, str]:
        calls.append(f"async:{action.action_id}")
        return {"sent": action.target}

    # Missing action -> OutboxApprovalError without invoking executor.
    with pytest.raises(OutboxApprovalError):
        gate.execute_approved("missing-id", _sync_exec)
    with pytest.raises(OutboxApprovalError):
        await gate.execute_approved_async("missing-id", _async_exec)

    # Pending action -> OutboxApprovalError without invoking executor.
    gate.propose("act-pending", "disclosure_send", "/tmp/pending.md")
    with pytest.raises(OutboxApprovalError):
        gate.execute_approved("act-pending", _sync_exec)
    with pytest.raises(OutboxApprovalError):
        await gate.execute_approved_async("act-pending", _async_exec)

    # Rejected action -> OutboxApprovalError without invoking executor.
    gate.propose("act-rejected", "disclosure_send", "/tmp/rejected.md")
    gate.reject("act-rejected", reviewer="bob", note="no")
    with pytest.raises(OutboxApprovalError):
        gate.execute_approved("act-rejected", _sync_exec)
    with pytest.raises(OutboxApprovalError):
        await gate.execute_approved_async("act-rejected", _async_exec)

    assert calls == []

    # Approved sync execution succeeds once, stores result, blocks second run.
    gate.propose("act-sync", "disclosure_send", "/tmp/sync.md")
    gate.approve("act-sync", reviewer="alice")
    done_sync = gate.execute_approved("act-sync", _sync_exec)
    assert done_sync.status == OutboxStatus.EXECUTED
    assert done_sync.result == {"sent": "/tmp/sync.md"}
    assert calls == ["sync:act-sync"]

    with pytest.raises(OutboxApprovalError):
        gate.execute_approved("act-sync", _sync_exec)
    assert calls == ["sync:act-sync"]

    # Approved async execution succeeds once, stores result, blocks second run.
    gate.propose("act-async", "disclosure_send", "/tmp/async.md")
    gate.approve("act-async", reviewer="alice")
    done_async = await gate.execute_approved_async("act-async", _async_exec)
    assert done_async.status == OutboxStatus.EXECUTED
    assert done_async.result == {"sent": "/tmp/async.md"}
    assert calls == ["sync:act-sync", "async:act-async"]

    with pytest.raises(OutboxApprovalError):
        await gate.execute_approved_async("act-async", _async_exec)
    assert calls == ["sync:act-sync", "async:act-async"]

    # Sync executor exception marks failed with error and re-raises.
    gate.propose("act-fail-sync", "disclosure_send", "/tmp/fail-sync.md")
    gate.approve("act-fail-sync", reviewer="alice")

    def _boom_sync(_action) -> None:
        raise RuntimeError("smtp timeout")

    with pytest.raises(RuntimeError, match="smtp timeout"):
        gate.execute_approved("act-fail-sync", _boom_sync)
    failed_sync = gate.get("act-fail-sync")
    assert failed_sync is not None
    assert failed_sync.status == OutboxStatus.FAILED
    assert failed_sync.error == "smtp timeout"

    # Async executor exception marks failed with error and re-raises.
    gate.propose("act-fail-async", "disclosure_send", "/tmp/fail-async.md")
    gate.approve("act-fail-async", reviewer="alice")

    async def _boom_async(_action) -> None:
        raise RuntimeError("webhook 503")

    with pytest.raises(RuntimeError, match="webhook 503"):
        await gate.execute_approved_async("act-fail-async", _boom_async)
    failed_async = gate.get("act-fail-async")
    assert failed_async is not None
    assert failed_async.status == OutboxStatus.FAILED
    assert failed_async.error == "webhook 503"


class _FakeP3DynamicOps:
    """Minimal fake stage ops for e2e P3 dynamic run testing."""

    def __init__(self) -> None:
        self.models_by_stage: dict[str, str | None] = {}
        self.external_sends: list[str] = []

    async def setup(self, config: AuditConfig) -> None:
        Path(config.output_dir).mkdir(parents=True, exist_ok=True)
        self.models_by_stage["setup"] = config.model

    async def context(self, config: AuditConfig, _checkpoint: Any) -> Any:
        self.models_by_stage["context"] = config.model
        paths = stage1_paths(config.output_dir)
        for path in (paths["focus"], paths["criteria"]):
            p = Path(path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("# stage1\n", encoding="utf-8")
        return SimpleNamespace(
            auditing_focus_path=paths["focus"],
            vuln_criteria_path=paths["criteria"],
        )

    async def decompose(
        self, config: AuditConfig, _checkpoint: Any, _focus: str
    ) -> list[AnalysisUnit]:
        self.models_by_stage["decompose"] = config.model
        au_dir = Path(stage_dir(config.output_dir, 2))
        au_dir.mkdir(parents=True, exist_ok=True)
        au = au_dir / "AU-1.json"
        au.write_text(json.dumps({"id": "AU-1"}), encoding="utf-8")
        return [AnalysisUnit(id="AU-1", au_file_path=str(au))]

    async def hunt_unit(
        self,
        unit_path: str,
        _unit_index: int,
        _total_units: int,
        config: AuditConfig,
        _checkpoint: Any,
    ) -> list[str]:
        self.models_by_stage["hunt"] = config.model
        au_id = Path(unit_path).stem
        findings_dir = Path(stage_dir(config.output_dir, 3))
        findings_dir.mkdir(parents=True, exist_ok=True)
        f1 = findings_dir / f"{au_id}-F-1.json"
        f1.write_text(json.dumps({"title": "SQLi"}), encoding="utf-8")
        return [str(f1)]

    async def evaluate_finding(
        self,
        finding_path: str,
        config: AuditConfig,
        _checkpoint: Any,
    ) -> str | None:
        self.models_by_stage["evaluate"] = config.model
        pending_dir = Path(stage4_paths(config.output_dir)["pending"])
        pending_dir.mkdir(parents=True, exist_ok=True)
        out_path = pending_dir / Path(finding_path).name
        out_path.write_text(
            json.dumps({"id": "H-01", "severity": "High", "cvss_score": 8.8}),
            encoding="utf-8",
        )
        return str(out_path)

    async def dedupe_stage4(
        self,
        pending_files: list[str],
        config: AuditConfig,
        _checkpoint: Any,
    ) -> list[str]:
        self.models_by_stage["dedupe"] = config.model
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
        _checkpoint: Any,
        *,
        strategy: str | None = None,
    ) -> str | None:
        del strategy
        self.models_by_stage["reproduce"] = config.model
        vuln_id = str(json.loads(Path(vuln_path).read_text(encoding="utf-8"))["id"])
        poc_dir = Path(stage_dir(config.output_dir, 5)) / vuln_id
        poc_dir.mkdir(parents=True, exist_ok=True)
        report = poc_dir / "report.md"
        report.write_text(f"# PoC {vuln_id}\n", encoding="utf-8")
        return str(report)

    async def disclose(
        self,
        stage5_reports: list[str],
        config: AuditConfig,
        _checkpoint: Any,
        progress: object | None = None,
    ) -> list[str]:
        del progress
        self.models_by_stage["disclose"] = config.model
        out_dir = Path(stage_dir(config.output_dir, 6))
        out_dir.mkdir(parents=True, exist_ok=True)
        disclosures: list[str] = []
        for report in stage5_reports:
            vuln_id = Path(report).parent.name
            out = out_dir / f"{vuln_id}.md"
            out.write_text(f"# Disclosure {vuln_id}\n", encoding="utf-8")
            disclosures.append(str(out))
        return disclosures

    async def unused_coarse(self, *args: Any, **kwargs: Any) -> list[str]:
        raise AssertionError("Coarse stage 3/4/5 should not be called in dynamic mode")


async def test_dynamic_e2e_proposes_pending_outbox_and_records_model_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = AuditStore(str(tmp_path / "audits.db"))
    cfg = _config(tmp_path, "p3-dynamic", model="base-hunt", max_parallel=1)
    run_id = store.create_run(cfg)
    cfg.planner_store = store
    cfg.audit_run_id = run_id

    ops = _FakeP3DynamicOps()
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
    monkeypatch.setattr(orchestrator, "default_reproduce_vuln", ops.reproduce_vuln)

    monkeypatch.setenv("CODE_AUDITOR_PLANNER", "dynamic")
    monkeypatch.setenv("CODE_AUDITOR_PLANNER_STAGES", "3,4,5")
    monkeypatch.setenv("CODE_AUDITOR_TRIAGE_MODEL", "cheap-triage")
    monkeypatch.setenv("CODE_AUDITOR_POC_MODEL", "strong-poc")
    monkeypatch.delenv("CODE_AUDITOR_MODEL_POOL", raising=False)

    await orchestrator.run_audit(cfg)

    # Model pool routing reached stage workers without mutating base config.
    assert ops.models_by_stage["context"] == "cheap-triage"
    assert ops.models_by_stage["decompose"] == "cheap-triage"
    assert ops.models_by_stage["evaluate"] == "cheap-triage"
    assert ops.models_by_stage["dedupe"] == "cheap-triage"
    assert ops.models_by_stage["hunt"] == "base-hunt"
    assert ops.models_by_stage["reproduce"] == "strong-poc"
    assert ops.models_by_stage["disclose"] == "strong-poc"
    assert cfg.model == "base-hunt"

    # Stage 6 disclosure proposed as pending outbox action; nothing sent.
    assert ops.external_sends == []
    actions = store.list_outbox_actions(run_id)
    assert len(actions) == 1
    action = actions[0]
    assert action["action_id"] == "disclose:H-01"
    assert action["action_kind"] == "disclosure_send"
    assert action["status"] == "pending"
    assert action["work_item_id"] == "stage6"
    assert action["target"].endswith("H-01.md")

    # Per-intent and per-model metrics persisted in SQLite.
    intent_metrics = store.list_intent_metrics(run_id)
    assert len(intent_metrics) >= 7
    assert all(float(row["latency_ms"]) >= 0.0 for row in intent_metrics)

    by_model = store.summarize_intent_metrics_by_model(run_id)
    assert {"cheap-triage", "base-hunt", "strong-poc"}.issubset(by_model.keys())
    assert by_model["cheap-triage"]["intents"] >= 4
    assert by_model["strong-poc"]["intents"] >= 2


# ---------------------------------------------------------------------------
# 3. Web API: /api/runs/{run_id}/planner & /api/runs/{run_id}/outbox
# ---------------------------------------------------------------------------


def _make_web_client(tmp_path: Path) -> tuple[TestClient, AuditStore, int]:
    db_path = tmp_path / "web-audits.db"
    settings = WebSettings(
        config_path=str(tmp_path / "settings.json"),
        state_dir=str(tmp_path / "state"),
        backend="claude",
        log_level="INFO",
        max_parallel=1,
        max_concurrent_jobs=1,
        repos_dir=str(tmp_path / "repos"),
        results_dir=str(tmp_path / "results"),
        reproductions_dir=str(tmp_path / "reproductions"),
    )
    app = create_app(db_path=str(db_path), web_settings=settings)
    store: AuditStore = app.state.store
    run_id = store.create_run(_config(tmp_path, "web-run-out"))
    client = TestClient(app)
    return client, store, run_id


def test_web_api_planner_and_outbox_endpoints(tmp_path: Path) -> None:
    client, store, run_id = _make_web_client(tmp_path)

    # Seed planner state in SQLite.
    store.record_work_item(
        run_id,
        {
            "work_item_id": "stage3:AU-1",
            "intent_id": "i-hunt-1",
            "kind": "hunt",
            "stage": 3,
            "subject_type": "analysis_unit",
            "subject_id": "AU-1",
            "status": "done",
        },
    )
    store.record_work_edge(
        run_id,
        "work_item",
        "stage2",
        "work_item",
        "stage3:AU-1",
        "produces",
    )
    store.record_planner_decision(
        run_id,
        {
            "decision_id": "dec-1",
            "reason": "fan-out stage 3",
            "rule": "fine_stage3",
            "emitted_intents": ["i-hunt-1"],
        },
    )
    store.record_observation(
        run_id,
        {
            "observation_id": "obs-1",
            "file_path": "src/app.py",
            "function_name": "login",
            "kind": "sink",
            "conclusion": "unsanitized query",
            "source_work_item": "stage3:AU-1",
        },
    )
    store.record_intent_metrics(
        run_id,
        {
            "intent_id": "i-hunt-1",
            "work_item_id": "stage3:AU-1",
            "kind": "hunt",
            "stage": 3,
            "model": "base-hunt",
            "status": "ready",
            "latency_ms": 42.5,
            "input_tokens": 120,
            "output_tokens": 30,
            "cost_usd": 0.02,
        },
    )
    store.enqueue_outbox_action(
        run_id,
        {
            "action_id": "disclose:H-01",
            "action_kind": "disclosure_send",
            "target": "/tmp/H-01.md",
            "payload": {"disclosure_path": "/tmp/H-01.md"},
            "work_item_id": "stage6",
        },
    )
    store.enqueue_outbox_action(
        run_id,
        {
            "action_id": "disclose:H-02",
            "action_kind": "disclosure_send",
            "target": "/tmp/H-02.md",
            "payload": {"disclosure_path": "/tmp/H-02.md"},
            "work_item_id": "stage6",
        },
    )

    # GET /api/runs/{run_id}/planner -> 200 with full state.
    resp = client.get(f"/api/runs/{run_id}/planner")
    assert resp.status_code == 200
    body = resp.json()
    assert body["run_id"] == run_id
    assert len(body["work_items"]) == 1
    assert len(body["work_edges"]) == 1
    assert len(body["decisions"]) == 1
    assert len(body["observations"]) == 1
    assert len(body["intent_metrics"]) == 1
    assert body["metrics_by_model"]["base-hunt"]["intents"] == 1
    assert body["metrics_by_model"]["base-hunt"]["cost_usd"] == pytest.approx(0.02)
    assert len(body["outbox_actions"]) == 2

    # Unknown run -> 404.
    assert client.get("/api/runs/999999/planner").status_code == 404
    assert client.get("/api/runs/999999/outbox").status_code == 404

    # GET /api/runs/{run_id}/outbox?status=pending returns both pending actions.
    pending_resp = client.get(f"/api/runs/{run_id}/outbox", params={"status": "pending"})
    assert pending_resp.status_code == 200
    assert {a["action_id"] for a in pending_resp.json()["actions"]} == {
        "disclose:H-01",
        "disclose:H-02",
    }

    # POST /decide approve -> 200.
    approve_resp = client.post(
        f"/api/runs/{run_id}/outbox/disclose:H-01/decide",
        json={"decision": "approved", "reviewer": "alice", "note": "verified PoC"},
    )
    assert approve_resp.status_code == 200
    approved_action = approve_resp.json()["action"]
    assert approved_action["status"] == "approved"
    assert approved_action["reviewer"] == "alice"
    assert approved_action["decision_note"] == "verified PoC"

    # Duplicate decision -> 409.
    dup_resp = client.post(
        f"/api/runs/{run_id}/outbox/disclose:H-01/decide",
        json={"decision": "rejected", "reviewer": "bob", "note": "too late"},
    )
    assert dup_resp.status_code == 409

    # POST /decide reject -> 200.
    reject_resp = client.post(
        f"/api/runs/{run_id}/outbox/disclose:H-02/decide",
        json={"decision": "rejected", "reviewer": "bob", "note": "duplicate"},
    )
    assert reject_resp.status_code == 200
    assert reject_resp.json()["action"]["status"] == "rejected"

    # Status filter reflects updated states accurately.
    assert (
        client.get(f"/api/runs/{run_id}/outbox", params={"status": "pending"}).json()[
            "actions"
        ]
        == []
    )
    assert [
        a["action_id"]
        for a in client.get(
            f"/api/runs/{run_id}/outbox", params={"status": "approved"}
        ).json()["actions"]
    ] == ["disclose:H-01"]
    assert [
        a["action_id"]
        for a in client.get(
            f"/api/runs/{run_id}/outbox", params={"status": "rejected"}
        ).json()["actions"]
    ] == ["disclose:H-02"]

    # Unknown run or unknown action -> 404.
    assert (
        client.post(
            "/api/runs/999999/outbox/disclose:H-01/decide",
            json={"decision": "approved", "reviewer": "alice"},
        ).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/runs/{run_id}/outbox/nonexistent/decide",
            json={"decision": "approved", "reviewer": "alice"},
        ).status_code
        == 404
    )

    # Invalid payloads -> 422.
    assert (
        client.post(
            f"/api/runs/{run_id}/outbox/disclose:H-01/decide",
            json={"decision": "maybe", "reviewer": "alice"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/runs/{run_id}/outbox/disclose:H-01/decide",
            json={"decision": "approved", "reviewer": ""},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/runs/{run_id}/outbox/disclose:H-01/decide",
            json={"decision": "approved", "reviewer": "alice", "extra_field": True},
        ).status_code
        == 422
    )


def test_seed_fine_checkpoints_and_outbox_action_ids(tmp_path: Path) -> None:
    from code_auditor.checkpoint import CheckpointManager
    from code_auditor.config import AuditConfig
    from code_auditor.orchestrator import (
        _propose_disclosure_outbox_actions,
        _seed_fine_checkpoints,
    )
    from code_auditor.planner.adapters import RunContext
    from code_auditor.planner.blackboard import RunBlackboard
    from code_auditor.stage_state import StageStateStore

    out_dir = tmp_path / "out"
    s4_pending = out_dir / "stage4-vulnerabilities" / "_pending"
    s4_pending.mkdir(parents=True)
    pending_file = s4_pending / "AU-01-F-01.json"
    pending_file.write_text('{"id": "H-01"}', encoding="utf-8")
    final_file = out_dir / "stage4-vulnerabilities" / "H-01.json"
    final_file.write_text('{"id": "H-01"}', encoding="utf-8")

    s5_ok = out_dir / "stage5-pocs" / "H-01"
    s5_ok.mkdir(parents=True)
    s5_report = s5_ok / "report.md"
    s5_report.write_text("# PoC\n", encoding="utf-8")
    s5_fp = out_dir / "stage5-pocs" / "H-02_fp"
    s5_fp.mkdir(parents=True)
    (s5_fp / "report.md").write_text("# FP\n", encoding="utf-8")

    cp = CheckpointManager(str(out_dir), resume=True)
    cp.mark_complete("stage4:AU-01-F-01.json")
    cp.mark_complete("stage4:dedupe")
    cp.mark_complete("stage5:H-01")
    cp.mark_complete("stage5:H-02_fp")

    store = AuditStore(tmp_path / "audit.db")
    config = AuditConfig(
        target=str(tmp_path),
        output_dir=str(out_dir),
        resume=True,
        planner_store=store,
    )
    run_id = store.create_run(config)
    config.audit_run_id = run_id
    ctx = RunContext(config=config, checkpoint=cp, stage_state=StageStateStore(str(out_dir)))
    bb = RunBlackboard(ctx)

    _seed_fine_checkpoints(bb, config, frozenset({3, 4, 5}))
    view = bb.view()
    assert view.artifacts_by_key["stage4:AU-01-F-01.json"] == (str(pending_file),)
    assert view.artifacts_by_key["stage4:dedupe"] == (str(final_file),)
    assert view.artifacts_by_key["stage5:H-01"] == (str(s5_report),)
    assert "stage5:H-02_fp" not in view.artifacts_by_key

    # Multiple nested Stage 6 disclosure reports must produce distinct outbox action IDs.
    ctx.stage6_disclosures = [
        str(out_dir / "stage6-disclosures" / "H-01" / "disclosure" / "report.md"),
        str(out_dir / "stage6-disclosures" / "H-02" / "disclosure" / "report.md"),
    ]
    proposed = _propose_disclosure_outbox_actions(ctx, bb)
    assert [action.action_id for action in proposed] == ["disclose:H-01", "disclose:H-02"]
    assert len(store.list_outbox_actions(run_id)) == 2
