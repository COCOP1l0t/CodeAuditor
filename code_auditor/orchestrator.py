from __future__ import annotations

import re
from pathlib import Path
from typing import Protocol

from .checkpoint import CheckpointManager, _decode_marker_name
from .config import AuditConfig
from .layout import markers_dir, stage3_paths, stage4_paths, stage5_paths
from .logger import get_logger
from .observations import render_observations_mirror
from .stage_state import StageStateStore
from .stages.stage0 import run_setup
from .stages.stage1 import run_stage1
from .stages.stage2 import run_stage2
from .stages.stage3 import run_stage3
from .stages.stage4 import run_stage4
from .stages.stage5 import run_stage5
from .stages.stage6 import run_stage6
from .planner import (
    Budget,
    DispatchPolicy,
    DynamicPlanner,
    FineGrainedPlanner,
    ModelPool,
    OutboxAction,
    OutboxGate,
    PlannerJournal,
    RunBlackboard,
    RunContext,
    Scheduler,
    StageOps,
    StaticPipelinePlanner,
    UsageLedger,
    build_workers,
    finish_audit,
    pipeline_intents,
    resolve_fine_stages,
    resolve_planner_mode,
)
from .planner.adapters import (
    StageLifecycleCoordinator,
    build_fine_workers,
    default_dedupe_stage4,
    default_evaluate_finding,
    default_hunt_unit,
    default_reproduce_vuln,
    run_context_stage,
    run_decompose_stage,
    run_disclose_stage,
    run_evaluate_stage,
    run_hunt_stage,
    run_reproduce_stage,
    run_setup_stage,
)
from .planner.policy import (
    select_stage5_vulnerabilities as _select_stage5_vulnerabilities,  # noqa: F401
)

from .run_trajectory import (
    _BACKFILL_MAX_FILE_BYTES as _BACKFILL_MAX_FILE_BYTES,
    _BACKFILL_MAX_FILES as _BACKFILL_MAX_FILES,
    _backfill_subagent_refs as _backfill_subagent_refs,
    _finish_run_trajectory as _finish_run_trajectory,
    _run_extra as _run_extra,
    _run_model as _run_model,
    _start_run_trajectory as _start_run_trajectory,
    finish_run_trajectory as finish_run_trajectory,
    start_run_trajectory as start_run_trajectory,
)

logger = get_logger("orchestrator")


class ProgressReporter(Protocol):
    """Receives stage lifecycle updates from the audit pipeline."""

    def begin_stage(self, stage: int, description: str) -> None: ...

    def stage_progress(
        self,
        stage: int,
        items_done: int = 0,
        items_total: int = 0,
        detail: str = "",
    ) -> None: ...

    def end_stage(self, stage: int) -> None: ...

    def fail_stage(self, stage: int, error: BaseException) -> None: ...


async def run_audit(
    config: AuditConfig,
    reporter: ProgressReporter | None = None,
) -> None:
    """Run the audit pipeline, publishing the run-level ATIF trajectory."""
    root = _start_run_trajectory(config)
    try:
        await _run_audit_stages(config, reporter)
    finally:
        _finish_run_trajectory(config, root)


async def _run_audit_stages(
    config: AuditConfig,
    reporter: ProgressReporter | None = None,
) -> None:
    context = _prepare_run_context(config, reporter)
    mode = resolve_planner_mode()
    if mode == "static":
        logger.info("Planner mode: static (P0 pipeline planner).")
        await _run_static_pipeline(context)
    elif mode == "fine":
        logger.info("Planner mode: fine (per-item fine-grained planner).")
        await _run_fine_pipeline(context)
    elif mode == "dynamic":
        logger.info("Planner mode: dynamic (event-driven dynamic planner).")
        await _run_fine_pipeline(context, dynamic=True)
    else:
        await _run_legacy_pipeline(context)

    await finish_audit(context)

    if config.task_errors:
        logger.error(
            "Audit finished with %d failed agent task(s): %s",
            len(config.task_errors),
            "; ".join(config.task_errors),
        )
    logger.info("Audit complete.")


def _stage_ops() -> StageOps:
    return StageOps(
        setup=run_setup,
        context=run_stage1,
        decompose=run_stage2,
        hunt=run_stage3,
        evaluate=run_stage4,
        reproduce=run_stage5,
        disclose=run_stage6,
        hunt_unit=default_hunt_unit,
        evaluate_finding=default_evaluate_finding,
        dedupe_stage4=default_dedupe_stage4,
        reproduce_vuln=default_reproduce_vuln,
    )


def _prepare_run_context(
    config: AuditConfig,
    reporter: ProgressReporter | None,
) -> RunContext:
    checkpoint = CheckpointManager(config.output_dir, config.resume)
    stage_state = StageStateStore(config.output_dir)
    stage_state.reset(preserve_completed=config.resume)
    if config.resume:
        # Stage 6 is terminal and may be retried after a validation failure.
        # Keep stages 0-5 timings, but never leave Stage 6 marked done while its
        # failed disclosure tasks are running again.
        stage_state.clear(6)
        logger.info(
            "Resume mode enabled. Existing output files and markers will be reused."
        )
    return RunContext(
        config=config,
        checkpoint=checkpoint,
        stage_state=stage_state,
        reporter=reporter,
        ops=_stage_ops(),
    )


async def _run_legacy_pipeline(context: RunContext) -> None:
    for adapter in (
        run_setup_stage,
        run_context_stage,
        run_decompose_stage,
        run_hunt_stage,
        run_evaluate_stage,
        run_reproduce_stage,
        run_disclose_stage,
    ):
        await adapter(context)


async def _run_static_pipeline(context: RunContext) -> None:
    budget = Budget.from_config(context.config)
    model_pool = ModelPool.from_config(context.config)
    usage_ledger = UsageLedger()
    planner = StaticPipelinePlanner(
        pipeline_intents(int(getattr(context.config, "audit_run_id", 0) or 0))
    )
    journal = PlannerJournal(
        getattr(context.config, "planner_store", None),
        getattr(context.config, "audit_run_id", None),
    )
    blackboard = RunBlackboard(context, journal=journal)
    scheduler = Scheduler(
        planner=planner,
        workers=build_workers(),
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
        model_pool=model_pool,
        usage_ledger=usage_ledger,
    )
    await scheduler.run()
    _propose_disclosure_outbox_actions(context, blackboard)
    _render_run_observations(context.config, blackboard)


_FINALIZED_VULN_JSON_RE = re.compile(r"^[CHML]-\d+\.json$")


def _seed_fine_checkpoints(
    blackboard: RunBlackboard,
    config: AuditConfig,
    fine_stages: frozenset[int],
) -> list[str]:
    if not config.resume or not fine_stages:
        return []
    m_dir = Path(markers_dir(config.output_dir))
    if not m_dir.is_dir():
        return []
    prefixes = tuple(f"stage{stage}:" for stage in sorted(fine_stages))
    keys: list[str] = []
    seeded_artifacts: dict[str, list[str]] = {}
    stage3_dir = Path(stage3_paths(config.output_dir)["directory"])
    s4_paths = stage4_paths(config.output_dir)
    stage4_dir = Path(s4_paths["directory"])
    stage4_pending_dir = Path(s4_paths["pending"])
    stage5_dir = Path(stage5_paths(config.output_dir)["directory"])

    for entry in sorted(m_dir.iterdir()):
        if not entry.is_file():
            continue
        decoded = _decode_marker_name(entry.name)
        if not decoded or not decoded.startswith(prefixes):
            continue
        keys.append(decoded)
        if decoded.startswith("stage3:") and stage3_dir.is_dir():
            au_id = decoded.split(":", 1)[1]
            matches = sorted(str(p) for p in stage3_dir.glob(f"{au_id}-F-*.json"))
            if matches:
                seeded_artifacts[decoded] = matches
        elif decoded == "stage4:dedupe" and stage4_dir.is_dir():
            finalized = sorted(
                str(p)
                for p in stage4_dir.iterdir()
                if p.is_file() and _FINALIZED_VULN_JSON_RE.fullmatch(p.name)
            )
            if finalized:
                seeded_artifacts[decoded] = finalized
        elif decoded.startswith("stage4:"):
            fname = decoded.split(":", 1)[1]
            candidate = stage4_pending_dir / fname
            if candidate.is_file():
                seeded_artifacts[decoded] = [str(candidate)]
        elif decoded.startswith("stage5:") and stage5_dir.is_dir():
            vuln_id = decoded.split(":", 1)[1]
            report = stage5_dir / vuln_id / "report.md"
            if report.is_file() and not vuln_id.endswith("_fp"):
                seeded_artifacts[decoded] = [str(report)]
    if keys:
        blackboard.seed_completed_keys(keys, artifacts_by_key=seeded_artifacts)
    return keys


def _normalize_observation_for_mirror(row: dict[str, object]) -> dict[str, object]:
    payload = row.get("payload")
    if isinstance(payload, dict) and (
        not row.get("file_path") or not row.get("conclusion")
    ):
        merged = dict(payload)
        for key in (
            "observation_id",
            "file_path",
            "function_name",
            "lines",
            "kind",
            "conclusion",
            "evidence",
            "source_work_item",
        ):
            val = row.get(key)
            if val is not None and val != "" and val != []:
                merged[key] = val
        return merged
    return dict(row)


def _render_run_observations(
    config: AuditConfig, blackboard: RunBlackboard
) -> None:
    observations: list[dict[str, object]] = []
    store = getattr(config, "planner_store", None)
    run_id = getattr(config, "audit_run_id", None)
    if store is not None and run_id and hasattr(store, "list_observations"):
        try:
            rows = store.list_observations(int(run_id))
            observations = [
                _normalize_observation_for_mirror(row)
                for row in rows
                if isinstance(row, dict)
            ]
        except Exception as exc:  # pragma: no cover - best effort mirror
            logger.warning("Could not load observations from store: %s", exc)
    if not observations:
        observations = [
            dict(obs) for obs in blackboard.view().observations if isinstance(obs, dict)
        ]
    if not observations:
        return
    try:
        render_observations_mirror(observations, Path(config.output_dir))
    except Exception as exc:  # pragma: no cover - best effort mirror
        logger.warning("Could not render observations mirror: %s", exc)


def _propose_disclosure_outbox_actions(
    context: RunContext, blackboard: RunBlackboard
) -> list[OutboxAction]:
    """Propose pending HITL outbox actions for Stage 6 disclosures (never send)."""
    store = getattr(context.config, "planner_store", None)
    run_id = getattr(context.config, "audit_run_id", None)
    if (
        store is None
        or not run_id
        or not hasattr(store, "enqueue_outbox_action")
    ):
        return []

    paths: list[str] = []
    seen: set[str] = set()
    for raw in blackboard.view().artifacts_for_stage(6):
        path_str = str(raw)
        if path_str and path_str not in seen:
            seen.add(path_str)
            paths.append(path_str)
    if not paths:
        fallback = getattr(context, "stage6_disclosures", None) or getattr(
            context, "disclosure_reports", None
        )
        if fallback:
            for raw in fallback:
                path_str = str(raw)
                if path_str and path_str not in seen:
                    seen.add(path_str)
                    paths.append(path_str)
    if not paths:
        return []

    gate = OutboxGate(store, int(run_id))
    proposed: list[OutboxAction] = []
    used_action_ids: set[str] = set()
    for path_str in paths:
        path_obj = Path(path_str)
        if path_obj.name == "report.md" and path_obj.parent.name == "disclosure" and path_obj.parent.parent.name:
            disclosure_key = path_obj.parent.parent.name
        else:
            disclosure_key = path_obj.stem
        action_id = f"disclose:{disclosure_key}"
        if action_id in used_action_ids:
            suffix = 2
            while f"{action_id}:{suffix}" in used_action_ids:
                suffix += 1
            action_id = f"{action_id}:{suffix}"
        used_action_ids.add(action_id)
        try:
            action = gate.propose(
                action_id=action_id,
                action_kind="disclosure_send",
                target=path_str,
                payload={"disclosure_path": path_str},
                work_item_id="stage6",
            )
            proposed.append(action)
        except Exception as exc:  # pragma: no cover - best effort outbox
            logger.warning(
                "Could not propose disclosure outbox action for %s: %s",
                path_str,
                exc,
            )
    return proposed


async def _run_fine_pipeline(
    context: RunContext, *, dynamic: bool = False
) -> None:
    budget = Budget.from_config(context.config)
    model_pool = ModelPool.from_config(context.config)
    usage_ledger = UsageLedger()
    fine_stages = resolve_fine_stages()
    run_id = int(getattr(context.config, "audit_run_id", 0) or 0)
    planner: FineGrainedPlanner
    if dynamic:
        planner = DynamicPlanner(
            run_id=run_id,
            fine_stages=fine_stages,
            budget=budget,
            full_analysis=context.config.full_analysis,
            target_au_count=getattr(context.config, "target_au_count", None),
        )
    else:
        planner = FineGrainedPlanner(
            run_id=run_id,
            fine_stages=fine_stages,
            budget=budget,
            full_analysis=context.config.full_analysis,
        )
    journal = PlannerJournal(
        getattr(context.config, "planner_store", None),
        getattr(context.config, "audit_run_id", None),
    )
    blackboard = RunBlackboard(context, journal=journal)
    _seed_fine_checkpoints(blackboard, context.config, fine_stages)
    coordinator = StageLifecycleCoordinator(context)
    workers = build_fine_workers(context, coordinator, blackboard, fine_stages)
    scheduler = Scheduler(
        planner=planner,
        workers=workers,
        blackboard=blackboard,
        policy=DispatchPolicy(budget),
        budget=budget,
        continue_on_item_error=True,
        model_pool=model_pool,
        usage_ledger=usage_ledger,
    )
    try:
        await scheduler.run()
    except BaseException as exc:
        await coordinator.fail_all(exc)
        raise
    else:
        await coordinator.close_all()
    _propose_disclosure_outbox_actions(context, blackboard)
    _render_run_observations(context.config, blackboard)
