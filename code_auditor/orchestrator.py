from __future__ import annotations

import re
from pathlib import Path
from typing import Protocol
from uuid import uuid4

from .checkpoint import CheckpointManager, _decode_marker_name
from .config import AuditConfig, resolve_agent_model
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
from .trajectory import (
    BLOBS_DIRNAME,
    ROOT_FILENAME,
    TrajectoryRecorder,
    atif_totals_from_usage_stats,
    merge_final_metrics,
    relative_trajectory_path,
)

logger = get_logger("orchestrator")

# Backfilling references reads every child document once at the end of a run.
# Bound both the file count and the per-file size so an unrelated/oversized
# JSON file under ``trajectories/`` cannot stall the audit shutdown.
_BACKFILL_MAX_FILES = 2000
_BACKFILL_MAX_FILE_BYTES = 16 * 1024 * 1024


def _run_model(config: AuditConfig) -> str | None:
    """Model id to advertise on the run-level trajectory document."""
    try:
        return resolve_agent_model(config)
    except Exception:  # pragma: no cover - resolution reads local config files
        return None


def _run_extra(
    config: AuditConfig, *, run_kind: str = "audit"
) -> dict[str, object]:
    return {
        "run_kind": run_kind,
        "target": config.target,
        "backend": config.backend,
        "sandbox_enabled": config.sandbox_enabled,
    }


def _start_run_trajectory(
    config: AuditConfig,
    *,
    run_kind: str = "audit",
    system_message: str | None = None,
    user_message: str | None = None,
) -> TrajectoryRecorder | None:
    """Create (or resume) the run-level ATIF document.

    The run-level document records orchestration only: the system/user framing
    and one deterministic delegation step per agent invocation. Token and cost
    totals come from the run's usage accumulator, because those calls belong to
    the child documents.

    On resume the existing document is loaded instead of replaced. Checkpointed
    sub-tasks do not run again, so a fresh document would silently drop the
    references to their child trajectories and start a new session id.
    """
    if not config.trajectory_enabled:
        return None
    root_dir = Path(config.output_dir) / config.trajectory_dirname
    config.trajectory_root_dir = str(root_dir)
    blob_dir = root_dir / BLOBS_DIRNAME
    root_path = root_dir / ROOT_FILENAME

    if config.resume and root_path.is_file():
        try:
            existing = TrajectoryRecorder.load(
                root_path,
                max_inline_bytes=config.trajectory_max_result_bytes,
                max_total_inline_bytes=config.trajectory_max_total_inline_bytes,
                redact=config.trajectory_redact,
                blob_dir=blob_dir,
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Could not load the run-level trajectory: %s", exc)
            existing = None
        if existing is not None and existing.steps:
            existing.max_inline_bytes = config.trajectory_max_result_bytes
            existing.max_total_inline_bytes = config.trajectory_max_total_inline_bytes
            existing.redact = config.trajectory_redact
            existing.blob_dir = blob_dir
            existing.model_name = existing.model_name or _run_model(config)
            existing.extend_extra(_run_extra(config, run_kind=run_kind))
            config.trajectory_root = existing
            logger.info(
                "Resuming run-level trajectory %s (%d steps).",
                root_path,
                existing.step_count,
            )
            return existing

    session_id = (
        f"run-{config.sandbox_run_id}"
        if config.sandbox_run_id is not None
        else f"run-{uuid4().hex[:12]}"
    )
    root = TrajectoryRecorder(
        session_id=session_id,
        model_name=_run_model(config),
        max_inline_bytes=config.trajectory_max_result_bytes,
        max_total_inline_bytes=config.trajectory_max_total_inline_bytes,
        redact=config.trajectory_redact,
        blob_dir=blob_dir,
        extra=_run_extra(config, run_kind=run_kind),
    )
    root.system(
        system_message
        or (
            "CodeAuditor multi-stage audit: security-context research, "
            "analysis-unit decomposition, bug discovery, finding evaluation, "
            "PoC reproduction, and disclosure preparation."
        ),
        extra={"run_kind": run_kind},
    )
    root.user(
        user_message
        or f"Audit the repository at {config.target} for security vulnerabilities.",
        extra={
            "scope": config.scope or "",
            "threat_model": config.threat_model,
            "target_au_count": config.target_au_count,
        },
    )
    config.trajectory_root = root
    return root


def start_run_trajectory(
    config: AuditConfig,
    *,
    run_kind: str,
    system_message: str,
    user_message: str,
) -> TrajectoryRecorder | None:
    """Start a run-level trajectory for non-audit maintenance workflows."""
    return _start_run_trajectory(
        config,
        run_kind=run_kind,
        system_message=system_message,
        user_message=user_message,
    )


def finish_run_trajectory(
    config: AuditConfig, root: TrajectoryRecorder | None
) -> None:
    """Publish a previously started run-level trajectory."""
    _finish_run_trajectory(config, root)


def _backfill_subagent_refs(root: TrajectoryRecorder, base: Path) -> int:
    """Reference child documents this process did not register itself.

    Resume and process termination both leave valid child trajectories that the
    just-finished run never saw (a checkpointed task, or a task completed by an
    earlier crashed process). They belong to the same ``session_id``, so they
    can be re-attached without guessing.
    """
    if not root.session_id or not base.is_dir():
        return 0
    referenced = root.subagent_paths()
    inspected = 0
    added = 0
    for path in sorted(base.rglob("*.json")):
        if inspected >= _BACKFILL_MAX_FILES:
            logger.warning(
                "Trajectory reference backfill stopped after inspecting %d files.",
                inspected,
            )
            break
        if path == base / ROOT_FILENAME or path.name.endswith(".invalid.json"):
            continue
        relative = relative_trajectory_path(path, base)
        if relative in referenced:
            continue
        inspected += 1
        if not path.is_file():
            continue
        try:
            if path.stat().st_size > _BACKFILL_MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        try:
            child = TrajectoryRecorder.load(path)
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Could not inspect child trajectory %s: %s", path, exc)
            continue
        if child is None or child.step_count == 0:
            continue
        if child.session_id != root.session_id:
            continue
        parent = path.parent.name if path.parent != base else "agent"
        try:
            root.add_subagent(
                relative,
                label=parent,
                summary=child.summary(),
                trajectory_id=child.trajectory_id,
            )
        except Exception as exc:  # pragma: no cover - defensive
            logger.warning("Could not reference child trajectory %s: %s", path, exc)
            continue
        referenced.add(relative)
        added += 1
    return added


def _finish_run_trajectory(
    config: AuditConfig, root: TrajectoryRecorder | None
) -> None:
    """Publish the run-level document; never fail the audit over it."""
    if root is None:
        return
    root_dir = config.trajectory_root_dir
    if not root_dir:
        logger.warning("Run-level trajectory has no output directory; skipping write.")
        config.trajectory_root = None
        return
    previous_metrics = dict(root.final_metrics or {})
    try:
        _backfill_subagent_refs(root, Path(root_dir))
        root.finish(usage_totals=atif_totals_from_usage_stats(config.usage_stats))
        if previous_metrics and not config.usage_stats_preseeded:
            root.final_metrics = merge_final_metrics(
                previous_metrics, root.final_metrics
            )
        root.extend_extra(
            {
                "models_used": list(config.models_used),
                "backends_used": list(config.backends_used),
                "task_errors": len(config.task_errors),
            }
        )
        root.write(Path(root_dir) / ROOT_FILENAME)
    except Exception as exc:
        logger.warning("Could not write the run-level trajectory: %s", exc)
    finally:
        config.trajectory_root = None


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
