"""Stage worker adapters wrapping stage 0 through stage 6.

Each adapter keeps the existing ``stage_span`` lifecycle, progress updates, and
stage function calls; the planner only decides when the adapter runs.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass, field, fields, is_dataclass, replace
from pathlib import Path
from typing import Any, Protocol

from ..config import AuditConfig, AnalysisUnit
from ..layout import stage1_paths, stage4_paths
from ..observations import load_sidecar_report
from ..repos import cleanup_poc_worktree, ensure_poc_worktree
from ..runtime_capabilities import require_stage56_execution
from ..stage_runtime import StageProgress, stage_span
from .blackboard import RunBlackboard, RunContext
from .intent import Intent
from .policy import select_stage5_vulnerabilities
from .work_item import WorkerReport

SetupOp = Callable[[AuditConfig], Awaitable[None]]
ContextOp = Callable[[AuditConfig, Any], Awaitable[Any]]
DecomposeOp = Callable[[AuditConfig, Any, str], Awaitable[list[AnalysisUnit]]]


class HuntOp(Protocol):
    async def __call__(
        self,
        units: list[AnalysisUnit],
        config: AuditConfig,
        checkpoint: Any,
        auditing_focus_path: str,
        vuln_criteria_path: str,
        progress: object | None = None,
    ) -> list[str]: ...


class EvaluateOp(Protocol):
    async def __call__(
        self,
        finding_files: list[str],
        config: AuditConfig,
        checkpoint: Any,
        vuln_criteria_path: str,
        progress: object | None = None,
    ) -> list[str]: ...


class ReproduceOp(Protocol):
    async def __call__(
        self,
        vuln_files: list[str],
        config: AuditConfig,
        checkpoint: Any,
        progress: object | None = None,
    ) -> list[str]: ...


class DiscloseOp(Protocol):
    async def __call__(
        self,
        stage5_reports: list[str],
        config: AuditConfig,
        checkpoint: Any,
        progress: object | None = None,
    ) -> list[str]: ...


class HuntUnitOp(Protocol):
    async def __call__(
        self,
        unit_path: str,
        unit_index: int,
        total_units: int,
        config: AuditConfig,
        checkpoint: Any,
    ) -> list[str]: ...


class EvaluateFindingOp(Protocol):
    async def __call__(
        self,
        finding_path: str,
        config: AuditConfig,
        checkpoint: Any,
    ) -> str | None: ...


class DedupeStage4Op(Protocol):
    async def __call__(
        self,
        pending_files: list[str],
        config: AuditConfig,
        checkpoint: Any,
    ) -> list[str]: ...


class ReproduceVulnOp(Protocol):
    async def __call__(
        self,
        vuln_path: str,
        config: AuditConfig,
        checkpoint: Any,
    ) -> str | None: ...


@dataclass
class StageOps:
    setup: SetupOp
    context: ContextOp
    decompose: DecomposeOp
    hunt: HuntOp
    evaluate: EvaluateOp
    reproduce: ReproduceOp
    disclose: DiscloseOp
    hunt_unit: HuntUnitOp | None = None
    evaluate_finding: EvaluateFindingOp | None = None
    dedupe_stage4: DedupeStage4Op | None = None
    reproduce_vuln: ReproduceVulnOp | None = None


@dataclass(frozen=True)
class StageOutcome:
    detail: str = ""
    artifacts: tuple[str, ...] = field(default_factory=tuple)


async def default_hunt_unit(
    unit_path: str,
    unit_index: int,
    total_units: int,
    config: AuditConfig,
    checkpoint: Any,
) -> list[str]:
    from ..stages.stage3 import _run_unit

    unit_id = Path(unit_path).stem
    unit = AnalysisUnit(id=unit_id, au_file_path=unit_path)
    stage1 = stage1_paths(config.output_dir)
    display_index = unit_index + 1 if total_units and unit_index >= 0 else unit_index
    return await _run_unit(
        unit,
        config,
        checkpoint,
        stage1["focus"],
        stage1["criteria"],
        unit_index=display_index,
        total_units=total_units,
    )


async def default_evaluate_finding(
    finding_path: str,
    config: AuditConfig,
    checkpoint: Any,
) -> str | None:
    from ..stages.stage4 import _run_finding

    stage1 = stage1_paths(config.output_dir)
    return await _run_finding(
        finding_path,
        config,
        checkpoint,
        stage1["criteria"],
    )


async def default_dedupe_stage4(
    pending_files: list[str],
    config: AuditConfig,
    checkpoint: Any,
) -> list[str]:
    del checkpoint
    from ..stages.stage4 import finalize_stage4_pending

    return await finalize_stage4_pending(pending_files, config)


async def default_reproduce_vuln(
    vuln_path: str,
    config: AuditConfig,
    checkpoint: Any,
) -> str | None:
    from ..stages.stage5 import _run_reproduce

    return await _run_reproduce(vuln_path, config, checkpoint)


def default_stage_ops() -> StageOps:
    from ..stages.stage0 import run_setup
    from ..stages.stage1 import run_stage1
    from ..stages.stage2 import run_stage2
    from ..stages.stage3 import run_stage3
    from ..stages.stage4 import run_stage4
    from ..stages.stage5 import run_stage5
    from ..stages.stage6 import run_stage6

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


def _config_for_intent(config: AuditConfig, intent: Intent) -> AuditConfig:
    """Return a shallow copy of ``config`` with per-intent model override.

    Only creates a shallow copy when ``intent.constraints.get("model")`` is a
    non-empty string, never mutating the shared ``context.config``.
    """
    raw_model = intent.constraints.get("model")
    if not isinstance(raw_model, str) or not raw_model.strip():
        return config
    model_name = raw_model.strip()
    if is_dataclass(config) and not isinstance(config, type):
        field_names = {f.name for f in fields(config)}
        updates: dict[str, Any] = {}
        if "model" in field_names:
            updates["model"] = model_name
        if intent.stage >= 5 and "poc_model" in field_names:
            updates["poc_model"] = model_name
        if updates:
            return replace(config, **updates)
        return config
    cloned = copy.copy(config)
    if hasattr(cloned, "model"):
        setattr(cloned, "model", model_name)
    if intent.stage >= 5 and hasattr(cloned, "poc_model"):
        setattr(cloned, "poc_model", model_name)
    return cloned


async def run_setup_stage(
    context: RunContext, *, config: AuditConfig | None = None
) -> StageOutcome:
    cfg = config or context.config
    async with stage_span(
        cfg,
        context.reporter,
        context.stage_state,
        0,
        "Setting up output directory",
    ):
        await context.ops.setup(cfg)
    return StageOutcome(detail="output directories prepared")


async def run_context_stage(
    context: RunContext, *, config: AuditConfig | None = None
) -> StageOutcome:
    cfg = config or context.config
    async with stage_span(
        cfg,
        context.reporter,
        context.stage_state,
        1,
        "Researching security context",
    ):
        context.stage1_out = await context.ops.context(cfg, context.checkpoint)
    stage1 = stage1_paths(cfg.output_dir)
    context.auditing_focus_path = (
        context.stage1_out.auditing_focus_path
        if context.stage1_out
        else stage1["focus"]
    )
    context.vuln_criteria_path = (
        context.stage1_out.vuln_criteria_path
        if context.stage1_out
        else stage1["criteria"]
    )
    return StageOutcome(
        detail="security context researched",
        artifacts=(context.auditing_focus_path, context.vuln_criteria_path),
    )


async def run_decompose_stage(
    context: RunContext, *, config: AuditConfig | None = None
) -> StageOutcome:
    cfg = config or context.config
    async with stage_span(
        cfg, context.reporter, context.stage_state, 2, "Decomposing codebase"
    ) as progress:
        analysis_units = await context.ops.decompose(
            cfg, context.checkpoint, context.auditing_focus_path
        )
        if not analysis_units:
            raise RuntimeError("Stage 2 produced no analysis units.")
        progress.update(
            items_done=len(analysis_units),
            items_total=len(analysis_units),
            detail=f"{len(analysis_units)} analysis units found",
        )
    context.analysis_units = list(analysis_units)
    return StageOutcome(
        detail=f"{len(analysis_units)} analysis units found",
        artifacts=tuple(unit.au_file_path for unit in analysis_units),
    )


async def run_hunt_stage(
    context: RunContext, *, config: AuditConfig | None = None
) -> StageOutcome:
    cfg = config or context.config
    total_aus = len(context.analysis_units)
    async with stage_span(
        cfg,
        context.reporter,
        context.stage_state,
        3,
        f"Discovering bugs across {total_aus} AUs",
    ) as progress:
        bug_files = await context.ops.hunt(
            context.analysis_units,
            cfg,
            context.checkpoint,
            context.auditing_focus_path,
            context.vuln_criteria_path,
            progress=progress,
        )
        progress.update(
            items_done=total_aus,
            items_total=total_aus,
            detail=f"{len(bug_files)} findings",
        )
    context.bug_files = list(bug_files)
    return StageOutcome(
        detail=f"{len(bug_files)} findings", artifacts=tuple(bug_files)
    )


async def run_evaluate_stage(
    context: RunContext, *, config: AuditConfig | None = None
) -> StageOutcome:
    cfg = config or context.config
    async with stage_span(
        cfg,
        context.reporter,
        context.stage_state,
        4,
        f"Evaluating {len(context.bug_files)} findings",
    ) as progress:
        vuln_files = await context.ops.evaluate(
            context.bug_files,
            cfg,
            context.checkpoint,
            context.vuln_criteria_path,
            progress=progress,
        )
        progress.update(
            items_done=len(vuln_files),
            items_total=len(context.bug_files),
            detail=f"{len(vuln_files)} representative vulnerabilities after semantic dedupe",
        )
    context.vuln_files = list(vuln_files)
    return StageOutcome(
        detail=f"{len(vuln_files)} representative vulnerabilities",
        artifacts=tuple(vuln_files),
    )


async def run_reproduce_stage(
    context: RunContext, *, config: AuditConfig | None = None
) -> StageOutcome:
    cfg = config or context.config
    stage5_vuln_files = select_stage5_vulnerabilities(
        context.vuln_files, full_analysis=cfg.full_analysis
    )
    context.stage5_vuln_files = stage5_vuln_files
    async with stage_span(
        cfg,
        context.reporter,
        context.stage_state,
        5,
        f"Reproducing {len(stage5_vuln_files)} vulnerabilities",
    ) as progress:
        if stage5_vuln_files:
            sandbox_mode = (
                "docker-networked"
                if cfg.sandbox_enabled and cfg.sandbox_network_enabled
                else "docker-isolated"
                if cfg.sandbox_enabled
                else "local-worktree"
            )
            require_stage56_execution(sandbox_mode, cfg.sandbox_runtime)
        if (
            stage5_vuln_files
            and not context.config.sandbox_enabled
            and context.config.poc_worktree is None
        ):
            worktree = await ensure_poc_worktree(
                context.config.target, context.config.output_dir
            )
            context.config.poc_worktree = worktree
            if cfg is not context.config:
                if is_dataclass(cfg) and not isinstance(cfg, type):
                    cfg = replace(cfg, poc_worktree=worktree)
                else:
                    setattr(cfg, "poc_worktree", worktree)
        stage5_reports = await context.ops.reproduce(
            stage5_vuln_files, cfg, context.checkpoint, progress=progress
        )
        progress.update(
            items_done=len(stage5_reports),
            items_total=len(stage5_vuln_files),
            detail=f"{len(stage5_reports)} PoCs reproduced",
        )
    context.stage5_reports = list(stage5_reports)
    return StageOutcome(
        detail=f"{len(stage5_reports)} PoCs reproduced",
        artifacts=tuple(stage5_reports),
    )


async def run_disclose_stage(
    context: RunContext, *, config: AuditConfig | None = None
) -> StageOutcome:
    cfg = config or context.config
    async with stage_span(
        cfg,
        context.reporter,
        context.stage_state,
        6,
        f"Preparing {len(context.stage5_reports)} disclosures",
    ) as progress:
        disclosure_reports = await context.ops.disclose(
            context.stage5_reports, cfg, context.checkpoint, progress=progress
        )
        candidate_total = int(
            getattr(
                cfg, "stage6_candidate_total", len(context.stage5_reports)
            )
        )
        progress.update(
            items_done=len(disclosure_reports),
            items_total=candidate_total,
            detail=f"{len(disclosure_reports)} disclosure packages prepared",
        )
    context.disclosure_reports = list(disclosure_reports)
    return StageOutcome(
        detail=f"{len(disclosure_reports)} disclosure packages prepared",
        artifacts=tuple(disclosure_reports),
    )


PIPELINE_ADAPTERS: dict[str, Callable[[RunContext], Awaitable[StageOutcome]]] = {
    "setup": run_setup_stage,
    "context": run_context_stage,
    "decompose": run_decompose_stage,
    "hunt": run_hunt_stage,
    "evaluate": run_evaluate_stage,
    "reproduce": run_reproduce_stage,
    "disclose": run_disclose_stage,
}


class StageWorker:
    def __init__(
        self, adapter: Callable[..., Awaitable[StageOutcome]]
    ) -> None:
        self._adapter = adapter

    async def __call__(self, intent: Intent, context: RunContext) -> WorkerReport:
        cfg = _config_for_intent(context.config, intent)
        if cfg is not context.config and _accepts_kwarg(self._adapter, "config"):
            outcome = await self._adapter(context, config=cfg)
        else:
            outcome = await self._adapter(context)
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail=outcome.detail,
            artifacts=outcome.artifacts,
        )


def build_workers() -> dict[str, StageWorker]:
    return {
        kind: StageWorker(adapter) for kind, adapter in PIPELINE_ADAPTERS.items()
    }


@dataclass
class _ActiveStage:
    stage: int
    cm: Any
    progress: StageProgress
    total: int
    done: int = 0


class StageLifecycleCoordinator:
    """Manages at most one ``stage_span`` + ``StageProgress`` per stage across
    concurrent per-item workers, plus serialized Stage 5 environment setup.
    """

    def __init__(self, context: RunContext) -> None:
        self._context = context
        self._lock = asyncio.Lock()
        self._active: dict[int, _ActiveStage] = {}
        self.poc_worktree_lock = asyncio.Lock()
        self.stage56_checked: bool = False

    async def ensure_started(
        self,
        stage: int,
        total: int,
        description: str,
    ) -> StageProgress:
        async with self._lock:
            existing = self._active.get(stage)
            if existing is not None:
                if total > existing.total:
                    existing.total = total
                return existing.progress
            cm = stage_span(
                self._context.config,
                self._context.reporter,
                self._context.stage_state,
                stage,
                description,
            )
            progress = await cm.__aenter__()
            self._active[stage] = _ActiveStage(
                stage=stage,
                cm=cm,
                progress=progress,
                total=max(0, total),
                done=0,
            )
            return progress

    async def record_item_done(
        self,
        stage: int,
        detail: str = "",
    ) -> None:
        async with self._lock:
            entry = self._active.get(stage)
            if entry is None:
                return
            entry.done += 1
            if entry.done > entry.total:
                entry.total = entry.done
            msg = detail or f"Processed {entry.done}/{entry.total} items"
            entry.progress.update(
                items_done=entry.done,
                items_total=entry.total,
                detail=msg,
            )

    async def finish_stage(self, stage: int, detail: str = "") -> None:
        async with self._lock:
            entry = self._active.pop(stage, None)
        if entry is None:
            return
        if detail:
            entry.progress.update(
                items_done=entry.done,
                items_total=max(entry.total, entry.done),
                detail=detail,
            )
        await entry.cm.__aexit__(None, None, None)

    async def finish_prior_stages(self, stage: int) -> None:
        async with self._lock:
            prior = sorted(s for s in self._active if s < stage)
            entries = [self._active.pop(s) for s in prior]
        for entry in entries:
            await entry.cm.__aexit__(None, None, None)

    async def fail_all(self, exc: BaseException) -> None:
        async with self._lock:
            entries = [self._active.pop(s) for s in sorted(self._active)]
        for entry in entries:
            with suppress(BaseException):
                await entry.cm.__aexit__(type(exc), exc, exc.__traceback__)

    async def close_all(self) -> None:
        async with self._lock:
            entries = [self._active.pop(s) for s in sorted(self._active)]
        for entry in entries:
            await entry.cm.__aexit__(None, None, None)

    async def ensure_stage5_environment(self) -> None:
        if self.stage56_checked:
            return
        async with self.poc_worktree_lock:
            if self.stage56_checked:
                return
            config = self._context.config
            sandbox_mode = (
                "docker-networked"
                if config.sandbox_enabled and config.sandbox_network_enabled
                else "docker-isolated"
                if config.sandbox_enabled
                else "local-worktree"
            )
            require_stage56_execution(sandbox_mode, config.sandbox_runtime)
            if not config.sandbox_enabled and config.poc_worktree is None:
                config.poc_worktree = await ensure_poc_worktree(
                    config.target, config.output_dir
                )
            self.stage56_checked = True


class FineStageWorker:
    """Adapter wrapping a per-intent coroutine returning a ``WorkerReport``."""

    def __init__(
        self,
        handler: Callable[[Intent, RunContext], Awaitable[WorkerReport]],
    ) -> None:
        self._handler = handler

    async def __call__(self, intent: Intent, context: RunContext) -> WorkerReport:
        return await self._handler(intent, context)


def _accepts_kwarg(fn: Any, name: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _load_stage_sidecar(
    output_dir: str,
    sidecar_dir: str,
    item_stem: str,
    source_work_item: str,
) -> tuple[tuple[dict[str, Any], ...], tuple[dict[str, Any], ...]]:
    sidecar_path = Path(output_dir) / sidecar_dir / f"{item_stem}.json"
    observations, followups = load_sidecar_report(sidecar_path)
    normalized_obs: list[dict[str, Any]] = []
    for obs in observations:
        entry = dict(obs)
        entry.setdefault("source_work_item", source_work_item)
        normalized_obs.append(entry)
    return tuple(normalized_obs), tuple(dict(fu) for fu in followups)


def build_fine_workers(
    context: RunContext,
    coordinator: StageLifecycleCoordinator,
    blackboard: RunBlackboard,
    fine_stages: frozenset[int] = frozenset({3, 4, 5}),
) -> dict[str, FineStageWorker]:
    """Build worker map for ``FineGrainedPlanner`` supporting mixed fine/coarse stages."""
    del context  # workers receive RunContext per call via Scheduler

    def _wrap_coarse(
        stage: int,
        adapter: Callable[..., Awaitable[StageOutcome]],
        *,
        prepare: Callable[[RunContext], None] | None = None,
    ) -> FineStageWorker:
        async def _run(intent: Intent, ctx: RunContext) -> WorkerReport:
            await coordinator.finish_prior_stages(stage)
            if prepare is not None:
                prepare(ctx)
            cfg = _config_for_intent(ctx.config, intent)
            if cfg is not ctx.config and _accepts_kwarg(adapter, "config"):
                outcome = await adapter(ctx, config=cfg)
            else:
                outcome = await adapter(ctx)
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                detail=outcome.detail,
                artifacts=outcome.artifacts,
            )

        return FineStageWorker(_run)

    async def _hunt_item(intent: Intent, ctx: RunContext) -> WorkerReport:
        await coordinator.finish_prior_stages(3)
        au_path = str(intent.inputs.get("au_path") or "")
        au_id = intent.subject.id or Path(au_path).stem
        unit_index = int(intent.inputs.get("unit_index", 0) or 0)
        total_units = int(intent.inputs.get("total_units", 0) or 0)
        await coordinator.ensure_started(
            3,
            total_units or 1,
            f"Discovering bugs across {total_units or 1} AUs",
        )
        cfg = _config_for_intent(ctx.config, intent)
        hunt_op = ctx.ops.hunt_unit or default_hunt_unit
        findings = await hunt_op(
            au_path, unit_index, total_units, cfg, ctx.checkpoint
        )
        observations, followups = _load_stage_sidecar(
            ctx.config.output_dir,
            "stage3-observations",
            au_id,
            intent.idempotency_key,
        )
        await coordinator.record_item_done(3)
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail=f"{au_id}: {len(findings)} findings",
            artifacts=tuple(findings),
            observations=observations,
            followups=followups,
        )

    async def _followup_item(intent: Intent, ctx: RunContext) -> WorkerReport:
        await coordinator.finish_prior_stages(3)
        await coordinator.ensure_started(
            3, 1, "Discovering bugs across analysis units"
        )
        if intent.kind == "split_au":
            raw_children = intent.inputs.get("child_au_paths")
            child_au_paths: tuple[str, ...] = ()
            if isinstance(raw_children, (list, tuple)):
                child_au_paths = tuple(
                    str(p).strip()
                    for p in raw_children
                    if p is not None and str(p).strip()
                )
            elif isinstance(raw_children, str) and raw_children.strip():
                child_au_paths = (raw_children.strip(),)

            observations, followups = _load_stage_sidecar(
                ctx.config.output_dir,
                "stage3-observations",
                intent.subject.id,
                intent.idempotency_key,
            )
            await coordinator.record_item_done(3)
            if child_au_paths:
                return WorkerReport(
                    work_item_id=intent.idempotency_key,
                    intent_id=intent.intent_id,
                    status="ready",
                    detail=f"split_au {intent.subject.id}: {len(child_au_paths)} child AUs",
                    artifacts=child_au_paths,
                    observations=observations,
                    followups=followups,
                )
            au_path = str(intent.inputs.get("au_path") or "").strip()
            detail = (
                f"split_au {intent.subject.id}: no child AUs produced for {Path(au_path).name}"
                if au_path
                else f"split_au {intent.subject.id}: 0 child AUs"
            )
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="ready",
                detail=detail,
                artifacts=(),
                observations=observations,
                followups=followups,
            )

        au_path = str(intent.inputs.get("au_path") or "")
        findings: list[str] = []
        if au_path:
            cfg = _config_for_intent(ctx.config, intent)
            hunt_op = ctx.ops.hunt_unit or default_hunt_unit
            findings = await hunt_op(
                au_path,
                int(intent.inputs.get("unit_index", 0) or 0),
                int(intent.inputs.get("total_units", 0) or 0),
                cfg,
                ctx.checkpoint,
            )
        observations, followups = _load_stage_sidecar(
            ctx.config.output_dir,
            "stage3-observations",
            intent.subject.id,
            intent.idempotency_key,
        )
        await coordinator.record_item_done(3)
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail=f"{intent.kind} {intent.subject.id}: {len(findings)} findings",
            artifacts=tuple(findings),
            observations=observations,
            followups=followups,
        )

    async def _evaluate_item(intent: Intent, ctx: RunContext) -> WorkerReport:
        await coordinator.finish_prior_stages(4)
        finding_path = str(intent.inputs.get("finding_path") or "").strip()
        variant_id = str(intent.inputs.get("variant_id") or "").strip()
        finding_name = (
            (Path(finding_path).name if finding_path else "")
            or variant_id
            or intent.subject.id
        )
        total_findings = len(blackboard.view().artifacts_for_stage(3)) or 1
        await coordinator.ensure_started(
            4, total_findings, f"Evaluating {total_findings} findings"
        )
        if finding_path:
            cfg = _config_for_intent(ctx.config, intent)
            eval_op = ctx.ops.evaluate_finding or default_evaluate_finding
            pending_path = await eval_op(finding_path, cfg, ctx.checkpoint)
        else:
            pending_path = None
        sidecar_stem = Path(finding_name).stem
        if variant_id:
            variant_sidecar = (
                Path(ctx.config.output_dir)
                / "stage4-observations"
                / f"{variant_id}.json"
            )
            if variant_sidecar.is_file() or not sidecar_stem:
                sidecar_stem = variant_id
        observations, followups = _load_stage_sidecar(
            ctx.config.output_dir,
            "stage4-observations",
            sidecar_stem,
            intent.idempotency_key,
        )
        await coordinator.record_item_done(4)
        if pending_path is None:
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="dropped",
                detail=f"{finding_name} not confirmed",
                observations=observations,
                followups=followups,
            )
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail=f"confirmed {finding_name}",
            artifacts=(pending_path,),
            observations=observations,
            followups=followups,
        )

    async def _dedupe_stage4(intent: Intent, ctx: RunContext) -> WorkerReport:
        await coordinator.finish_prior_stages(4)
        pending_files = list(blackboard.view().artifacts_for_stage(4))
        seen = set(pending_files)
        pending_dir = Path(stage4_paths(ctx.config.output_dir)["pending"])
        for finding_path in intent.inputs.get("finding_paths") or ():
            candidate = pending_dir / Path(str(finding_path)).name
            if candidate.is_file() and str(candidate) not in seen:
                seen.add(str(candidate))
                pending_files.append(str(candidate))
        await coordinator.ensure_started(
            4, len(pending_files), "Semantically deduplicating confirmed findings"
        )
        cfg = _config_for_intent(ctx.config, intent)
        dedupe_op = ctx.ops.dedupe_stage4 or default_dedupe_stage4
        vuln_files = await dedupe_op(pending_files, cfg, ctx.checkpoint)
        await coordinator.finish_stage(
            4,
            detail=f"{len(vuln_files)} representative vulnerabilities after semantic dedupe",
        )
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail=f"{len(vuln_files)} representative vulnerabilities",
            artifacts=tuple(vuln_files),
        )

    async def _reproduce_item(intent: Intent, ctx: RunContext) -> WorkerReport:
        await coordinator.finish_prior_stages(5)
        vuln_path = str(intent.inputs.get("vuln_path") or "")
        vuln_id = intent.subject.id or Path(vuln_path).stem
        view = blackboard.view()
        total_vulns = (
            len(view.artifacts_by_key.get("stage4:dedupe") or view.artifacts_for_stage(4))
            or 1
        )
        await coordinator.ensure_started(
            5, total_vulns, f"Reproducing {total_vulns} vulnerabilities"
        )
        await coordinator.ensure_stage5_environment()
        cfg = _config_for_intent(ctx.config, intent)
        repro_op = ctx.ops.reproduce_vuln or default_reproduce_vuln
        report_path = await repro_op(vuln_path, cfg, ctx.checkpoint)
        await coordinator.record_item_done(5)
        if report_path is None:
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="dropped",
                detail=f"{vuln_id} not reproduced",
            )
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail=f"reproduced {vuln_id}",
            artifacts=(report_path,),
        )

    async def _retest_item(intent: Intent, ctx: RunContext) -> WorkerReport:
        await coordinator.finish_prior_stages(5)
        vuln_path = str(intent.inputs.get("vuln_path") or "")
        vuln_id = intent.subject.id or Path(vuln_path).stem
        strategy = str(intent.inputs.get("strategy") or "").strip()
        attempt = intent.inputs.get("attempt")
        view = blackboard.view()
        total_vulns = (
            len(view.artifacts_by_key.get("stage4:dedupe") or view.artifacts_for_stage(4))
            or 1
        )
        await coordinator.ensure_started(
            5, total_vulns, f"Reproducing {total_vulns} vulnerabilities"
        )
        await coordinator.ensure_stage5_environment()
        cfg = _config_for_intent(ctx.config, intent)
        repro_op = ctx.ops.reproduce_vuln or default_reproduce_vuln
        if strategy and _accepts_kwarg(repro_op, "strategy"):
            report_path = await repro_op(
                vuln_path, cfg, ctx.checkpoint, strategy=strategy
            )
        else:
            report_path = await repro_op(vuln_path, cfg, ctx.checkpoint)
        await coordinator.record_item_done(5)
        if attempt is not None:
            suffix = f" (attempt {attempt}{f', {strategy}' if strategy else ''})"
        elif strategy:
            suffix = f" ({strategy})"
        else:
            suffix = ""
        if report_path is None:
            return WorkerReport(
                work_item_id=intent.idempotency_key,
                intent_id=intent.intent_id,
                status="dropped",
                detail=f"{vuln_id} retest not reproduced{suffix}",
            )
        return WorkerReport(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            status="ready",
            detail=f"reproduced {vuln_id} on retest{suffix}",
            artifacts=(report_path,),
        )

    def _prepare_coarse_evaluate(ctx: RunContext) -> None:
        if not ctx.bug_files:
            ctx.bug_files = list(blackboard.view().artifacts_for_stage(3))

    def _prepare_coarse_reproduce(ctx: RunContext) -> None:
        if not ctx.vuln_files:
            view = blackboard.view()
            ctx.vuln_files = list(
                view.artifacts_by_key.get("stage4:dedupe")
                or view.artifacts_for_stage(4)
            )

    def _prepare_disclose(ctx: RunContext) -> None:
        if not ctx.stage5_reports:
            ctx.stage5_reports = list(blackboard.view().artifacts_for_stage(5))

    workers: dict[str, FineStageWorker] = {
        "setup": _wrap_coarse(0, run_setup_stage),
        "context": _wrap_coarse(1, run_context_stage),
        "decompose": _wrap_coarse(2, run_decompose_stage),
        "hunt": (
            FineStageWorker(_hunt_item)
            if 3 in fine_stages
            else _wrap_coarse(3, run_hunt_stage)
        ),
        "trace_flow": FineStageWorker(_followup_item),
        "split_au": FineStageWorker(_followup_item),
        "evaluate": (
            FineStageWorker(_evaluate_item)
            if 4 in fine_stages
            else _wrap_coarse(
                4, run_evaluate_stage, prepare=_prepare_coarse_evaluate
            )
        ),
        "dedupe": FineStageWorker(_dedupe_stage4),
        "reproduce": (
            FineStageWorker(_reproduce_item)
            if 5 in fine_stages
            else _wrap_coarse(
                5, run_reproduce_stage, prepare=_prepare_coarse_reproduce
            )
        ),
        "retest": FineStageWorker(_retest_item),
        "disclose": _wrap_coarse(
            6, run_disclose_stage, prepare=_prepare_disclose
        ),
    }
    return workers


async def finish_audit(context: RunContext) -> None:
    if not context.config.sandbox_enabled:
        await cleanup_poc_worktree(
            context.config.target,
            context.config.output_dir,
            context.config.poc_worktree,
        )
