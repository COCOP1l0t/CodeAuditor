"""Planner protocol, static P0 pipeline planner, and fine-grained planner."""

from __future__ import annotations

import json
import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from ..logger import get_logger
from .blackboard import BlackboardView
from .budget import Budget
from .intent import INTENT_STAGE, Intent, Subject
from .policy import select_stage5_vulnerabilities

logger = get_logger("planner")

PIPELINE_STEPS: tuple[tuple[str, int], ...] = (
    ("setup", 0),
    ("context", 1),
    ("decompose", 2),
    ("hunt", 3),
    ("evaluate", 4),
    ("reproduce", 5),
    ("disclose", 6),
)

STEP_LABELS: dict[str, str] = {
    "setup": "prepare the output directory",
    "context": "research the security context",
    "decompose": "decompose the codebase into analysis units",
    "hunt": "discover bugs across analysis units",
    "evaluate": "evaluate findings for severity",
    "reproduce": "reproduce selected vulnerabilities",
    "disclose": "prepare disclosure packages",
}


@dataclass(frozen=True)
class PlannerDecision:
    decision_id: str
    reason: str
    intents: tuple[Intent, ...] = ()
    done: bool = False
    rule: str = ""
    trigger: dict[str, Any] | None = None
    suppressed: tuple[dict[str, Any], ...] = ()
    budget_snapshot: dict[str, Any] | None = None


class Planner(Protocol):
    def next(self, view: BlackboardView) -> PlannerDecision | None: ...


def pipeline_intents(run_id: int = 0) -> tuple[Intent, ...]:
    intents: list[Intent] = []
    previous: str | None = None
    for priority, (kind, stage) in enumerate(PIPELINE_STEPS):
        intent_id = f"stage{stage}"
        intents.append(
            Intent(
                intent_id=intent_id,
                run_id=run_id,
                kind=kind,
                stage=stage,
                subject=Subject("run", "audit"),
                idempotency_key=intent_id,
                inputs={"label": STEP_LABELS[kind]},
                depends_on=(previous,) if previous else (),
                priority=priority,
                created_by="static",
            )
        )
        previous = intent_id
    return tuple(intents)


class StaticPipelinePlanner:
    """Reproduces the legacy seven-stage DAG, one coarse intent per stage."""

    def __init__(self, intents: Sequence[Intent] | None = None) -> None:
        self._intents = tuple(intents if intents is not None else pipeline_intents())

    @property
    def intents(self) -> tuple[Intent, ...]:
        return self._intents

    def next(self, view: BlackboardView) -> PlannerDecision:
        for intent in self._intents:
            if intent.intent_id in view.completed_intents:
                continue
            if intent.idempotency_key in view.completed_keys:
                continue
            if intent.idempotency_key in view.dropped_keys:
                continue
            return PlannerDecision(
                decision_id=f"decision-{intent.intent_id}",
                reason=f"static step {intent.stage}: {STEP_LABELS[intent.kind]}",
                intents=(intent,),
            )
        return PlannerDecision(
            decision_id="decision-complete",
            reason="static pipeline complete",
            intents=(),
            done=True,
        )


def _extract_vuln_id(path: str) -> str:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            raw_id = str(data.get("id") or "").strip()
            if raw_id:
                return raw_id
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        pass
    return Path(path).stem


class FineGrainedPlanner:
    """Fine-grained planner emitting per-item intents for stages 3, 4, and 5."""

    def __init__(
        self,
        run_id: int = 0,
        fine_stages: frozenset[int] = frozenset({3, 4, 5}),
        budget: Budget | None = None,
        select_stage5: Callable[[list[str]], list[str]] | None = None,
        *,
        full_analysis: bool = False,
    ) -> None:
        self.run_id = int(run_id)
        self.fine_stages = frozenset(fine_stages)
        self.budget = budget
        self._select_stage5 = select_stage5
        self.full_analysis = full_analysis
        self._decision_seq = 0
        self._intent_seq = 0
        self._emitted_stage3_keys: list[str] = []
        self._emitted_stage3_set: set[str] = set()
        self._processed_followups: set[str] = set()
        self._pending_suppressed: list[dict[str, Any]] = []
        self._stage5_selected: list[str] | None = None
        self._stage5_selection_computed = False

    def _next_decision_id(self) -> str:
        self._decision_seq += 1
        return f"decision-{self.run_id}-{self._decision_seq:04d}"

    def _next_intent_id(self) -> str:
        self._intent_seq += 1
        return f"intent-{self.run_id}-{self._intent_seq:04d}"

    def _budget_snapshot(self) -> dict[str, Any] | None:
        return self.budget.snapshot() if self.budget is not None else None

    def _decision(
        self,
        reason: str,
        *,
        intents: Sequence[Intent] = (),
        done: bool = False,
        rule: str = "",
        trigger: dict[str, Any] | None = None,
        suppressed: Sequence[dict[str, Any]] = (),
    ) -> PlannerDecision:
        combined_suppressed: list[dict[str, Any]] = []
        if self._pending_suppressed:
            combined_suppressed.extend(self._pending_suppressed)
            self._pending_suppressed.clear()
        combined_suppressed.extend(suppressed)
        return PlannerDecision(
            decision_id=self._next_decision_id(),
            reason=reason,
            intents=tuple(intents),
            done=done,
            rule=rule,
            trigger=trigger,
            suppressed=tuple(combined_suppressed),
            budget_snapshot=self._budget_snapshot(),
        )

    @staticmethod
    def _known_keys(view: BlackboardView) -> frozenset[str]:
        return (
            view.completed_keys
            | view.failed_keys
            | view.dropped_keys
            | view.running_keys
        )

    def _coarse_intent(
        self,
        kind: str,
        stage: int,
        *,
        depends_on: tuple[str, ...] = (),
    ) -> Intent:
        key = f"stage{stage}"
        return Intent(
            intent_id=self._next_intent_id(),
            run_id=self.run_id,
            kind=kind,
            stage=stage,
            subject=Subject("run", "audit"),
            idempotency_key=key,
            inputs={"label": STEP_LABELS[kind]},
            depends_on=depends_on,
            priority=stage,
            created_by="fine",
        )

    def _coarse_stage_step(
        self,
        view: BlackboardView,
        kind: str,
        stage: int,
        *,
        depends_on: tuple[str, ...] = (),
    ) -> PlannerDecision | None:
        key = f"stage{stage}"
        known = self._known_keys(view)
        if key not in known:
            intent = self._coarse_intent(kind, stage, depends_on=depends_on)
            return self._decision(
                f"coarse step {stage}: {STEP_LABELS[kind]}",
                intents=(intent,),
                rule=f"coarse_stage{stage}",
                trigger={"stage": stage, "kind": kind},
            )
        if not view.is_stage_settled(stage, (key,)):
            return self._decision(
                f"waiting for stage {stage}",
                intents=(),
                done=False,
                rule=f"wait_stage{stage}",
            )
        return None

    def next(self, view: BlackboardView) -> PlannerDecision:
        # Stages 0, 1, 2 are always coarse.
        for kind, stage, deps in (
            ("setup", 0, ()),
            ("context", 1, ("stage0",)),
            ("decompose", 2, ("stage1",)),
        ):
            step = self._coarse_stage_step(view, kind, stage, depends_on=deps)
            if step is not None:
                return step

        # Stage 3: fine-grained per-AU hunt + followups, or coarse stage3.
        if 3 not in self.fine_stages:
            step = self._coarse_stage_step(view, "hunt", 3, depends_on=("stage2",))
            if step is not None:
                return step
        else:
            step = self._plan_stage3_fine(view)
            if step is not None:
                return step

        # Stage 4: fine-grained per-finding evaluate + dedupe, or coarse stage4.
        if 4 not in self.fine_stages:
            deps = ("stage3",) if 3 not in self.fine_stages else ()
            step = self._coarse_stage_step(view, "evaluate", 4, depends_on=deps)
            if step is not None:
                return step
        else:
            step = self._plan_stage4_fine(view)
            if step is not None:
                return step

        # Stage 5: fine-grained per-vuln reproduce, or coarse stage5.
        if 5 not in self.fine_stages:
            deps = ("stage4",) if 4 not in self.fine_stages else ("stage4:dedupe",)
            step = self._coarse_stage_step(view, "reproduce", 5, depends_on=deps)
            if step is not None:
                return step
        else:
            step = self._plan_stage5_fine(view)
            if step is not None:
                return step

        # Stage 6: always coarse disclose.
        if 5 not in self.fine_stages:
            stage6_deps: tuple[str, ...] = ("stage5",)
        else:
            stage6_deps = tuple(
                f"stage5:{_extract_vuln_id(p)}"
                for p in (self._stage5_selected or ())
                if f"stage5:{_extract_vuln_id(p)}" in view.completed_keys
            )
        step = self._coarse_stage_step(view, "disclose", 6, depends_on=stage6_deps)
        if step is not None:
            return step

        return self._decision(
            "fine-grained pipeline complete",
            intents=(),
            done=True,
            rule="complete",
        )

    def _plan_stage3_fine(self, view: BlackboardView) -> PlannerDecision | None:
        known = self._known_keys(view)
        if "stage2" in view.artifacts_by_key:
            stage2_artifacts = list(view.artifacts_by_key["stage2"])
        else:
            stage2_artifacts = list(view.artifacts_for_stage(2))
        total_units = len(stage2_artifacts)

        hunt_intents: list[Intent] = []
        for idx, au_path in enumerate(stage2_artifacts):
            au_id = Path(au_path).stem
            key = f"stage3:{au_id}"
            if key not in self._emitted_stage3_set:
                self._emitted_stage3_set.add(key)
                self._emitted_stage3_keys.append(key)
            if key in known:
                continue
            hunt_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="hunt",
                    stage=3,
                    subject=Subject("analysis_unit", au_id),
                    idempotency_key=key,
                    inputs={
                        "au_path": au_path,
                        "unit_index": idx,
                        "total_units": total_units,
                    },
                    depends_on=("stage2",),
                    priority=3,
                    created_by="fine",
                )
            )
        if hunt_intents:
            return self._decision(
                f"fine stage 3: hunt {len(hunt_intents)} analysis unit(s)",
                intents=hunt_intents,
                rule="stage3_hunt",
                trigger={"stage": 3, "unit_count": len(hunt_intents)},
            )

        # Process trace_flow / split_au follow-ups gated by budget.max_depth.
        fu_intents: list[Intent] = []
        suppressed: list[dict[str, Any]] = []
        for idx, fu in enumerate(view.followups):
            if not isinstance(fu, dict):
                continue
            kind = str(fu.get("kind") or "").strip()
            if kind not in {"trace_flow", "split_au"}:
                continue
            stage = INTENT_STAGE[kind]
            subject_type = str(
                fu.get("subject_type")
                or ("flow" if kind == "trace_flow" else "analysis_unit")
            )
            subject_id = str(
                fu.get("subject_id") or fu.get("id") or f"{kind}-{idx}"
            )
            idem_key = str(
                fu.get("idempotency_key") or f"stage{stage}:{kind}:{subject_id}"
            )
            if idem_key in self._processed_followups or idem_key in known:
                continue
            self._processed_followups.add(idem_key)

            try:
                depth = int(fu.get("depth", 1))
            except (TypeError, ValueError):
                depth = 1
            if self.budget is not None and not self.budget.check_depth(depth):
                suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": kind,
                        "subject_id": subject_id,
                        "depth": depth,
                        "reason": (
                            f"depth {depth} exceeds max_depth "
                            f"{self.budget.max_depth}"
                        ),
                    }
                )
                continue

            fu_inputs = dict(fu.get("inputs") or {})
            fu_inputs.setdefault("depth", depth)
            deps = tuple(fu.get("depends_on") or ())
            if idem_key not in self._emitted_stage3_set:
                self._emitted_stage3_set.add(idem_key)
                self._emitted_stage3_keys.append(idem_key)
            fu_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind=kind,
                    stage=stage,
                    subject=Subject(subject_type, subject_id),
                    idempotency_key=idem_key,
                    inputs=fu_inputs,
                    depends_on=deps,
                    priority=3,
                    created_by="fine",
                )
            )

        if fu_intents:
            return self._decision(
                f"fine stage 3: {len(fu_intents)} follow-up intent(s)",
                intents=fu_intents,
                rule="stage3_followups",
                trigger={"stage": 3, "followup_count": len(fu_intents)},
                suppressed=suppressed,
            )
        if suppressed:
            self._pending_suppressed.extend(suppressed)

        if not view.is_stage_settled(3, self._emitted_stage3_keys):
            return self._decision(
                "waiting for stage 3 intents to settle",
                intents=(),
                done=False,
                rule="stage3_barrier",
            )
        return None

    def _plan_stage4_fine(self, view: BlackboardView) -> PlannerDecision | None:
        known = self._known_keys(view)
        finding_files = list(view.artifacts_for_stage(3))

        eval_intents: list[Intent] = []
        eval_keys: list[str] = []
        for finding_path in finding_files:
            fname = Path(finding_path).name
            key = f"stage4:{fname}"
            eval_keys.append(key)
            if key in known:
                continue
            eval_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="evaluate",
                    stage=4,
                    subject=Subject("finding", fname),
                    idempotency_key=key,
                    inputs={"finding_path": finding_path},
                    depends_on=(),
                    priority=4,
                    created_by="fine",
                )
            )
        if eval_intents:
            return self._decision(
                f"fine stage 4: evaluate {len(eval_intents)} finding(s)",
                intents=eval_intents,
                rule="stage4_evaluate",
                trigger={"stage": 4, "finding_count": len(eval_intents)},
            )

        if not view.is_stage_settled(4, eval_keys):
            return self._decision(
                "waiting for stage 4 evaluations to settle",
                intents=(),
                done=False,
                rule="stage4_evaluate_barrier",
            )

        dedupe_key = "stage4:dedupe"
        if dedupe_key not in known:
            dedupe_deps = tuple(k for k in eval_keys if k in view.completed_keys)
            dedupe_intent = Intent(
                intent_id=self._next_intent_id(),
                run_id=self.run_id,
                kind="dedupe",
                stage=4,
                subject=Subject("run", "audit"),
                idempotency_key=dedupe_key,
                inputs={"finding_paths": list(finding_files)},
                depends_on=dedupe_deps,
                priority=4,
                created_by="fine",
            )
            return self._decision(
                "fine stage 4: semantic dedupe",
                intents=(dedupe_intent,),
                rule="stage4_dedupe",
                trigger={"stage": 4, "evaluated_count": len(eval_keys)},
            )

        if not view.is_stage_settled(4, (dedupe_key,)):
            return self._decision(
                "waiting for stage 4 dedupe to settle",
                intents=(),
                done=False,
                rule="stage4_dedupe_barrier",
            )
        return None

    def _plan_stage5_fine(self, view: BlackboardView) -> PlannerDecision | None:
        known = self._known_keys(view)
        suppressed: list[dict[str, Any]] = []

        if not self._stage5_selection_computed:
            if "stage4:dedupe" in view.artifacts_by_key:
                vuln_files = list(view.artifacts_by_key["stage4:dedupe"])
            elif "stage4" in view.artifacts_by_key:
                vuln_files = list(view.artifacts_by_key["stage4"])
            else:
                vuln_files = list(view.artifacts_for_stage(4))

            if self._select_stage5 is not None:
                selected = list(self._select_stage5(vuln_files))
            else:
                selected = select_stage5_vulnerabilities(
                    vuln_files, full_analysis=self.full_analysis
                )
            selected_set = set(selected)
            for path in vuln_files:
                if path not in selected_set:
                    suppressed.append(
                        {
                            "vuln_path": path,
                            "vuln_id": _extract_vuln_id(path),
                            "reason": "filtered by stage5 selection policy",
                        }
                    )
            self._stage5_selected = selected
            self._stage5_selection_computed = True

        selected = self._stage5_selected or []
        repro_intents: list[Intent] = []
        repro_keys: list[str] = []
        stage5_deps: tuple[str, ...] = (
            ("stage4:dedupe",)
            if "stage4:dedupe" in view.completed_keys
            else (("stage4",) if "stage4" in view.completed_keys else ())
        )
        for vuln_path in selected:
            vuln_id = _extract_vuln_id(vuln_path)
            key = f"stage5:{vuln_id}"
            repro_keys.append(key)
            if key in known:
                continue
            repro_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="reproduce",
                    stage=5,
                    subject=Subject("vulnerability", vuln_id),
                    idempotency_key=key,
                    inputs={"vuln_path": vuln_path},
                    depends_on=stage5_deps,
                    priority=5,
                    created_by="fine",
                )
            )
        if repro_intents:
            return self._decision(
                f"fine stage 5: reproduce {len(repro_intents)} vulnerability(ies)",
                intents=repro_intents,
                rule="stage5_reproduce",
                trigger={"stage": 5, "selected_count": len(repro_intents)},
                suppressed=suppressed,
            )
        if suppressed:
            self._pending_suppressed.extend(suppressed)

        if not view.is_stage_settled(5, repro_keys):
            return self._decision(
                "waiting for stage 5 reproductions to settle",
                intents=(),
                done=False,
                rule="stage5_barrier",
            )
        return None


_RETEST_STRATEGIES: tuple[str, ...] = (
    "alternate_harness",
    "minimal_reproducer",
    "direct_invocation",
)


class DynamicPlanner(FineGrainedPlanner):
    """Deterministic event-driven planner with explicit P2 re-planning rules."""

    def __init__(
        self,
        run_id: int = 0,
        fine_stages: frozenset[int] = frozenset({3, 4, 5}),
        budget: Budget | None = None,
        select_stage5: Callable[[list[str]], list[str]] | None = None,
        *,
        full_analysis: bool = False,
        target_au_count: int | None = None,
        max_retest_attempts: int = 2,
    ) -> None:
        super().__init__(
            run_id=run_id,
            fine_stages=fine_stages,
            budget=budget,
            select_stage5=select_stage5,
            full_analysis=full_analysis,
        )
        self.target_au_count = (
            int(target_au_count)
            if target_au_count is not None and int(target_au_count) > 0
            else None
        )
        self.max_retest_attempts = max(0, int(max_retest_attempts))
        self._depths: dict[str, int] = {}
        self._emitted_root_au_set: set[str] = set()
        self._emitted_split_count: int = 0
        self._emitted_stage4_eval_keys: list[str] = []
        self._emitted_stage4_eval_set: set[str] = set()
        self._stage4_finding_paths: list[str] = []
        self._stage4_finding_path_set: set[str] = set()
        self._emitted_stage5_keys: list[str] = []
        self._emitted_stage5_set: set[str] = set()
        self._vuln_paths: dict[str, str] = {}
        self._processed_retests: set[str] = set()
        self._checked_retest_parents: set[str] = set()

    def _compute_followup_depth(self, fu: Mapping[str, Any]) -> int:
        source_key = str(fu.get("source_work_item") or "").strip()
        parent_depth = self._depths.get(source_key, 0) if source_key else 0
        raw_depth = fu.get("depth")
        if raw_depth is None:
            explicit_depth = 0
        else:
            try:
                explicit_depth = int(raw_depth)
            except (TypeError, ValueError):
                explicit_depth = 0
        return max(explicit_depth, parent_depth + 1)

    @staticmethod
    def _resolve_followup_deps(
        fu: Mapping[str, Any], view: BlackboardView
    ) -> tuple[str, ...]:
        raw_deps = tuple(str(d) for d in (fu.get("depends_on") or ()) if d)
        if raw_deps:
            return raw_deps
        source_work_item = str(fu.get("source_work_item") or "").strip()
        if source_work_item and source_work_item in view.completed_keys:
            return (source_work_item,)
        return ()

    def next(self, view: BlackboardView) -> PlannerDecision:
        # Stages 0, 1, 2 are always coarse.
        for kind, stage, deps in (
            ("setup", 0, ()),
            ("context", 1, ("stage0",)),
            ("decompose", 2, ("stage1",)),
        ):
            step = self._coarse_stage_step(view, kind, stage, depends_on=deps)
            if step is not None:
                return step

        # Stage 3: fine-grained per-AU hunt + dynamic trace_flow/split_au.
        if 3 not in self.fine_stages:
            step = self._coarse_stage_step(view, "hunt", 3, depends_on=("stage2",))
            if step is not None:
                return step
        else:
            step = self._plan_stage3_fine(view)
            if step is not None:
                return step

        # Stage 4: fine-grained per-finding evaluate + dynamic variants + dedupe.
        if 4 not in self.fine_stages:
            deps = ("stage3",) if 3 not in self.fine_stages else ()
            step = self._coarse_stage_step(view, "evaluate", 4, depends_on=deps)
            if step is not None:
                return step
        else:
            step = self._plan_stage4_fine(view)
            if step is not None:
                return step

        # Stage 5: fine-grained per-vuln reproduce + dynamic retest.
        if 5 not in self.fine_stages:
            deps = ("stage4",) if 4 not in self.fine_stages else ("stage4:dedupe",)
            step = self._coarse_stage_step(view, "reproduce", 5, depends_on=deps)
            if step is not None:
                return step
        else:
            step = self._plan_stage5_fine(view)
            if step is not None:
                return step

        # Stage 6: coarse disclose depending on all completed Stage 5 items
        # (both reproduce and retest) and handing off all Stage 5 artifacts.
        if 5 not in self.fine_stages:
            stage6_deps: tuple[str, ...] = ("stage5",)
        else:
            stage6_deps = tuple(
                k for k in self._emitted_stage5_keys if k in view.completed_keys
            )
        stage6_key = "stage6"
        known = self._known_keys(view)
        if stage6_key not in known:
            stage5_artifacts = list(view.artifacts_for_stage(5))
            disclose_inputs: dict[str, Any] = {"label": STEP_LABELS["disclose"]}
            if stage5_artifacts:
                disclose_inputs["stage5_reports"] = stage5_artifacts
            intent = Intent(
                intent_id=self._next_intent_id(),
                run_id=self.run_id,
                kind="disclose",
                stage=6,
                subject=Subject("run", "audit"),
                idempotency_key=stage6_key,
                inputs=disclose_inputs,
                depends_on=stage6_deps,
                priority=6,
                created_by="dynamic",
            )
            return self._decision(
                f"coarse step 6: {STEP_LABELS['disclose']}",
                intents=(intent,),
                rule="coarse_stage6",
                trigger={
                    "stage": 6,
                    "kind": "disclose",
                    "stage5_completed": len(stage6_deps),
                    "stage5_artifacts": len(stage5_artifacts),
                },
            )
        if not view.is_stage_settled(6, (stage6_key,)):
            return self._decision(
                "waiting for stage 6",
                intents=(),
                done=False,
                rule="wait_stage6",
                trigger={"stage": 6},
            )

        return self._decision(
            "dynamic pipeline complete",
            intents=(),
            done=True,
            rule="complete",
            trigger={"stage": 6, "status": "complete"},
        )

    def _plan_stage3_fine(self, view: BlackboardView) -> PlannerDecision | None:
        known = self._known_keys(view)

        # Collect AUs from stage2 (depth 0) and any completed split_au items.
        au_entries: list[tuple[str, tuple[str, ...], int, bool]] = []
        seen_au_paths: set[str] = set()
        if "stage2" in view.artifacts_by_key:
            root_artifacts = list(view.artifacts_by_key["stage2"])
        else:
            root_artifacts = list(view.artifacts_for_stage(2))
        for au_path in root_artifacts:
            if au_path not in seen_au_paths:
                seen_au_paths.add(au_path)
                au_entries.append((au_path, ("stage2",), 0, True))
        for item in view.items.values():
            if item.kind != "split_au" or item.work_item_id not in view.completed_keys:
                continue
            split_artifacts = view.artifacts_by_key.get(
                item.work_item_id, tuple(item.artifacts)
            )
            split_depth = self._depths.get(item.work_item_id, 1)
            for au_path in split_artifacts:
                if au_path not in seen_au_paths:
                    seen_au_paths.add(au_path)
                    au_entries.append(
                        (au_path, (item.work_item_id,), split_depth, False)
                    )

        total_units = len(au_entries)
        hunt_intents: list[Intent] = []
        for idx, (au_path, deps, depth, is_root) in enumerate(au_entries):
            au_id = Path(au_path).stem
            key = f"stage3:{au_id}"
            self._depths.setdefault(key, depth)
            if is_root:
                self._emitted_root_au_set.add(key)
            if key not in self._emitted_stage3_set:
                self._emitted_stage3_set.add(key)
                self._emitted_stage3_keys.append(key)
            if key in known:
                continue
            hunt_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="hunt",
                    stage=3,
                    subject=Subject("analysis_unit", au_id),
                    idempotency_key=key,
                    inputs={
                        "au_path": au_path,
                        "unit_index": idx,
                        "total_units": total_units,
                        "depth": depth,
                    },
                    depends_on=deps,
                    priority=3,
                    created_by="dynamic",
                )
            )
        if hunt_intents:
            return self._decision(
                f"dynamic stage 3: hunt {len(hunt_intents)} analysis unit(s)",
                intents=hunt_intents,
                rule="stage3_hunt",
                trigger={"stage": 3, "unit_count": len(hunt_intents)},
            )

        # Rule (a): dynamic_trace_flow
        trace_intents: list[Intent] = []
        trace_suppressed: list[dict[str, Any]] = []
        trace_sources: set[str] = set()
        for idx, fu in enumerate(view.followups):
            if not isinstance(fu, dict):
                continue
            if str(fu.get("kind") or "").strip() != "trace_flow":
                continue
            subject_type = str(fu.get("subject_type") or "flow")
            subject_id = str(
                fu.get("subject_id") or fu.get("id") or f"trace_flow-{idx}"
            )
            idem_key = str(
                fu.get("idempotency_key") or f"stage3:trace_flow:{subject_id}"
            )
            if idem_key in self._processed_followups or idem_key in known:
                continue
            self._processed_followups.add(idem_key)

            depth = self._compute_followup_depth(fu)
            if self.budget is not None and self.budget.exhausted():
                trace_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "trace_flow",
                        "subject_id": subject_id,
                        "depth": depth,
                        "rule": "dynamic_trace_flow",
                        "reason": "budget exhausted",
                    }
                )
                continue
            if self.budget is not None and not self.budget.check_depth(depth):
                trace_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "trace_flow",
                        "subject_id": subject_id,
                        "depth": depth,
                        "rule": "dynamic_trace_flow",
                        "reason": (
                            f"depth {depth} exceeds max_depth "
                            f"{self.budget.max_depth}"
                        ),
                    }
                )
                continue

            source_work_item = str(fu.get("source_work_item") or "").strip()
            if source_work_item:
                trace_sources.add(source_work_item)
            deps = self._resolve_followup_deps(fu, view)
            fu_inputs = dict(fu.get("inputs") or {})
            fu_inputs["depth"] = depth
            if source_work_item:
                fu_inputs.setdefault("source_work_item", source_work_item)
            self._depths[idem_key] = depth
            if idem_key not in self._emitted_stage3_set:
                self._emitted_stage3_set.add(idem_key)
                self._emitted_stage3_keys.append(idem_key)
            trace_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="trace_flow",
                    stage=3,
                    subject=Subject(subject_type, subject_id),
                    idempotency_key=idem_key,
                    inputs=fu_inputs,
                    depends_on=deps,
                    priority=3,
                    created_by="dynamic",
                )
            )

        if trace_intents:
            return self._decision(
                f"dynamic stage 3: trace_flow {len(trace_intents)} follow-up(s)",
                intents=trace_intents,
                rule="dynamic_trace_flow",
                trigger={
                    "stage": 3,
                    "followup_count": len(trace_intents),
                    "source_work_items": sorted(trace_sources),
                },
                suppressed=trace_suppressed,
            )
        if trace_suppressed:
            self._pending_suppressed.extend(trace_suppressed)

        # Rule (b): dynamic_split_au
        split_intents: list[Intent] = []
        split_suppressed: list[dict[str, Any]] = []
        split_sources: set[str] = set()
        for idx, fu in enumerate(view.followups):
            if not isinstance(fu, dict):
                continue
            if str(fu.get("kind") or "").strip() != "split_au":
                continue
            subject_type = str(fu.get("subject_type") or "analysis_unit")
            subject_id = str(
                fu.get("subject_id") or fu.get("id") or f"split_au-{idx}"
            )
            idem_key = str(
                fu.get("idempotency_key") or f"stage2:split_au:{subject_id}"
            )
            if idem_key in self._processed_followups or idem_key in known:
                continue
            self._processed_followups.add(idem_key)

            depth = self._compute_followup_depth(fu)
            if self.budget is not None and self.budget.exhausted():
                split_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "split_au",
                        "subject_id": subject_id,
                        "depth": depth,
                        "rule": "dynamic_split_au",
                        "reason": "budget exhausted",
                    }
                )
                continue
            if self.budget is not None and not self.budget.check_depth(depth):
                split_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "split_au",
                        "subject_id": subject_id,
                        "depth": depth,
                        "rule": "dynamic_split_au",
                        "reason": (
                            f"depth {depth} exceeds max_depth "
                            f"{self.budget.max_depth}"
                        ),
                    }
                )
                continue
            total_aus_and_splits = (
                len(self._emitted_root_au_set) + self._emitted_split_count
            )
            if (
                self.target_au_count is not None
                and total_aus_and_splits >= self.target_au_count
            ):
                split_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "split_au",
                        "subject_id": subject_id,
                        "depth": depth,
                        "rule": "dynamic_split_au",
                        "reason": "target_au_count reached",
                    }
                )
                continue

            source_work_item = str(fu.get("source_work_item") or "").strip()
            if source_work_item:
                split_sources.add(source_work_item)
            deps = self._resolve_followup_deps(fu, view)
            fu_inputs = dict(fu.get("inputs") or {})
            fu_inputs["depth"] = depth
            if source_work_item:
                fu_inputs.setdefault("source_work_item", source_work_item)
            self._depths[idem_key] = depth
            self._emitted_split_count += 1
            if idem_key not in self._emitted_stage3_set:
                self._emitted_stage3_set.add(idem_key)
                self._emitted_stage3_keys.append(idem_key)
            split_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="split_au",
                    stage=2,
                    subject=Subject(subject_type, subject_id),
                    idempotency_key=idem_key,
                    inputs=fu_inputs,
                    depends_on=deps,
                    priority=3,
                    created_by="dynamic",
                )
            )

        if split_intents:
            return self._decision(
                f"dynamic stage 3: split_au {len(split_intents)} follow-up(s)",
                intents=split_intents,
                rule="dynamic_split_au",
                trigger={
                    "stage": 2,
                    "split_count": len(split_intents),
                    "target_au_count": self.target_au_count,
                    "source_work_items": sorted(split_sources),
                },
                suppressed=split_suppressed,
            )
        if split_suppressed:
            self._pending_suppressed.extend(split_suppressed)

        if not view.is_stage_settled(3, self._emitted_stage3_keys):
            return self._decision(
                "waiting for stage 3 intents to settle",
                intents=(),
                done=False,
                rule="stage3_barrier",
                trigger={"stage": 3, "pending_count": len(self._emitted_stage3_keys)},
            )
        return None

    def _plan_stage4_fine(self, view: BlackboardView) -> PlannerDecision | None:
        known = self._known_keys(view)
        finding_files = list(view.artifacts_for_stage(3))

        eval_intents: list[Intent] = []
        for finding_path in finding_files:
            if finding_path not in self._stage4_finding_path_set:
                self._stage4_finding_path_set.add(finding_path)
                self._stage4_finding_paths.append(finding_path)
            fname = Path(finding_path).name
            key = f"stage4:{fname}"
            self._depths.setdefault(key, 0)
            if key not in self._emitted_stage4_eval_set:
                self._emitted_stage4_eval_set.add(key)
                self._emitted_stage4_eval_keys.append(key)
            if key in known:
                continue
            eval_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="evaluate",
                    stage=4,
                    subject=Subject("finding", fname),
                    idempotency_key=key,
                    inputs={"finding_path": finding_path, "depth": 0},
                    depends_on=(),
                    priority=4,
                    created_by="dynamic",
                )
            )
        if eval_intents:
            return self._decision(
                f"dynamic stage 4: evaluate {len(eval_intents)} finding(s)",
                intents=eval_intents,
                rule="stage4_evaluate",
                trigger={"stage": 4, "finding_count": len(eval_intents)},
            )

        # Rule (c): dynamic_stage4_variant (before stage4:dedupe barrier)
        variant_intents: list[Intent] = []
        variant_suppressed: list[dict[str, Any]] = []
        variant_sources: set[str] = set()
        for idx, fu in enumerate(view.followups):
            if not isinstance(fu, dict):
                continue
            fu_kind = str(fu.get("kind") or "").strip()
            if fu_kind not in {"variant", "evaluate_variant"}:
                continue
            fu_inputs = dict(fu.get("inputs") or {})
            finding_path = str(
                fu.get("finding_path") or fu_inputs.get("finding_path") or ""
            ).strip()
            variant_id = str(
                fu.get("variant_id")
                or fu_inputs.get("variant_id")
                or fu.get("subject_id")
                or fu.get("id")
                or (Path(finding_path).stem if finding_path else f"variant-{idx}")
            ).strip()
            variant_name = str(
                fu.get("variant_name")
                or fu.get("subject_id")
                or (Path(finding_path).name if finding_path else variant_id)
            ).strip()
            idem_key = str(
                fu.get("idempotency_key") or f"stage4:variant:{variant_id}"
            )
            if idem_key in self._processed_followups or idem_key in known:
                continue
            self._processed_followups.add(idem_key)

            depth = self._compute_followup_depth(fu)
            if self.budget is not None and self.budget.exhausted():
                variant_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": fu_kind,
                        "variant_id": variant_id,
                        "depth": depth,
                        "rule": "dynamic_stage4_variant",
                        "reason": "budget exhausted",
                    }
                )
                continue
            if self.budget is not None and not self.budget.check_depth(depth):
                variant_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": fu_kind,
                        "variant_id": variant_id,
                        "depth": depth,
                        "rule": "dynamic_stage4_variant",
                        "reason": (
                            f"depth {depth} exceeds max_depth "
                            f"{self.budget.max_depth}"
                        ),
                    }
                )
                continue

            source_work_item = str(fu.get("source_work_item") or "").strip()
            if source_work_item:
                variant_sources.add(source_work_item)
            deps = self._resolve_followup_deps(fu, view)
            inputs = dict(fu_inputs)
            if finding_path:
                inputs["finding_path"] = finding_path
                if finding_path not in self._stage4_finding_path_set:
                    self._stage4_finding_path_set.add(finding_path)
                    self._stage4_finding_paths.append(finding_path)
            inputs.setdefault("variant_id", variant_id)
            inputs["depth"] = depth
            inputs.setdefault("is_variant", True)
            if source_work_item:
                inputs.setdefault("source_work_item", source_work_item)

            self._depths[idem_key] = depth
            if idem_key not in self._emitted_stage4_eval_set:
                self._emitted_stage4_eval_set.add(idem_key)
                self._emitted_stage4_eval_keys.append(idem_key)
            variant_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="evaluate",
                    stage=4,
                    subject=Subject("finding", variant_name),
                    idempotency_key=idem_key,
                    inputs=inputs,
                    depends_on=deps,
                    priority=4,
                    created_by="dynamic",
                )
            )

        if variant_intents:
            return self._decision(
                f"dynamic stage 4: evaluate {len(variant_intents)} variant(s)",
                intents=variant_intents,
                rule="dynamic_stage4_variant",
                trigger={
                    "stage": 4,
                    "variant_count": len(variant_intents),
                    "source_work_items": sorted(variant_sources),
                },
                suppressed=variant_suppressed,
            )
        if variant_suppressed:
            self._pending_suppressed.extend(variant_suppressed)

        if not view.is_stage_settled(4, self._emitted_stage4_eval_keys):
            return self._decision(
                "waiting for stage 4 evaluations to settle",
                intents=(),
                done=False,
                rule="stage4_evaluate_barrier",
                trigger={
                    "stage": 4,
                    "eval_count": len(self._emitted_stage4_eval_keys),
                },
            )

        dedupe_key = "stage4:dedupe"
        if dedupe_key not in known:
            dedupe_deps = tuple(
                k for k in self._emitted_stage4_eval_keys if k in view.completed_keys
            )
            dedupe_intent = Intent(
                intent_id=self._next_intent_id(),
                run_id=self.run_id,
                kind="dedupe",
                stage=4,
                subject=Subject("run", "audit"),
                idempotency_key=dedupe_key,
                inputs={"finding_paths": list(self._stage4_finding_paths)},
                depends_on=dedupe_deps,
                priority=4,
                created_by="dynamic",
            )
            return self._decision(
                "dynamic stage 4: semantic dedupe",
                intents=(dedupe_intent,),
                rule="stage4_dedupe",
                trigger={
                    "stage": 4,
                    "evaluated_count": len(self._emitted_stage4_eval_keys),
                    "finding_path_count": len(self._stage4_finding_paths),
                },
            )

        if not view.is_stage_settled(4, (dedupe_key,)):
            return self._decision(
                "waiting for stage 4 dedupe to settle",
                intents=(),
                done=False,
                rule="stage4_dedupe_barrier",
                trigger={"stage": 4},
            )
        return None

    def _plan_stage5_fine(self, view: BlackboardView) -> PlannerDecision | None:
        known = self._known_keys(view)
        suppressed: list[dict[str, Any]] = []

        if not self._stage5_selection_computed:
            if "stage4:dedupe" in view.artifacts_by_key:
                vuln_files = list(view.artifacts_by_key["stage4:dedupe"])
            elif "stage4" in view.artifacts_by_key:
                vuln_files = list(view.artifacts_by_key["stage4"])
            else:
                vuln_files = list(view.artifacts_for_stage(4))

            if self._select_stage5 is not None:
                selected = list(self._select_stage5(vuln_files))
            else:
                selected = select_stage5_vulnerabilities(
                    vuln_files, full_analysis=self.full_analysis
                )
            selected_set = set(selected)
            for path in vuln_files:
                if path not in selected_set:
                    suppressed.append(
                        {
                            "vuln_path": path,
                            "vuln_id": _extract_vuln_id(path),
                            "reason": "filtered by stage5 selection policy",
                        }
                    )
            self._stage5_selected = selected
            self._stage5_selection_computed = True

        selected = self._stage5_selected or []
        repro_intents: list[Intent] = []
        stage5_deps: tuple[str, ...] = (
            ("stage4:dedupe",)
            if "stage4:dedupe" in view.completed_keys
            else (("stage4",) if "stage4" in view.completed_keys else ())
        )
        for vuln_path in selected:
            vuln_id = _extract_vuln_id(vuln_path)
            self._vuln_paths[vuln_id] = vuln_path
            key = f"stage5:{vuln_id}"
            self._depths.setdefault(key, 0)
            if key not in self._emitted_stage5_set:
                self._emitted_stage5_set.add(key)
                self._emitted_stage5_keys.append(key)
            if key in known:
                continue
            repro_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="reproduce",
                    stage=5,
                    subject=Subject("vulnerability", vuln_id),
                    idempotency_key=key,
                    inputs={"vuln_path": vuln_path, "depth": 0},
                    depends_on=stage5_deps,
                    priority=5,
                    created_by="dynamic",
                )
            )
        if repro_intents:
            return self._decision(
                f"dynamic stage 5: reproduce {len(repro_intents)} vulnerability(ies)",
                intents=repro_intents,
                rule="stage5_reproduce",
                trigger={"stage": 5, "selected_count": len(repro_intents)},
                suppressed=suppressed,
            )
        if suppressed:
            self._pending_suppressed.extend(suppressed)

        # Rule (d): dynamic_stage5_retest (before Stage 6 barrier)
        retest_decision = self._plan_stage5_retests(view, known)
        if retest_decision is not None:
            return retest_decision

        if not view.is_stage_settled(5, self._emitted_stage5_keys):
            return self._decision(
                "waiting for stage 5 reproductions to settle",
                intents=(),
                done=False,
                rule="stage5_barrier",
                trigger={
                    "stage": 5,
                    "item_count": len(self._emitted_stage5_keys),
                },
            )
        return None

    def _plan_stage5_retests(
        self, view: BlackboardView, known: frozenset[str]
    ) -> PlannerDecision | None:
        stage5_items = view.items_by_stage(5)
        items_by_vuln: dict[str, list[Any]] = {}
        for item in stage5_items:
            if item.kind in {"reproduce", "retest"}:
                items_by_vuln.setdefault(item.subject_id, []).append(item)

        retest_intents: list[Intent] = []
        retest_suppressed: list[dict[str, Any]] = []
        retest_parents: set[str] = set()

        def _vuln_attempts(vuln_id: str) -> tuple[int, int]:
            vuln_items = items_by_vuln.get(vuln_id, [])
            settled = view.completed_keys | view.failed_keys | view.dropped_keys
            total_attempts = sum(
                max(1, int(getattr(it, "attempts", 0) or 0))
                for it in vuln_items
                if it.work_item_id in settled
            )
            prior_retests = sum(1 for it in vuln_items if it.kind == "retest")
            return total_attempts, prior_retests

        # 1. Explicit retest follow-ups from workers.
        for idx, fu in enumerate(view.followups):
            if not isinstance(fu, dict):
                continue
            if str(fu.get("kind") or "").strip() != "retest":
                continue
            fu_inputs = dict(fu.get("inputs") or {})
            parent_key = str(
                fu.get("parent_key")
                or fu_inputs.get("parent_key")
                or fu.get("source_work_item")
                or ""
            ).strip()
            parent_item = view.items.get(parent_key) if parent_key else None
            vuln_path = str(
                fu.get("vuln_path") or fu_inputs.get("vuln_path") or ""
            ).strip()
            vuln_id = str(
                fu.get("vuln_id")
                or fu_inputs.get("vuln_id")
                or fu.get("subject_id")
                or fu.get("id")
                or (parent_item.subject_id if parent_item is not None else "")
                or (_extract_vuln_id(vuln_path) if vuln_path else f"vuln-{idx}")
            ).strip()
            if not vuln_path:
                vuln_path = self._vuln_paths.get(vuln_id, "")
            total_attempts, prior_retests = _vuln_attempts(vuln_id)
            raw_attempt = fu.get("attempt", fu_inputs.get("attempt"))
            try:
                attempt = (
                    int(raw_attempt)
                    if raw_attempt is not None
                    else prior_retests + 1
                )
            except (TypeError, ValueError):
                attempt = prior_retests + 1
            idem_key = str(
                fu.get("idempotency_key") or f"stage5:{vuln_id}:retest:{attempt}"
            )
            if (
                idem_key in self._processed_retests
                or idem_key in self._processed_followups
                or idem_key in known
            ):
                continue
            self._processed_followups.add(idem_key)
            self._processed_retests.add(idem_key)
            if parent_key:
                self._checked_retest_parents.add(parent_key)

            depth = self._compute_followup_depth(
                {**fu, "source_work_item": parent_key}
            )
            if total_attempts >= self.max_retest_attempts:
                retest_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "retest",
                        "vuln_id": vuln_id,
                        "attempt": attempt,
                        "depth": depth,
                        "rule": "dynamic_stage5_retest",
                        "reason": (
                            f"max_retest_attempts ({self.max_retest_attempts}) reached"
                        ),
                    }
                )
                continue
            if self.budget is not None and self.budget.exhausted():
                retest_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "retest",
                        "vuln_id": vuln_id,
                        "attempt": attempt,
                        "depth": depth,
                        "rule": "dynamic_stage5_retest",
                        "reason": "budget exhausted",
                    }
                )
                continue
            if self.budget is not None and not self.budget.check_depth(depth):
                retest_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "retest",
                        "vuln_id": vuln_id,
                        "attempt": attempt,
                        "depth": depth,
                        "rule": "dynamic_stage5_retest",
                        "reason": (
                            f"depth {depth} exceeds max_depth "
                            f"{self.budget.max_depth}"
                        ),
                    }
                )
                continue

            strategy = str(
                fu.get("strategy")
                or fu_inputs.get("strategy")
                or _RETEST_STRATEGIES[(attempt - 1) % len(_RETEST_STRATEGIES)]
            )
            if parent_key:
                retest_parents.add(parent_key)
            self._depths[idem_key] = depth
            if idem_key not in self._emitted_stage5_set:
                self._emitted_stage5_set.add(idem_key)
                self._emitted_stage5_keys.append(idem_key)
            retest_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="retest",
                    stage=5,
                    subject=Subject("vulnerability", vuln_id),
                    idempotency_key=idem_key,
                    inputs={
                        "vuln_path": vuln_path,
                        "strategy": strategy,
                        "attempt": attempt,
                        "parent_key": parent_key,
                        "depth": depth,
                    },
                    depends_on=(),
                    priority=5,
                    created_by="dynamic",
                )
            )

        # 2. Failed or dropped Stage 5 reproduce/retest items.
        ordered_keys = list(self._emitted_stage5_keys)
        for item in stage5_items:
            if item.work_item_id not in self._emitted_stage5_set:
                ordered_keys.append(item.work_item_id)

        for key in ordered_keys:
            if key not in view.failed_keys and key not in view.dropped_keys:
                continue
            if key in self._checked_retest_parents:
                continue
            item = view.items.get(key)
            if item is None or item.kind not in {"reproduce", "retest"}:
                continue
            vuln_id = item.subject_id
            vuln_items = items_by_vuln.get(vuln_id, [])
            if any(
                it.work_item_id in view.completed_keys
                or it.work_item_id in view.running_keys
                for it in vuln_items
            ):
                continue

            total_attempts, prior_retests = _vuln_attempts(vuln_id)
            attempt = prior_retests + 1
            idem_key = f"stage5:{vuln_id}:retest:{attempt}"
            self._checked_retest_parents.add(key)
            if idem_key in self._processed_retests or idem_key in known:
                continue
            self._processed_retests.add(idem_key)

            depth = self._depths.get(key, 0) + 1
            if total_attempts >= self.max_retest_attempts:
                retest_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "retest",
                        "vuln_id": vuln_id,
                        "attempt": attempt,
                        "depth": depth,
                        "parent_key": key,
                        "rule": "dynamic_stage5_retest",
                        "reason": (
                            f"max_retest_attempts ({self.max_retest_attempts}) reached"
                        ),
                    }
                )
                continue
            if self.budget is not None and self.budget.exhausted():
                retest_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "retest",
                        "vuln_id": vuln_id,
                        "attempt": attempt,
                        "depth": depth,
                        "parent_key": key,
                        "rule": "dynamic_stage5_retest",
                        "reason": "budget exhausted",
                    }
                )
                continue
            if self.budget is not None and not self.budget.check_depth(depth):
                retest_suppressed.append(
                    {
                        "idempotency_key": idem_key,
                        "kind": "retest",
                        "vuln_id": vuln_id,
                        "attempt": attempt,
                        "depth": depth,
                        "parent_key": key,
                        "rule": "dynamic_stage5_retest",
                        "reason": (
                            f"depth {depth} exceeds max_depth "
                            f"{self.budget.max_depth}"
                        ),
                    }
                )
                continue

            vuln_path = self._vuln_paths.get(vuln_id, "")
            strategy = _RETEST_STRATEGIES[(attempt - 1) % len(_RETEST_STRATEGIES)]
            retest_parents.add(key)
            self._depths[idem_key] = depth
            if idem_key not in self._emitted_stage5_set:
                self._emitted_stage5_set.add(idem_key)
                self._emitted_stage5_keys.append(idem_key)
            retest_intents.append(
                Intent(
                    intent_id=self._next_intent_id(),
                    run_id=self.run_id,
                    kind="retest",
                    stage=5,
                    subject=Subject("vulnerability", vuln_id),
                    idempotency_key=idem_key,
                    inputs={
                        "vuln_path": vuln_path,
                        "strategy": strategy,
                        "attempt": attempt,
                        "parent_key": key,
                        "depth": depth,
                    },
                    depends_on=(),
                    priority=5,
                    created_by="dynamic",
                )
            )

        if retest_intents:
            return self._decision(
                f"dynamic stage 5: retest {len(retest_intents)} vulnerability(ies)",
                intents=retest_intents,
                rule="dynamic_stage5_retest",
                trigger={
                    "stage": 5,
                    "retest_count": len(retest_intents),
                    "parent_keys": sorted(retest_parents),
                },
                suppressed=retest_suppressed,
            )
        if retest_suppressed:
            self._pending_suppressed.extend(retest_suppressed)
        return None


def resolve_planner_mode(env: Mapping[str, str] | None = None) -> str:
    values = os.environ if env is None else env
    mode = str(values.get("CODE_AUDITOR_PLANNER", "legacy")).strip().lower()
    if mode in {"legacy", "static", "fine", "dynamic"}:
        return mode
    logger.warning(
        "Unknown CODE_AUDITOR_PLANNER=%r; falling back to the legacy pipeline.",
        mode,
    )
    return "legacy"


def resolve_fine_stages(raw: str | None = None) -> frozenset[int]:
    value = os.environ.get("CODE_AUDITOR_PLANNER_STAGES") if raw is None else raw
    if value is None or not str(value).strip():
        return frozenset({3, 4, 5})
    text = str(value).strip().lower()
    if text in {"none", "off", "0"}:
        return frozenset()
    stages: set[int] = set()
    for token in text.split(","):
        part = token.strip()
        if not part:
            continue
        if part.startswith("stage"):
            part = part[5:]
        try:
            stage = int(part)
        except ValueError:
            continue
        if stage in {3, 4, 5}:
            stages.add(stage)
    return frozenset(stages) if stages else frozenset({3, 4, 5})
