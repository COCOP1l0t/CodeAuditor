"""Deterministic replay and structural comparison for planner decisions."""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .intent import INTENT_STAGE, Intent, Subject
from .planner import PlannerDecision

_VOLATILE_RECORD_FIELDS: frozenset[str] = frozenset(
    {"id", "run_id", "created_at", "updated_at"}
)
_VOLATILE_BUDGET_FIELDS: frozenset[str] = frozenset(
    {
        "elapsed_seconds",
        "wall_seconds_elapsed",
        "started_at",
        "created_at",
        "updated_at",
    }
)


@dataclass(frozen=True)
class ReplayStep:
    """One recorded planner decision mapped to its emitted intents and work items."""

    decision_id: str
    rule: str
    reason: str
    intent_ids: tuple[str, ...]
    work_item_ids: tuple[str, ...]
    suppressed: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class ReplayResult:
    """Deterministic summary of replaying a run's planner decision log."""

    run_id: int | None
    steps: tuple[ReplayStep, ...]
    work_item_order: tuple[str, ...]
    intent_order: tuple[str, ...]


def _parse_json_if_str(value: Any, default: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return default
    return value


def _parse_str_tuple(value: Any) -> tuple[str, ...]:
    parsed = _parse_json_if_str(value, ())
    if isinstance(parsed, (list, tuple)):
        return tuple(str(item) for item in parsed if item is not None and str(item))
    return ()


def _parse_suppressed(value: Any) -> tuple[dict[str, Any], ...]:
    parsed = _parse_json_if_str(value, ())
    if not isinstance(parsed, (list, tuple)):
        return ()
    return tuple(copy.deepcopy(dict(item)) for item in parsed if isinstance(item, Mapping))


def _parse_mapping(value: Any) -> dict[str, Any]:
    parsed = _parse_json_if_str(value, {})
    if isinstance(parsed, Mapping):
        return copy.deepcopy(dict(parsed))
    return {}


def _extract_work_item_id(intent_record: Mapping[str, Any]) -> str:
    key = intent_record.get("idempotency_key") or intent_record.get("work_item_id") or ""
    return str(key).strip()


def _reconstruct_intent(
    record: Mapping[str, Any],
    *,
    run_id: int | None = None,
) -> Intent:
    intent_id = str(record.get("intent_id") or "").strip()
    kind = str(record.get("kind") or "").strip()
    if not kind:
        raise ValueError(f"Intent record {intent_id!r} is missing 'kind'")
    raw_stage = record.get("stage")
    if raw_stage is not None:
        stage = int(raw_stage)
    elif kind in INTENT_STAGE:
        stage = INTENT_STAGE[kind]
    else:
        raise ValueError(f"Unknown intent kind {kind!r} in intent record {intent_id!r}")

    raw_run_id = record.get("run_id")
    resolved_run_id = (
        int(run_id)
        if run_id is not None
        else int(raw_run_id)
        if raw_run_id is not None
        else 0
    )

    raw_subject = record.get("subject")
    if isinstance(raw_subject, Subject):
        subject = raw_subject
    elif isinstance(raw_subject, Mapping):
        subject = Subject(
            str(raw_subject.get("type") or "run"),
            str(raw_subject.get("id") or "audit"),
        )
    else:
        subject = Subject(
            str(record.get("subject_type") or "run"),
            str(record.get("subject_id") or "audit"),
        )

    idempotency_key = _extract_work_item_id(record) or intent_id
    payload = _parse_mapping(record.get("payload"))

    raw_inputs = payload.get("inputs", record.get("inputs"))
    inputs = copy.deepcopy(dict(raw_inputs)) if isinstance(raw_inputs, Mapping) else {}

    raw_constraints = payload.get("constraints", record.get("constraints"))
    constraints = (
        copy.deepcopy(dict(raw_constraints))
        if isinstance(raw_constraints, Mapping)
        else {}
    )

    raw_depends = payload.get("depends_on", record.get("depends_on"))
    depends_on = _parse_str_tuple(raw_depends)

    raw_priority = payload.get("priority", record.get("priority", 0))
    try:
        priority = int(raw_priority) if raw_priority is not None else 0
    except (TypeError, ValueError):
        priority = 0

    created_by = str(record.get("created_by") or "replay")
    raw_created_at = record.get("created_at")
    kwargs: dict[str, Any] = {
        "intent_id": intent_id,
        "run_id": resolved_run_id,
        "kind": kind,
        "stage": stage,
        "subject": subject,
        "idempotency_key": idempotency_key,
        "inputs": inputs,
        "constraints": constraints,
        "depends_on": depends_on,
        "priority": priority,
        "created_by": created_by,
    }
    if isinstance(raw_created_at, str) and raw_created_at:
        kwargs["created_at"] = raw_created_at
    return Intent(**kwargs)


def replay_from_records(
    decisions: Sequence[Mapping[str, Any]],
    intents: Sequence[Mapping[str, Any]],
    *,
    run_id: int | None = None,
) -> ReplayResult:
    """Deterministically replay recorded planner decisions and intents."""
    intent_map: dict[str, dict[str, Any]] = {}
    for rec in intents:
        if not isinstance(rec, Mapping):
            continue
        intent_id = str(rec.get("intent_id") or "").strip()
        if not intent_id:
            continue
        intent_map[intent_id] = {
            "intent_id": intent_id,
            "work_item_id": _extract_work_item_id(rec),
            "payload": _parse_mapping(rec.get("payload")),
            "record": rec,
        }

    steps: list[ReplayStep] = []
    work_item_order: list[str] = []
    seen_work_items: set[str] = set()
    intent_order: list[str] = []
    seen_intents: set[str] = set()

    for idx, dec in enumerate(decisions):
        if not isinstance(dec, Mapping):
            continue
        decision_id = str(dec.get("decision_id") or f"decision-{idx:04d}")
        rule = str(dec.get("rule") or "")
        reason = str(dec.get("reason") or "")
        intent_ids = _parse_str_tuple(dec.get("intent_ids"))
        suppressed = _parse_suppressed(dec.get("suppressed"))

        if not intent_ids:
            steps.append(
                ReplayStep(
                    decision_id=decision_id,
                    rule=rule,
                    reason=reason,
                    intent_ids=(),
                    work_item_ids=(),
                    suppressed=suppressed,
                )
            )
            continue

        step_work_items: list[str] = []
        for intent_id in intent_ids:
            if intent_id not in seen_intents:
                seen_intents.add(intent_id)
                intent_order.append(intent_id)
            mapped = intent_map.get(intent_id)
            work_item_id = mapped["work_item_id"] if mapped is not None else ""
            if work_item_id:
                step_work_items.append(work_item_id)
                if work_item_id not in seen_work_items:
                    seen_work_items.add(work_item_id)
                    work_item_order.append(work_item_id)

        steps.append(
            ReplayStep(
                decision_id=decision_id,
                rule=rule,
                reason=reason,
                intent_ids=intent_ids,
                work_item_ids=tuple(step_work_items),
                suppressed=suppressed,
            )
        )

    return ReplayResult(
        run_id=run_id,
        steps=tuple(steps),
        work_item_order=tuple(work_item_order),
        intent_order=tuple(intent_order),
    )


def replay_from_store(store: Any, run_id: int) -> ReplayResult:
    """Load decisions and intents for ``run_id`` from ``store`` and replay them."""
    decisions = store.list_planner_decisions(run_id)
    intents = store.list_planner_intents(run_id)
    return replay_from_records(decisions, intents, run_id=run_id)


def _strip_volatile_budget(value: Any) -> dict[str, Any]:
    parsed = _parse_mapping(value)
    return {
        k: copy.deepcopy(v)
        for k, v in parsed.items()
        if k not in _VOLATILE_BUDGET_FIELDS
    }


def normalize_decisions_for_determinism(
    decisions: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Strip volatile timestamps/ids from planner decision records for comparison."""
    normalized: list[dict[str, Any]] = []
    for dec in decisions:
        if not isinstance(dec, Mapping):
            continue
        item: dict[str, Any] = {}
        for key, value in dec.items():
            if key in _VOLATILE_RECORD_FIELDS:
                continue
            if key in {"budget", "budget_snapshot"}:
                item[key] = _strip_volatile_budget(value)
            elif key == "intent_ids":
                item[key] = list(_parse_str_tuple(value))
            elif key == "suppressed":
                item[key] = list(_parse_suppressed(value))
            elif key == "trigger":
                parsed_trigger = _parse_json_if_str(value, value)
                item[key] = copy.deepcopy(parsed_trigger)
            else:
                item[key] = copy.deepcopy(value)
        normalized.append(item)
    return normalized


def normalize_work_items_for_determinism(
    items: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Strip volatile timestamps/ids from work item records for comparison."""
    normalized: list[dict[str, Any]] = []
    for record in items:
        if not isinstance(record, Mapping):
            continue
        item: dict[str, Any] = {}
        for key, value in record.items():
            if key in _VOLATILE_RECORD_FIELDS:
                continue
            if key in {"artifacts", "depends_on"}:
                parsed = _parse_json_if_str(value, [])
                item[key] = copy.deepcopy(list(parsed)) if isinstance(parsed, (list, tuple)) else []
            elif key == "last_report":
                parsed_report = _parse_json_if_str(value, value)
                item[key] = copy.deepcopy(parsed_report)
            else:
                item[key] = copy.deepcopy(value)
        normalized.append(item)
    return normalized


class ReplayPlanner:
    """Planner implementation that replays recorded PlannerDecisions in order."""

    def __init__(
        self,
        decisions: Sequence[PlannerDecision],
        *,
        run_id: int | None = None,
    ) -> None:
        self._decisions: tuple[PlannerDecision, ...] = tuple(
            dec for dec in decisions if dec.intents or dec.done
        )
        self.run_id = run_id
        self._index = 0
        self._wait_seq = 0

    @property
    def decisions(self) -> tuple[PlannerDecision, ...]:
        return self._decisions

    @property
    def remaining(self) -> int:
        return max(0, len(self._decisions) - self._index)

    @property
    def done(self) -> bool:
        return self._index >= len(self._decisions)

    @classmethod
    def from_records(
        cls,
        decisions: Sequence[Mapping[str, Any]],
        intents: Sequence[Mapping[str, Any]],
        *,
        run_id: int | None = None,
    ) -> ReplayPlanner:
        intent_by_id: dict[str, Intent] = {}
        for rec in intents:
            if not isinstance(rec, Mapping):
                continue
            intent_id = str(rec.get("intent_id") or "").strip()
            if not intent_id:
                continue
            intent_by_id[intent_id] = _reconstruct_intent(rec, run_id=run_id)

        reconstructed: list[PlannerDecision] = []
        for idx, dec in enumerate(decisions):
            if not isinstance(dec, Mapping):
                continue
            intent_ids = _parse_str_tuple(dec.get("intent_ids"))
            decision_id = str(dec.get("decision_id") or f"replay-decision-{idx:04d}")
            reason = str(dec.get("reason") or "")
            rule = str(dec.get("rule") or "")
            is_terminal = bool(dec.get("done", False)) or rule == "budget_stop"
            if not intent_ids:
                if not is_terminal:
                    continue
                resolved_intents: tuple[Intent, ...] = ()
            else:
                missing = [iid for iid in intent_ids if iid not in intent_by_id]
                if missing:
                    raise ValueError(
                        f"Replay decision {decision_id!r} references missing "
                        f"intent_id(s): {', '.join(missing)}"
                    )
                resolved_intents = tuple(intent_by_id[iid] for iid in intent_ids)
            raw_trigger = _parse_json_if_str(dec.get("trigger"), None)
            trigger = (
                copy.deepcopy(dict(raw_trigger))
                if isinstance(raw_trigger, Mapping)
                else None
            )
            suppressed = _parse_suppressed(dec.get("suppressed"))
            raw_budget = dec.get("budget")
            if raw_budget is None:
                raw_budget = dec.get("budget_snapshot")
            parsed_budget = _parse_mapping(raw_budget)
            budget_snapshot = parsed_budget or None

            reconstructed.append(
                PlannerDecision(
                    decision_id=decision_id,
                    reason=reason,
                    intents=resolved_intents,
                    done=is_terminal,
                    rule=rule,
                    trigger=trigger,
                    suppressed=suppressed,
                    budget_snapshot=budget_snapshot,
                )
            )
        return cls(reconstructed, run_id=run_id)

    @classmethod
    def from_store(cls, store: Any, run_id: int) -> ReplayPlanner:
        decisions = store.list_planner_decisions(run_id)
        intents = store.list_planner_intents(run_id)
        return cls.from_records(decisions, intents, run_id=run_id)

    def next(self, view: Any) -> PlannerDecision | None:
        if self._index >= len(self._decisions):
            return PlannerDecision(
                decision_id="replay-complete",
                reason="replay complete",
                intents=(),
                done=True,
                rule="replay_complete",
            )
        running_keys: frozenset[str] = (
            getattr(view, "running_keys", frozenset()) if view is not None else frozenset()
        )
        if running_keys:
            self._wait_seq += 1
            return PlannerDecision(
                decision_id=f"replay-wait-{self._wait_seq:04d}",
                reason="waiting for in-flight intents to settle before next replay decision",
                intents=(),
                done=False,
                rule="replay_wait",
            )
        decision = self._decisions[self._index]
        self._index += 1
        return decision
