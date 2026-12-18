"""Shared run blackboard and optional SQLite journal.

The blackboard is the only place where workers publish results. The planner
reads an immutable view of it; it never reads artifacts or the repository.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Protocol

from ..checkpoint import CheckpointManager
from ..config import AuditConfig, AnalysisUnit
from ..logger import get_logger
from ..stage_state import StageStateStore
from .intent import Intent
from .work_item import WorkItem, WorkItemStatus, WorkerReport

logger = get_logger("planner.blackboard")


class PlannerJournalSink(Protocol):
    def record_planner_intent(self, run_id: int, record: dict[str, Any]) -> None: ...

    def record_planner_decision(self, run_id: int, record: dict[str, Any]) -> None: ...

    def record_work_item(self, run_id: int, record: dict[str, Any]) -> None: ...


@dataclass
class RunContext:
    """Typed artifact handoff between stage workers (the run blackboard)."""

    config: AuditConfig
    checkpoint: CheckpointManager
    stage_state: StageStateStore
    reporter: Any = None
    ops: Any = None
    stage1_out: Any = None
    auditing_focus_path: str = ""
    vuln_criteria_path: str = ""
    analysis_units: list[AnalysisUnit] = field(default_factory=list)
    bug_files: list[str] = field(default_factory=list)
    vuln_files: list[str] = field(default_factory=list)
    stage5_vuln_files: list[str] = field(default_factory=list)
    stage5_reports: list[str] = field(default_factory=list)
    disclosure_reports: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class BlackboardView:
    completed_keys: frozenset[str] = frozenset()
    dropped_keys: frozenset[str] = frozenset()
    failed_keys: frozenset[str] = frozenset()
    blocked_keys: frozenset[str] = frozenset()
    completed_intents: frozenset[str] = frozenset()
    running_keys: frozenset[str] = frozenset()
    items: Mapping[str, WorkItem] = field(
        default_factory=lambda: MappingProxyType({})
    )
    artifacts_by_key: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    observations: tuple[dict[str, Any], ...] = ()
    followups: tuple[dict[str, Any], ...] = ()

    def items_by_stage(self, stage: int) -> tuple[WorkItem, ...]:
        return tuple(item for item in self.items.values() if item.stage == stage)

    def is_stage_settled(self, stage: int, expected_keys: Iterable[str]) -> bool:
        settled = self.completed_keys | self.failed_keys | self.dropped_keys
        for key in expected_keys:
            if key in self.running_keys:
                return False
            if key not in settled:
                return False
        return True

    def artifacts_for_stage(self, stage: int) -> tuple[str, ...]:
        seen: set[str] = set()
        result: list[str] = []
        prefix = f"stage{stage}:"
        exact = f"stage{stage}"
        for item in self.items.values():
            if item.stage != stage:
                continue
            artifacts = self.artifacts_by_key.get(
                item.work_item_id, tuple(item.artifacts)
            )
            for artifact in artifacts:
                if artifact not in seen:
                    seen.add(artifact)
                    result.append(artifact)
        for key, artifacts in self.artifacts_by_key.items():
            if key in self.items:
                continue
            if key == exact or key.startswith(prefix):
                for artifact in artifacts:
                    if artifact not in seen:
                        seen.add(artifact)
                        result.append(artifact)
        return tuple(result)


class PlannerJournal:
    """Best-effort journal; history bookkeeping never fails an audit."""

    def __init__(self, store: PlannerJournalSink | None, run_id: int | None) -> None:
        self.store = store
        self.run_id = int(run_id) if run_id else None

    @property
    def enabled(self) -> bool:
        return self.store is not None and bool(self.run_id)

    def record_intent(self, intent: Intent) -> None:
        store = self.store
        if store is None or not self.run_id:
            return
        record = {
            "intent_id": intent.intent_id,
            "kind": intent.kind,
            "stage": intent.stage,
            "subject_type": intent.subject.type,
            "subject_id": intent.subject.id,
            "idempotency_key": intent.idempotency_key,
            "payload": intent.payload(),
            "created_by": intent.created_by,
        }
        self._safe("intent", store.record_planner_intent, record)

    def record_decision(self, decision: Any) -> None:
        store = self.store
        if store is None or not self.run_id:
            return
        record: dict[str, Any] = {
            "decision_id": decision.decision_id,
            "intent_ids": [intent.intent_id for intent in decision.intents],
            "reason": decision.reason,
        }
        rule = getattr(decision, "rule", "")
        if rule:
            record["rule"] = rule
        trigger = getattr(decision, "trigger", None)
        if trigger is not None:
            record["trigger"] = trigger
        suppressed = getattr(decision, "suppressed", ())
        if suppressed:
            record["suppressed"] = list(suppressed)
        budget_snapshot = getattr(decision, "budget_snapshot", None)
        if budget_snapshot is not None:
            record["budget_snapshot"] = budget_snapshot
            record["budget"] = budget_snapshot
        self._safe("decision", store.record_planner_decision, record)

    def record_work_item(self, item: WorkItem) -> None:
        store = self.store
        if store is None or not self.run_id:
            return
        record = {
            "work_item_id": item.work_item_id,
            "intent_id": item.intent_id,
            "kind": item.kind,
            "stage": item.stage,
            "subject_type": item.subject_type,
            "subject_id": item.subject_id,
            "status": item.status.value,
            "detail": item.detail,
            "artifacts": list(item.artifacts),
            "error": item.error,
            "attempts": item.attempts,
            "max_attempts": item.max_attempts,
            "depends_on": list(item.depends_on),
            "assigned_intent_id": item.assigned_intent_id,
            "last_report": item.last_report,
            "created_at": item.created_at,
            "updated_at": item.updated_at,
        }
        self._safe("work item", store.record_work_item, record)

    def record_observation(self, record: dict[str, Any]) -> None:
        if not self.enabled:
            return
        writer = getattr(self.store, "record_observation", None)
        if callable(writer):
            self._safe("observation", writer, record)

    def record_intent_metrics(self, record: dict[str, Any]) -> None:
        if not self.enabled:
            return
        writer = getattr(self.store, "record_intent_metrics", None)
        if callable(writer):
            self._safe("intent metrics", writer, record)

    def record_work_edge(
        self,
        src_id: str,
        dst_id: str,
        relation: str = "depends_on",
        *,
        src_type: str = "work_item",
        dst_type: str = "work_item",
    ) -> None:
        if not self.enabled:
            return
        writer = getattr(self.store, "record_work_edge", None)
        if not callable(writer):
            return
        try:
            writer(self.run_id, src_type, src_id, dst_type, dst_id, relation)
        except TypeError:
            record = {
                "src_type": src_type,
                "src_id": src_id,
                "dst_type": dst_type,
                "dst_id": dst_id,
                "relation": relation,
            }
            self._safe("work edge", writer, record)
        except Exception as exc:  # pragma: no cover - journal is best effort
            logger.warning("Could not write planner work edge to history: %s", exc)

    def _safe(self, label: str, writer: Any, record: dict[str, Any]) -> None:
        try:
            writer(self.run_id, record)
        except Exception as exc:  # pragma: no cover - journal is best effort
            logger.warning("Could not write planner %s to history: %s", label, exc)


class RunBlackboard:
    def __init__(
        self, context: RunContext, journal: PlannerJournal | None = None
    ) -> None:
        self.context = context
        self.journal = journal or PlannerJournal(None, None)
        self._items: dict[str, WorkItem] = {}
        self._completed: set[str] = set()
        self._completed_intents: set[str] = set()
        self._running: set[str] = set()
        self._dropped: set[str] = set()
        self._failed: set[str] = set()
        self._blocked: set[str] = set()
        self._artifacts_by_key: dict[str, tuple[str, ...]] = {}
        self._facts: list[dict[str, Any]] = []
        self._observations: list[dict[str, Any]] = []
        self._followups: list[dict[str, Any]] = []

    def seed_completed_keys(
        self,
        keys: Iterable[str],
        *,
        artifacts_by_key: Mapping[str, Iterable[str]] | None = None,
    ) -> None:
        for key in keys:
            if not key:
                continue
            self._completed.add(key)
            self._completed_intents.add(key)
        if artifacts_by_key:
            for key, artifacts in artifacts_by_key.items():
                if key:
                    self._artifacts_by_key[key] = tuple(artifacts)

    def view(self) -> BlackboardView:
        return BlackboardView(
            completed_keys=frozenset(self._completed),
            dropped_keys=frozenset(self._dropped),
            failed_keys=frozenset(self._failed),
            blocked_keys=frozenset(self._blocked),
            completed_intents=frozenset(self._completed_intents),
            running_keys=frozenset(self._running),
            items=MappingProxyType(dict(self._items)),
            artifacts_by_key=MappingProxyType(dict(self._artifacts_by_key)),
            observations=tuple(self._observations),
            followups=tuple(self._followups),
        )

    def start(self, intent: Intent) -> WorkItem:
        existing = self._items.get(intent.idempotency_key)
        if existing is not None:
            can_retry = (
                existing.status == WorkItemStatus.FAILED
                and bool(intent.constraints.get("retryable"))
                and existing.attempts < existing.max_attempts
            )
            if not can_retry:
                raise RuntimeError(
                    f"Work item {intent.idempotency_key} was already dispatched"
                )
            existing.intent_id = intent.intent_id
            existing.assigned_intent_id = intent.intent_id
            self.journal.record_intent(intent)
            existing.transition(WorkItemStatus.RUNNING, detail="retried")
            self._failed.discard(existing.work_item_id)
            self._running.add(existing.work_item_id)
            self.journal.record_work_item(existing)
            return existing
        item = WorkItem.from_intent(intent)
        self.journal.record_intent(intent)
        item.transition(WorkItemStatus.RUNNING, detail="dispatched")
        self._items[item.work_item_id] = item
        self._running.add(item.work_item_id)
        for dep in intent.depends_on:
            self.journal.record_work_edge(dep, item.work_item_id, "depends_on")
        self.journal.record_work_item(item)
        return item

    def _record_report_signals(self, item: WorkItem, report: WorkerReport) -> None:
        from code_auditor.observations import ObservationRecord

        facts = tuple(getattr(report, "facts", ()) or ())
        observations = tuple(getattr(report, "observations", ()) or ())
        followups = tuple(getattr(report, "followups", ()) or ())
        for fact in facts:
            if isinstance(fact, dict):
                self._facts.append(dict(fact))
        run_id = self.journal.run_id or 0
        for obs in observations:
            if not isinstance(obs, dict):
                continue
            try:
                normalized = ObservationRecord.from_raw(
                    run_id,
                    obs,
                    source_work_item=item.work_item_id,
                )
            except ValueError:
                continue
            obs_copy = dict(obs)
            obs_copy["kind"] = normalized.kind
            obs_copy["file_path"] = normalized.file_path
            if normalized.function_name is not None:
                obs_copy["function_name"] = normalized.function_name
            if normalized.lines is not None:
                obs_copy["lines"] = normalized.lines
            obs_copy["conclusion"] = normalized.conclusion
            obs_copy["evidence"] = list(normalized.evidence)
            obs_copy["observation_id"] = normalized.observation_id
            obs_copy["source_work_item"] = normalized.source_work_item
            self._observations.append(obs_copy)
            obs_record: dict[str, Any] = {
                "observation_id": normalized.observation_id,
                "intent_id": str(obs_copy.get("intent_id") or item.intent_id),
                "subject_type": str(
                    obs_copy.get("subject_type") or item.subject_type
                ),
                "subject_id": str(obs_copy.get("subject_id") or item.subject_id),
                "kind": normalized.kind,
                "file_path": normalized.file_path,
                "function_name": normalized.function_name,
                "lines": normalized.lines,
                "conclusion": normalized.conclusion,
                "evidence": list(normalized.evidence),
                "source_work_item": normalized.source_work_item,
                "payload": obs_copy,
            }
            self.journal.record_observation(obs_record)
        for fu in followups:
            if isinstance(fu, dict):
                fu_copy = dict(fu)
                fu_copy.setdefault("source_work_item", item.work_item_id)
                self._followups.append(fu_copy)

    def complete(self, item: WorkItem, report: WorkerReport) -> None:
        artifacts = tuple(getattr(report, "artifacts", ()) or ())
        facts = tuple(getattr(report, "facts", ()) or ())
        observations = tuple(getattr(report, "observations", ()) or ())
        followups = tuple(getattr(report, "followups", ()) or ())
        detail = getattr(report, "detail", "") or ""
        status = getattr(report, "status", "ready")

        item.transition(
            WorkItemStatus.DONE,
            detail=detail,
            artifacts=list(artifacts),
        )
        item.last_report = {
            "status": status,
            "detail": detail,
            "artifacts": list(artifacts),
            "facts_count": len(facts),
            "observations_count": len(observations),
            "followups_count": len(followups),
        }
        self._running.discard(item.work_item_id)
        self._completed.add(item.work_item_id)
        self._completed_intents.add(item.intent_id)
        self._artifacts_by_key[item.work_item_id] = artifacts
        self._record_report_signals(item, report)
        self.journal.record_work_item(item)

    def drop(
        self,
        intent: Intent,
        reason: str,
        *,
        report: WorkerReport | None = None,
    ) -> None:
        key = intent.idempotency_key
        existing = self._items.get(key)
        if key in self._completed or key in self._failed:
            return
        if existing is not None and existing.status in (
            WorkItemStatus.DONE,
            WorkItemStatus.FAILED,
        ):
            return
        if existing is not None and existing.status == WorkItemStatus.RUNNING:
            existing.transition(WorkItemStatus.DROPPED, detail=reason)
            self._running.discard(key)
            self._dropped.add(key)
            if report is not None:
                self._record_report_signals(existing, report)
            self.journal.record_work_item(existing)
            return
        self.journal.record_intent(intent)
        item = WorkItem.from_intent(intent)
        item.transition(WorkItemStatus.DROPPED, detail=reason)
        self._items[item.work_item_id] = item
        self._running.discard(item.work_item_id)
        self._dropped.add(item.work_item_id)
        if report is not None:
            self._record_report_signals(item, report)
        self.journal.record_work_item(item)

    def block(self, intent: Intent | WorkItem, reason: str) -> WorkItem:
        if isinstance(intent, WorkItem):
            item = intent
        else:
            existing = self._items.get(intent.idempotency_key)
            if existing is not None:
                item = existing
            else:
                self.journal.record_intent(intent)
                item = WorkItem.from_intent(intent)
                self._items[item.work_item_id] = item
        if item.status in (WorkItemStatus.PENDING, WorkItemStatus.RUNNING):
            item.transition(WorkItemStatus.BLOCKED, detail=reason)
        self._running.discard(item.work_item_id)
        self._blocked.add(item.work_item_id)
        self.journal.record_work_item(item)
        return item

    def skip(self, item: WorkItem, reason: str) -> None:
        self._running.discard(item.work_item_id)
        item.transition(WorkItemStatus.SKIPPED, detail=reason)
        self._dropped.add(item.work_item_id)
        self.journal.record_work_item(item)

    def fail(self, item: WorkItem, error: BaseException) -> None:
        self._running.discard(item.work_item_id)
        item.transition(
            WorkItemStatus.FAILED, detail=type(error).__name__, error=str(error)[:2000]
        )
        self._failed.add(item.work_item_id)
        self.journal.record_work_item(item)

    def work_items(self) -> tuple[WorkItem, ...]:
        return tuple(self._items.values())
