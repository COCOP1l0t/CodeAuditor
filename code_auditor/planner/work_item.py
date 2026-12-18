"""Work items, worker reports, and observations exchanged through the blackboard."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .intent import Intent

WORKER_REPORT_STATUSES = frozenset(
    {"progress", "waiting", "ready", "blocked", "failed", "dropped"}
)


class WorkItemStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"
    BLOCKED = "blocked"
    DROPPED = "dropped"


_TRANSITIONS: dict[WorkItemStatus, frozenset[WorkItemStatus]] = {
    WorkItemStatus.PENDING: frozenset(
        {
            WorkItemStatus.RUNNING,
            WorkItemStatus.DROPPED,
            WorkItemStatus.BLOCKED,
            WorkItemStatus.SKIPPED,
        }
    ),
    WorkItemStatus.RUNNING: frozenset(
        {
            WorkItemStatus.DONE,
            WorkItemStatus.FAILED,
            WorkItemStatus.SKIPPED,
            WorkItemStatus.BLOCKED,
            WorkItemStatus.DROPPED,
        }
    ),
    WorkItemStatus.DONE: frozenset(),
    WorkItemStatus.FAILED: frozenset({WorkItemStatus.RUNNING}),
    WorkItemStatus.SKIPPED: frozenset(),
    WorkItemStatus.BLOCKED: frozenset(),
    WorkItemStatus.DROPPED: frozenset(),
}


@dataclass
class WorkItem:
    work_item_id: str
    intent_id: str
    kind: str
    stage: int
    subject_type: str
    subject_id: str
    status: WorkItemStatus = WorkItemStatus.PENDING
    detail: str = ""
    artifacts: list[str] = field(default_factory=list)
    error: str = ""
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    attempts: int = 0
    max_attempts: int = 2
    depends_on: tuple[str, ...] = ()
    assigned_intent_id: str | None = None
    last_report: dict[str, Any] | None = None

    @classmethod
    def from_intent(cls, intent: Intent) -> WorkItem:
        return cls(
            work_item_id=intent.idempotency_key,
            intent_id=intent.intent_id,
            kind=intent.kind,
            stage=intent.stage,
            subject_type=intent.subject.type,
            subject_id=intent.subject.id,
            depends_on=intent.depends_on,
            assigned_intent_id=intent.intent_id,
        )

    def transition(
        self,
        status: WorkItemStatus,
        *,
        detail: str = "",
        artifacts: list[str] | None = None,
        error: str = "",
    ) -> None:
        if status not in _TRANSITIONS[self.status]:
            raise ValueError(
                f"Invalid work item transition {self.status.value} -> {status.value} "
                f"for {self.work_item_id}"
            )
        if (
            self.status == WorkItemStatus.FAILED
            and status == WorkItemStatus.RUNNING
            and self.attempts >= self.max_attempts
        ):
            raise ValueError(
                f"Work item {self.work_item_id} exhausted max attempts ({self.max_attempts})"
            )
        self.status = status
        if status == WorkItemStatus.RUNNING:
            self.attempts += 1
        if detail:
            self.detail = detail
        if artifacts is not None:
            self.artifacts = list(artifacts)
        self.error = error
        self.updated_at = time.time()


@dataclass
class WorkerReport:
    work_item_id: str
    intent_id: str
    status: str = "ready"
    detail: str = ""
    artifacts: tuple[str, ...] = ()
    facts: tuple[dict[str, Any], ...] = ()
    observations: tuple[dict[str, Any], ...] = ()
    followups: tuple[dict[str, Any], ...] = ()
    error: str | None = None
    usage: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.status not in WORKER_REPORT_STATUSES:
            raise ValueError(f"Unknown worker report status: {self.status!r}")


@dataclass(frozen=True)
class Observation:
    observation_id: str
    intent_id: str
    subject_type: str
    subject_id: str
    kind: str
    payload: dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    file_path: str = ""
    function_name: str = ""
    lines: str = ""
    conclusion: str = ""
    evidence: str = ""
    source_work_item: str = ""
