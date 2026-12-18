"""Human-in-the-loop (HITL) outbox gate for external or irreversible actions.

Enforces the "prepare, do not send" boundary (architecture §4.3, §11, §12 P3):
workers and planners can only *propose* external actions (persisted as
``pending`` in SQLite ``outbox_actions``). Execution is strictly gated on an
explicit persisted ``approved`` decision from a human reviewer.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..db import AuditStore


class OutboxStatus(StrEnum):
    """Lifecycle states of a persisted HITL outbox action."""

    PENDING = "pending"
    APPROVED = "approved"
    EXECUTING = "executing"
    REJECTED = "rejected"
    EXECUTED = "executed"
    FAILED = "failed"


class OutboxApprovalError(PermissionError):
    """Raised when execution is attempted on a missing or unapproved action."""


@dataclass
class OutboxAction:
    """Durable representation of one proposed external/irreversible action."""

    run_id: int
    action_id: str
    action_kind: str
    target: str
    payload: dict[str, Any] = field(default_factory=dict)
    status: OutboxStatus = OutboxStatus.PENDING
    work_item_id: str | None = None
    reviewer: str | None = None
    decision_note: str | None = None
    result: Any = None
    error: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.status, OutboxStatus):
            self.status = OutboxStatus(str(self.status))
        if not isinstance(self.payload, dict):
            self.payload = dict(self.payload) if isinstance(self.payload, Mapping) else {}

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> OutboxAction:
        """Construct an :class:`OutboxAction` from a decoded ``AuditStore`` row."""
        raw_payload = row.get("payload")
        payload = dict(raw_payload) if isinstance(raw_payload, Mapping) else {}
        return cls(
            run_id=int(row["run_id"]),
            action_id=str(row["action_id"]),
            action_kind=str(row["action_kind"]),
            target=str(row["target"]),
            payload=payload,
            status=OutboxStatus(str(row["status"])),
            work_item_id=(
                str(row["work_item_id"]) if row.get("work_item_id") is not None else None
            ),
            reviewer=str(row["reviewer"]) if row.get("reviewer") is not None else None,
            decision_note=(
                str(row["decision_note"])
                if row.get("decision_note") is not None
                else None
            ),
            result=row.get("result"),
            error=str(row["error"]) if row.get("error") is not None else None,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a JSON-friendly dictionary."""
        return {
            "run_id": self.run_id,
            "action_id": self.action_id,
            "action_kind": self.action_kind,
            "target": self.target,
            "payload": dict(self.payload),
            "status": self.status.value,
            "work_item_id": self.work_item_id,
            "reviewer": self.reviewer,
            "decision_note": self.decision_note,
            "result": self.result,
            "error": self.error,
        }


class OutboxGate:
    """SQLite-backed approval boundary for external or irreversible actions."""

    def __init__(self, store: AuditStore, run_id: int) -> None:
        self.store = store
        self.run_id = int(run_id)

    def propose(
        self,
        action_id: str,
        action_kind: str,
        target: str,
        payload: Mapping[str, Any] | None = None,
        *,
        work_item_id: str | None = None,
    ) -> OutboxAction:
        """Persist a ``pending`` outbox action without executing anything."""
        row = self.store.enqueue_outbox_action(
            self.run_id,
            {
                "action_id": action_id,
                "action_kind": action_kind,
                "target": target,
                "payload": dict(payload) if payload is not None else {},
                "work_item_id": work_item_id,
            },
        )
        return OutboxAction.from_row(row)

    def get(self, action_id: str) -> OutboxAction | None:
        """Fetch one persisted outbox action, or ``None`` if not found."""
        row = self.store.get_outbox_action(self.run_id, action_id)
        return OutboxAction.from_row(row) if row is not None else None

    def approve(
        self, action_id: str, *, reviewer: str, note: str = ""
    ) -> OutboxAction:
        """Record human approval for a ``pending`` outbox action."""
        row = self.store.decide_outbox_action(
            self.run_id,
            action_id,
            decision=OutboxStatus.APPROVED.value,
            reviewer=reviewer,
            note=note,
        )
        return OutboxAction.from_row(row)

    def reject(
        self, action_id: str, *, reviewer: str, note: str = ""
    ) -> OutboxAction:
        """Record human rejection for a ``pending`` outbox action."""
        row = self.store.decide_outbox_action(
            self.run_id,
            action_id,
            decision=OutboxStatus.REJECTED.value,
            reviewer=reviewer,
            note=note,
        )
        return OutboxAction.from_row(row)

    def list_actions(
        self, *, status: str | OutboxStatus | None = None
    ) -> list[OutboxAction]:
        """List persisted outbox actions for this run, optionally filtered by status."""
        status_str = (
            status.value
            if isinstance(status, OutboxStatus)
            else (str(status) if status is not None else None)
        )
        rows = self.store.list_outbox_actions(self.run_id, status=status_str)
        return [OutboxAction.from_row(row) for row in rows]

    def _require_approved(self, action_id: str) -> OutboxAction:
        row = self.store.get_outbox_action(self.run_id, action_id)
        if row is None:
            raise OutboxApprovalError(
                f"Outbox action {action_id!r} for run {self.run_id} does not exist"
            )
        action = OutboxAction.from_row(row)
        if action.status != OutboxStatus.APPROVED:
            raise OutboxApprovalError(
                f"Outbox action {action_id!r} for run {self.run_id} is "
                f"{action.status.value!r}, not 'approved'"
            )
        claim = getattr(self.store, "claim_outbox_action", None)
        if callable(claim):
            claimed = claim(self.run_id, action_id)
            if claimed is None:
                raise OutboxApprovalError(
                    f"Outbox action {action_id!r} for run {self.run_id} "
                    f"could not be claimed (already executing or transitioned)"
                )
            return OutboxAction.from_row(claimed)
        return action

    def execute_approved(
        self,
        action_id: str,
        executor: Callable[[OutboxAction], Any],
    ) -> OutboxAction:
        """Execute ``executor(action)`` only if persisted status is ``approved``.

        Raises :class:`OutboxApprovalError` without invoking ``executor`` if the
        action is missing or not approved. On executor failure, marks the action
        ``failed`` with the error message and re-raises.
        """
        action = self._require_approved(action_id)
        try:
            result = executor(action)
        except BaseException as exc:
            self.store.mark_outbox_executed(
                self.run_id,
                action_id,
                status=OutboxStatus.FAILED.value,
                error=str(exc) or type(exc).__name__,
            )
            raise
        row = self.store.mark_outbox_executed(
            self.run_id,
            action_id,
            status=OutboxStatus.EXECUTED.value,
            result=result,
        )
        return OutboxAction.from_row(row)

    async def execute_approved_async(
        self,
        action_id: str,
        executor: Callable[[OutboxAction], Any | Awaitable[Any]],
    ) -> OutboxAction:
        """Async variant of :meth:`execute_approved` supporting awaitable executors."""
        action = self._require_approved(action_id)
        try:
            raw_result = executor(action)
            result = (
                await raw_result if inspect.isawaitable(raw_result) else raw_result
            )
        except BaseException as exc:
            self.store.mark_outbox_executed(
                self.run_id,
                action_id,
                status=OutboxStatus.FAILED.value,
                error=str(exc) or type(exc).__name__,
            )
            raise
        row = self.store.mark_outbox_executed(
            self.run_id,
            action_id,
            status=OutboxStatus.EXECUTED.value,
            result=result,
        )
        return OutboxAction.from_row(row)
