"""Planner intent: one unit of work the planner asks a worker to perform."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

INTENT_STAGE: dict[str, int] = {
    "setup": 0,
    "context": 1,
    "decompose": 2,
    "hunt": 3,
    "evaluate": 4,
    "dedupe": 4,
    "trace_flow": 3,
    "split_au": 2,
    "reproduce": 5,
    "retest": 5,
    "disclose": 6,
}
INTENT_KINDS: tuple[str, ...] = tuple(INTENT_STAGE)
SUBJECT_TYPES: tuple[str, ...] = (
    "run",
    "analysis_unit",
    "finding",
    "vulnerability",
    "flow",
    "file",
)


@dataclass(frozen=True)
class Subject:
    type: str
    id: str

    def __post_init__(self) -> None:
        if self.type not in SUBJECT_TYPES:
            raise ValueError(f"Unknown intent subject type: {self.type!r}")
        if not self.id:
            raise ValueError("Intent subject requires a non-empty id")


@dataclass(frozen=True)
class Intent:
    intent_id: str
    run_id: int
    kind: str
    stage: int
    subject: Subject
    idempotency_key: str
    inputs: dict[str, Any] = field(default_factory=dict)
    constraints: dict[str, Any] = field(default_factory=dict)
    depends_on: tuple[str, ...] = ()
    priority: int = 0
    created_by: str = "static"
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    def __post_init__(self) -> None:
        if not self.intent_id:
            raise ValueError("Intent requires a non-empty intent_id")
        if self.kind not in INTENT_STAGE:
            raise ValueError(f"Unknown intent kind: {self.kind!r}")
        if self.stage != INTENT_STAGE[self.kind]:
            raise ValueError(
                f"Intent kind {self.kind!r} requires stage "
                f"{INTENT_STAGE[self.kind]}, got {self.stage}"
            )
        if not isinstance(self.run_id, int) or isinstance(self.run_id, bool):
            raise ValueError("Intent run_id must be an integer")
        if self.run_id < 0:
            raise ValueError("Intent run_id must be non-negative")
        if not self.idempotency_key:
            raise ValueError("Intent requires a non-empty idempotency_key")

    def payload(self) -> dict[str, Any]:
        return {
            "inputs": dict(self.inputs),
            "constraints": dict(self.constraints),
            "depends_on": list(self.depends_on),
            "priority": self.priority,
        }
