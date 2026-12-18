"""Hard execution budgets for one audit plan."""

from __future__ import annotations

import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

DEFAULT_MAX_INTENTS = 64
DEFAULT_MAX_DEPTH = 2


class PlannerBudgetError(RuntimeError):
    """Raised when an audit run exceeds its configured planner budget."""


def _int_env(
    env: Mapping[str, str], key: str, default: int, *, minimum: int = 0
) -> int:
    raw = env.get(key)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = int(str(raw).strip())
    except ValueError:
        return default
    return max(minimum, value)


def _float_env(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    if raw is None or not str(raw).strip():
        return default
    try:
        value = float(str(raw).strip())
    except ValueError:
        return default
    return max(0.0, value)


@dataclass
class Budget:
    max_intents: int = DEFAULT_MAX_INTENTS
    max_depth: int = DEFAULT_MAX_DEPTH
    max_parallel: int = 1
    max_agent_calls: int = 0
    max_wall_seconds: float = 0.0
    intents_used: int = 0
    agent_calls_used: int = 0
    started_at: float = field(default_factory=time.monotonic)

    @classmethod
    def from_config(
        cls, config: object, env: Mapping[str, str] | None = None
    ) -> Budget:
        values = os.environ if env is None else env
        return cls(
            max_intents=_int_env(values, "CODE_AUDITOR_MAX_INTENTS", DEFAULT_MAX_INTENTS),
            max_depth=_int_env(values, "CODE_AUDITOR_MAX_DEPTH", DEFAULT_MAX_DEPTH),
            max_parallel=max(1, int(getattr(config, "max_parallel", 1) or 1)),
            max_agent_calls=_int_env(values, "CODE_AUDITOR_MAX_AGENT_CALLS", 0),
            max_wall_seconds=_float_env(values, "CODE_AUDITOR_MAX_WALL_SECONDS", 0.0),
        )

    def exhausted(self) -> bool:
        if self.max_intents > 0 and self.intents_used >= self.max_intents:
            return True
        if self.max_agent_calls > 0 and self.agent_calls_used >= self.max_agent_calls:
            return True
        return self.wall_clock_exceeded()

    def wall_clock_exceeded(self) -> bool:
        if self.max_wall_seconds <= 0:
            return False
        return time.monotonic() - self.started_at >= self.max_wall_seconds

    def consume_intent(self) -> None:
        self.intents_used += 1

    def consume_agent_call(self, count: int = 1) -> None:
        if count > 0:
            self.agent_calls_used += count

    def check_depth(self, depth: int) -> bool:
        return depth <= self.max_depth

    def snapshot(self) -> dict[str, Any]:
        elapsed = max(0.0, time.monotonic() - self.started_at)
        return {
            "max_intents": self.max_intents,
            "intents_used": self.intents_used,
            "max_depth": self.max_depth,
            "max_parallel": self.max_parallel,
            "max_agent_calls": self.max_agent_calls,
            "agent_calls_used": self.agent_calls_used,
            "max_wall_seconds": self.max_wall_seconds,
            "wall_seconds_elapsed": round(elapsed, 3),
            "exhausted": self.exhausted(),
        }
