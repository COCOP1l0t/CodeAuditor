"""Multi-model worker pool routing and per-intent cost/latency attribution."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from ..logger import get_logger
from .intent import Intent

logger = get_logger("planner.model_pool")

TRIAGE_KINDS: tuple[str, ...] = ("context", "decompose", "evaluate", "dedupe")
HUNT_KINDS: tuple[str, ...] = ("hunt", "trace_flow", "split_au")
POC_KINDS: tuple[str, ...] = ("reproduce", "retest", "disclose")


def _default_tier_for_kind(kind: str) -> str:
    if kind in TRIAGE_KINDS:
        return "triage"
    if kind in HUNT_KINDS:
        return "hunt"
    if kind in POC_KINDS:
        return "poc"
    return "default"


def _clean_str(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    return ""


@dataclass(frozen=True)
class ModelSpec:
    """Resolved model configuration for a planner intent."""

    model: str
    tier: str = "default"
    reasoning_effort: str | None = None


@dataclass(frozen=True)
class IntentMetrics:
    """Per-intent latency, token, and cost attribution record."""

    intent_id: str
    work_item_id: str
    kind: str
    stage: int
    model: str
    status: str
    latency_ms: float
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "intent_id": self.intent_id,
            "work_item_id": self.work_item_id,
            "kind": self.kind,
            "stage": self.stage,
            "model": self.model,
            "status": self.status,
            "latency_ms": float(self.latency_ms),
            "input_tokens": int(self.input_tokens),
            "output_tokens": int(self.output_tokens),
            "cost_usd": float(self.cost_usd),
        }


class ModelPool:
    """Maps intent kinds to ``ModelSpec`` entries with a fallback default model."""

    def __init__(
        self,
        routes: Mapping[str, ModelSpec | str] | None = None,
        *,
        default_model: str = "",
        default_spec: ModelSpec | None = None,
    ) -> None:
        if default_spec is not None:
            self.default_spec = default_spec
            self.default_model = default_spec.model
        else:
            cleaned = _clean_str(default_model)
            self.default_model = cleaned
            self.default_spec = ModelSpec(model=cleaned, tier="default")

        normalized: dict[str, ModelSpec] = {}
        if routes:
            for kind, raw in routes.items():
                kind_name = _clean_str(kind)
                if not kind_name:
                    continue
                if isinstance(raw, ModelSpec):
                    if raw.model:
                        normalized[kind_name] = raw
                elif isinstance(raw, str):
                    model_name = raw.strip()
                    if model_name:
                        normalized[kind_name] = ModelSpec(
                            model=model_name,
                            tier=_default_tier_for_kind(kind_name),
                        )
        self._routes: dict[str, ModelSpec] = normalized

    @classmethod
    def from_config(
        cls,
        config: Any,
        env: Mapping[str, str] | None = None,
    ) -> "ModelPool":
        """Build a ``ModelPool`` from an ``AuditConfig``-like object and env vars.

        Precedence (highest to lowest):
        1. ``CODE_AUDITOR_MODEL_POOL`` JSON mapping per intent kind.
        2. ``CODE_AUDITOR_TRIAGE_MODEL`` (``context``/``decompose``/``evaluate``/``dedupe``)
           and ``CODE_AUDITOR_POC_MODEL`` (``reproduce``/``retest``/``disclose``).
        3. ``config.poc_model`` for Stage 5/6 kinds and ``config.model`` otherwise.
        """
        env_map: Mapping[str, str] = os.environ if env is None else env
        default_model = _clean_str(getattr(config, "model", None))
        default_spec = ModelSpec(model=default_model, tier="default")

        routes: dict[str, ModelSpec] = {}

        poc_model = _clean_str(env_map.get("CODE_AUDITOR_POC_MODEL")) or _clean_str(
            getattr(config, "poc_model", None)
        )
        if poc_model:
            for kind in POC_KINDS:
                routes[kind] = ModelSpec(model=poc_model, tier="poc")

        triage_model = _clean_str(env_map.get("CODE_AUDITOR_TRIAGE_MODEL"))
        if triage_model:
            for kind in TRIAGE_KINDS:
                routes[kind] = ModelSpec(model=triage_model, tier="triage")

        raw_pool = _clean_str(env_map.get("CODE_AUDITOR_MODEL_POOL"))
        if raw_pool:
            try:
                parsed = json.loads(raw_pool)
            except ValueError as exc:
                logger.warning("Ignoring invalid CODE_AUDITOR_MODEL_POOL JSON: %s", exc)
                parsed = None
            if isinstance(parsed, dict):
                for raw_kind, raw_val in parsed.items():
                    kind_name = _clean_str(raw_kind)
                    if not kind_name:
                        continue
                    spec = _parse_spec_entry(kind_name, raw_val)
                    if spec is None:
                        continue
                    if kind_name == "default":
                        default_spec = spec
                        default_model = spec.model
                    else:
                        routes[kind_name] = spec
            elif parsed is not None:
                logger.warning(
                    "Ignoring CODE_AUDITOR_MODEL_POOL: expected JSON object, got %s",
                    type(parsed).__name__,
                )

        return cls(
            routes,
            default_model=default_model,
            default_spec=default_spec,
        )

    def resolve(self, intent: Intent) -> ModelSpec:
        """Resolve the ``ModelSpec`` for ``intent``.

        Honors explicit ``intent.constraints["model"]`` first, then per-kind
        route, then the pool default model.
        """
        explicit_model = _clean_str(intent.constraints.get("model"))
        explicit_effort = _clean_str(intent.constraints.get("reasoning_effort")) or None
        route = self._routes.get(intent.kind)
        if explicit_model:
            tier = route.tier if route is not None else _default_tier_for_kind(intent.kind)
            effort = (
                explicit_effort
                if explicit_effort is not None
                else (route.reasoning_effort if route is not None else None)
            )
            return ModelSpec(model=explicit_model, tier=tier, reasoning_effort=effort)
        if route is not None and route.model:
            if explicit_effort is not None and explicit_effort != route.reasoning_effort:
                return ModelSpec(
                    model=route.model,
                    tier=route.tier,
                    reasoning_effort=explicit_effort,
                )
            return route
        if explicit_effort is not None and explicit_effort != self.default_spec.reasoning_effort:
            return ModelSpec(
                model=self.default_spec.model,
                tier=self.default_spec.tier,
                reasoning_effort=explicit_effort,
            )
        return self.default_spec


def _parse_spec_entry(kind: str, raw: Any) -> ModelSpec | None:
    if isinstance(raw, str):
        model_name = raw.strip()
        if not model_name:
            return None
        return ModelSpec(model=model_name, tier=_default_tier_for_kind(kind))
    if isinstance(raw, Mapping):
        model_name = _clean_str(raw.get("model"))
        if not model_name:
            return None
        tier = _clean_str(raw.get("tier")) or _default_tier_for_kind(kind)
        effort = _clean_str(raw.get("reasoning_effort")) or None
        return ModelSpec(model=model_name, tier=tier, reasoning_effort=effort)
    return None


class UsageLedger:
    """Thread/async-safe in-memory ledger of per-intent metrics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: list[IntentMetrics] = []

    def record(self, metrics: IntentMetrics) -> None:
        with self._lock:
            self._records.append(metrics)

    def records(self) -> tuple[IntentMetrics, ...]:
        with self._lock:
            return tuple(self._records)

    def summary_by_model(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            snapshot = tuple(self._records)
        summary: dict[str, dict[str, Any]] = {}
        for item in snapshot:
            bucket = summary.get(item.model)
            if bucket is None:
                bucket = {
                    "intents": 0,
                    "total_latency_ms": 0.0,
                    "input_tokens": 0,
                    "output_tokens": 0,
                    "cost_usd": 0.0,
                }
                summary[item.model] = bucket
            bucket["intents"] += 1
            bucket["total_latency_ms"] += float(item.latency_ms)
            bucket["input_tokens"] += int(item.input_tokens)
            bucket["output_tokens"] += int(item.output_tokens)
            bucket["cost_usd"] += float(item.cost_usd)
        return summary

    def summary_by_intent(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.records()]
