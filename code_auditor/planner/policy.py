"""Deterministic dispatch gates and severity selection.

The policy never performs work. It decides whether an intent may be dispatched
and selects which verified vulnerabilities enter reproduction.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from ..logger import get_logger
from .budget import Budget
from .intent import Intent

logger = get_logger("planner.policy")


@dataclass(frozen=True)
class GateDecision:
    allowed: bool
    reason: str = ""
    # Whether a denial should be journaled as a dropped work item. A denial
    # caused by an already-terminal key must not overwrite the completed row.
    record_drop: bool = True
    # Whether the denial must halt the entire run (e.g. budget exhaustion).
    stop_run: bool = False
    # Whether the denial is transient because an upstream dependency is still
    # running in flight; the concurrent scheduler should defer rather than drop.
    defer: bool = False


class DispatchPolicy:
    """Gates dispatch on idempotency, dependencies, and hard budgets."""

    def __init__(self, budget: Budget) -> None:
        self.budget = budget

    def evaluate(self, intent: Intent, view: object) -> GateDecision:
        completed_keys: frozenset[str] = getattr(view, "completed_keys", frozenset())
        dropped_keys: frozenset[str] = getattr(view, "dropped_keys", frozenset())
        failed_keys: frozenset[str] = getattr(view, "failed_keys", frozenset())
        blocked_keys: frozenset[str] = getattr(view, "blocked_keys", frozenset())
        running_keys: frozenset[str] = getattr(view, "running_keys", frozenset())
        completed_intents: frozenset[str] = getattr(view, "completed_intents", frozenset())
        items = getattr(view, "items", {})

        if intent.idempotency_key in completed_keys:
            return GateDecision(False, "already completed", record_drop=False)
        if intent.idempotency_key in running_keys:
            return GateDecision(False, "already running", record_drop=False)
        if intent.idempotency_key in dropped_keys:
            return GateDecision(False, "already dropped", record_drop=False)
        if intent.idempotency_key in blocked_keys:
            return GateDecision(False, "already blocked", record_drop=False)
        if intent.idempotency_key in failed_keys:
            item = items.get(intent.idempotency_key) if hasattr(items, "get") else None
            retryable = bool(
                intent.constraints.get("retryable")
                and item is not None
                and getattr(item, "attempts", 0) < getattr(item, "max_attempts", 0)
            )
            if not retryable:
                return GateDecision(False, "already failed", record_drop=False)

        parent_key = (
            str(intent.inputs.get("parent_key") or "").strip()
            if intent.kind == "retest" and isinstance(intent.inputs, dict)
            else ""
        )
        effective_deps = tuple(
            key
            for key in intent.depends_on
            if not (parent_key and key == parent_key)
        )
        if any(key in dropped_keys for key in effective_deps):
            return GateDecision(False, "dependency dropped")
        if any(key in failed_keys for key in effective_deps):
            return GateDecision(False, "dependency failed")
        if any(key in blocked_keys for key in effective_deps):
            return GateDecision(False, "dependency blocked")
        running_deps = [key for key in effective_deps if key in running_keys]
        if running_deps:
            return GateDecision(
                False,
                f"dependency in flight: {running_deps[0]}",
                record_drop=False,
                defer=True,
            )
        missing = [
            key
            for key in effective_deps
            if key not in completed_keys and key not in completed_intents
        ]
        if missing:
            return GateDecision(False, f"dependency not complete: {missing[0]}")
        if self.budget.exhausted():
            return GateDecision(
                False, "budget exhausted", record_drop=False, stop_run=True
            )
        return GateDecision(True, "")


def select_stage5_vulnerabilities(
    vuln_files: list[str], *, full_analysis: bool = False
) -> list[str]:
    """Select Stage 5 targets, defaulting to Critical/High findings only.

    Full analysis reproduces every evaluated vulnerability. The opt-in
    environment budget can further cap or raise the CVSS threshold.
    """
    try:
        max_items = int(os.environ.get("CODE_AUDITOR_MAX_STAGE5_VULNS", "0"))
    except ValueError:
        max_items = 0
    try:
        min_score = float(os.environ.get("CODE_AUDITOR_MIN_STAGE5_CVSS", "0"))
    except ValueError:
        min_score = 0.0
    env_full = os.environ.get("CODE_AUDITOR_FULL_ANALYSIS", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    include_all = full_analysis or env_full
    ranked: list[tuple[int, float, str]] = []
    for index, path in enumerate(vuln_files):
        severity = ""
        score = 0.0
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            if isinstance(data, dict):
                severity = str(data.get("severity") or "").strip().lower()
                score = float(data.get("cvss_score") or 0)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            pass
        if not include_all and severity not in {"critical", "high"} and score < 7.0:
            continue
        if score < min_score:
            continue
        ranked.append((index, score, path))
    if max_items > 0:
        ranked.sort(key=lambda item: (-item[1], item[0]))
        ranked = ranked[:max_items]
    selected = [path for _index, _score, path in ranked]
    mode = "full" if include_all else "Critical/High"
    logger.info(
        "Stage 5 selection (%s) selected %d/%d vulnerabilities "
        "(min CVSS %.1f, max items %d).",
        mode,
        len(selected),
        len(vuln_files),
        min_score,
        max_items,
    )
    return selected


def stage5_gate_decision(vuln_files: list[str], *, full_analysis: bool) -> GateDecision:
    selected = select_stage5_vulnerabilities(vuln_files, full_analysis=full_analysis)
    if not vuln_files:
        return GateDecision(True, "no vulnerabilities to reproduce")
    if not selected:
        return GateDecision(True, "severity gate selected no targets")
    return GateDecision(True, f"{len(selected)}/{len(vuln_files)} targets selected")


__all__ = [
    "DispatchPolicy",
    "GateDecision",
    "select_stage5_vulnerabilities",
    "stage5_gate_decision",
]
