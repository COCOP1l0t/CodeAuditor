"""Async scheduler loop that turns planner decisions into worker calls."""

from __future__ import annotations

import asyncio
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import replace
from typing import Any
from collections.abc import Mapping

from ..logger import get_logger
from ..utils import record_task_error
from .blackboard import RunBlackboard
from .budget import Budget, PlannerBudgetError
from .intent import Intent
from .model_pool import IntentMetrics, ModelPool, UsageLedger
from .planner import Planner, PlannerDecision
from .policy import DispatchPolicy
from .work_item import WorkItem, WorkItemStatus, WorkerReport

Worker = Callable[[Intent, Any], Awaitable[WorkerReport]]

logger = get_logger("planner.scheduler")


class Scheduler:
    """Dispatches planner intents sequentially or with bounded concurrency."""

    def __init__(
        self,
        *,
        planner: Planner,
        workers: Mapping[str, Worker],
        blackboard: RunBlackboard,
        policy: DispatchPolicy,
        budget: Budget,
        continue_on_item_error: bool = False,
        model_pool: ModelPool | None = None,
        usage_ledger: UsageLedger | None = None,
    ) -> None:
        self.planner = planner
        self.workers = workers
        self.blackboard = blackboard
        self.policy = policy
        self.budget = budget
        self.continue_on_item_error = continue_on_item_error
        self.model_pool = model_pool
        self.usage_ledger = usage_ledger
        self._seen_decisions: set[str] = set()

    async def run(self) -> None:
        if self.budget.max_parallel <= 1:
            await self._run_sequential()
        else:
            await self._run_concurrent(self.budget.max_parallel)

    async def _run_sequential(self) -> None:
        while True:
            decision = self.planner.next(self.blackboard.view())
            if decision is None or decision.done:
                return
            if not decision.intents:
                return
            if decision.decision_id in self._seen_decisions:
                raise RuntimeError(
                    f"Planner repeated decision {decision.decision_id!r} without progress"
                )
            self._seen_decisions.add(decision.decision_id)
            dispatched = False
            for intent in decision.intents:
                gate = self.policy.evaluate(intent, self.blackboard.view())
                if not gate.allowed:
                    if gate.stop_run:
                        reason = gate.reason or "budget exhausted"
                        self._record_budget_stop(reason, intent=intent)
                        raise PlannerBudgetError(reason)
                    logger.warning(
                        "Suppressing intent %s: %s", intent.intent_id, gate.reason
                    )
                    if gate.record_drop:
                        self.blackboard.drop(intent, gate.reason)
                    continue
                if self.budget.exhausted():
                    self._record_budget_stop("budget exhausted", intent=intent)
                    raise PlannerBudgetError("budget exhausted")
                if not dispatched:
                    self.blackboard.journal.record_decision(decision)
                    dispatched = True
                status = await self._dispatch(intent)
                if status == "blocked":
                    return
            if not dispatched:
                continue

    async def _run_concurrent(self, max_parallel: int) -> None:
        pending: deque[tuple[Intent, PlannerDecision]] = deque()
        deferred: list[tuple[Intent, PlannerDecision]] = []
        recorded_decisions: set[str] = set()
        in_flight: dict[asyncio.Task[str], tuple[Intent, WorkItem]] = {}
        blocked = False

        try:
            while True:
                planner_exhausted = False
                while not blocked and len(in_flight) < max_parallel:
                    if not pending:
                        decision = self.planner.next(self.blackboard.view())
                        if decision is None or decision.done:
                            planner_exhausted = True
                            break
                        if not decision.intents:
                            planner_exhausted = True
                            break
                        if decision.decision_id in self._seen_decisions:
                            if in_flight:
                                break
                            raise RuntimeError(
                                f"Planner repeated decision {decision.decision_id!r} without progress"
                            )
                        self._seen_decisions.add(decision.decision_id)
                        for intent in decision.intents:
                            pending.append((intent, decision))

                    if not pending:
                        break

                    intent, decision = pending.popleft()
                    gate = self.policy.evaluate(intent, self.blackboard.view())
                    if not gate.allowed:
                        if gate.stop_run:
                            await self._cancel_in_flight(in_flight)
                            reason = gate.reason or "budget exhausted"
                            self._record_budget_stop(reason, intent=intent)
                            raise PlannerBudgetError(reason)
                        if gate.defer and in_flight:
                            deferred.append((intent, decision))
                            continue
                        logger.warning(
                            "Suppressing intent %s: %s", intent.intent_id, gate.reason
                        )
                        if gate.record_drop:
                            self.blackboard.drop(intent, gate.reason)
                        continue
                    if self.budget.exhausted():
                        await self._cancel_in_flight(in_flight)
                        self._record_budget_stop("budget exhausted", intent=intent)
                        raise PlannerBudgetError("budget exhausted")

                    if decision.decision_id not in recorded_decisions:
                        self.blackboard.journal.record_decision(decision)
                        recorded_decisions.add(decision.decision_id)

                    worker = self.workers.get(intent.kind)
                    if worker is None:
                        await self._cancel_in_flight(in_flight)
                        raise RuntimeError(
                            f"No worker registered for intent kind {intent.kind!r}"
                        )
                    item = self.blackboard.start(intent)
                    self.budget.consume_intent()
                    task = asyncio.create_task(self._run_worker(intent, item, worker))
                    in_flight[task] = (intent, item)

                if not in_flight:
                    if blocked:
                        return
                    if deferred:
                        pending.extend(deferred)
                        deferred.clear()
                    if pending:
                        continue
                    if planner_exhausted:
                        return
                    # Re-check planner once no tasks remain in flight.
                    decision = self.planner.next(self.blackboard.view())
                    if decision is None or decision.done or not decision.intents:
                        return
                    if decision.decision_id in self._seen_decisions:
                        raise RuntimeError(
                            f"Planner repeated decision {decision.decision_id!r} without progress"
                        )
                    self._seen_decisions.add(decision.decision_id)
                    for intent in decision.intents:
                        pending.append((intent, decision))
                    continue

                done, _ = await asyncio.wait(
                    in_flight.keys(), return_when=asyncio.FIRST_COMPLETED
                )
                first_error: BaseException | None = None
                for task in done:
                    in_flight.pop(task, None)
                    try:
                        status = task.result()
                    except BaseException as exc:
                        if first_error is None:
                            first_error = exc
                    else:
                        if status == "blocked":
                            blocked = True

                if first_error is not None:
                    await self._cancel_in_flight(in_flight)
                    raise first_error

                if blocked:
                    await self._cancel_in_flight(in_flight)
                    return

                if deferred:
                    pending.extendleft(reversed(deferred))
                    deferred.clear()
        except asyncio.CancelledError:
            await self._cancel_in_flight(in_flight)
            raise

    async def _cancel_in_flight(
        self,
        in_flight: dict[asyncio.Task[str], tuple[Intent, WorkItem]],
    ) -> None:
        if not in_flight:
            return
        tasks = list(in_flight.keys())
        items = [item for _intent, item in in_flight.values()]
        in_flight.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for item in items:
            if item.status == WorkItemStatus.RUNNING:
                self.blackboard.skip(item, "cancelled")

    async def _dispatch(self, intent: Intent) -> str:
        worker = self.workers.get(intent.kind)
        if worker is None:
            raise RuntimeError(f"No worker registered for intent kind {intent.kind!r}")
        item = self.blackboard.start(intent)
        self.budget.consume_intent()
        return await self._run_worker(intent, item, worker)

    async def _run_worker(
        self, intent: Intent, item: WorkItem, worker: Worker
    ) -> str:
        effective_intent, resolved_model = self._prepare_intent_for_worker(intent)
        started = time.monotonic()
        try:
            report = await worker(effective_intent, self.blackboard.context)
        except asyncio.CancelledError:
            latency_ms = (time.monotonic() - started) * 1000.0
            if item.status == WorkItemStatus.RUNNING:
                self.blackboard.skip(item, "cancelled")
            self._record_intent_metrics(
                effective_intent,
                item,
                model=resolved_model,
                status="cancelled",
                latency_ms=latency_ms,
            )
            raise
        except Exception as exc:
            latency_ms = (time.monotonic() - started) * 1000.0
            self.blackboard.fail(item, exc)
            self._record_intent_metrics(
                effective_intent,
                item,
                model=resolved_model,
                status="failed",
                latency_ms=latency_ms,
            )
            if self._should_continue_on_error(intent):
                self._record_item_error(intent, exc)
                return "failed"
            raise

        latency_ms = (time.monotonic() - started) * 1000.0

        if not isinstance(report, WorkerReport):
            error = RuntimeError(
                f"Worker {intent.kind!r} returned "
                f"{getattr(report, 'status', 'unknown')!r}"
            )
            self.blackboard.fail(item, error)
            self._record_intent_metrics(
                effective_intent,
                item,
                model=resolved_model,
                status="failed",
                latency_ms=latency_ms,
            )
            if self._should_continue_on_error(intent):
                self._record_item_error(intent, error)
                return "failed"
            raise error

        self._consume_reported_usage(report.usage)

        if report.status == "ready":
            self.blackboard.complete(item, report)
            self._record_intent_metrics(
                effective_intent,
                item,
                model=resolved_model,
                status="ready",
                latency_ms=latency_ms,
                usage=report.usage,
            )
            return "ready"
        if report.status == "dropped":
            self.blackboard.drop(
                intent, report.detail or "worker dropped", report=report
            )
            self._record_intent_metrics(
                effective_intent,
                item,
                model=resolved_model,
                status="dropped",
                latency_ms=latency_ms,
                usage=report.usage,
            )
            return "dropped"
        if report.status == "blocked":
            self.blackboard.block(intent, report.detail or "worker blocked")
            self._record_intent_metrics(
                effective_intent,
                item,
                model=resolved_model,
                status="blocked",
                latency_ms=latency_ms,
                usage=report.usage,
            )
            return "blocked"

        error = RuntimeError(
            report.error
            or f"Worker {intent.kind!r} returned {report.status!r}"
        )
        self.blackboard.fail(item, error)
        self._record_intent_metrics(
            effective_intent,
            item,
            model=resolved_model,
            status="failed",
            latency_ms=latency_ms,
            usage=report.usage,
        )
        if self._should_continue_on_error(intent):
            self._record_item_error(intent, error)
            return "failed"
        raise error

    def _prepare_intent_for_worker(self, intent: Intent) -> tuple[Intent, str]:
        effective_intent = intent
        raw_explicit = intent.constraints.get("model")
        model_name = (
            raw_explicit.strip()
            if isinstance(raw_explicit, str) and raw_explicit.strip()
            else ""
        )
        if self.model_pool is not None:
            spec = self.model_pool.resolve(intent)
            new_constraints: dict[str, Any] | None = None
            if not model_name and spec.model:
                new_constraints = {**intent.constraints, "model": spec.model}
                model_name = spec.model
            elif not model_name:
                model_name = spec.model
            if spec.reasoning_effort and not intent.constraints.get(
                "reasoning_effort"
            ):
                if new_constraints is None:
                    new_constraints = dict(intent.constraints)
                new_constraints["reasoning_effort"] = spec.reasoning_effort
            if new_constraints is not None:
                effective_intent = replace(intent, constraints=new_constraints)
        if not model_name:
            cfg = getattr(self.blackboard.context, "config", None)
            cfg_model = getattr(cfg, "model", None)
            if isinstance(cfg_model, str) and cfg_model.strip():
                model_name = cfg_model.strip()
        return effective_intent, model_name

    def _record_intent_metrics(
        self,
        intent: Intent,
        item: WorkItem,
        *,
        model: str,
        status: str,
        latency_ms: float,
        usage: Any = None,
    ) -> None:
        input_tokens = 0
        output_tokens = 0
        cost_usd = 0.0
        if isinstance(usage, Mapping):
            raw_in = usage.get("input_tokens")
            if isinstance(raw_in, int) and not isinstance(raw_in, bool):
                input_tokens = raw_in
            raw_out = usage.get("output_tokens")
            if isinstance(raw_out, int) and not isinstance(raw_out, bool):
                output_tokens = raw_out
            raw_cost = usage.get("cost_usd")
            if isinstance(raw_cost, (int, float)) and not isinstance(raw_cost, bool):
                cost_usd = float(raw_cost)
        metrics = IntentMetrics(
            intent_id=intent.intent_id,
            work_item_id=item.work_item_id,
            kind=intent.kind,
            stage=intent.stage,
            model=model,
            status=status,
            latency_ms=max(0.0, latency_ms),
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=cost_usd,
        )
        if self.usage_ledger is not None:
            self.usage_ledger.record(metrics)
        self.blackboard.journal.record_intent_metrics(metrics.to_dict())

    def _consume_reported_usage(self, usage: Any) -> None:
        if not isinstance(usage, dict):
            return
        calls = usage.get("agent_calls")
        if isinstance(calls, int) and not isinstance(calls, bool) and calls > 0:
            self.budget.consume_agent_call(calls)

    def _record_budget_stop(
        self, reason: str, *, intent: Intent | None = None
    ) -> None:
        snapshot = self.budget.snapshot()
        trigger: dict[str, Any] = {"reason": reason}
        suppressed: tuple[dict[str, Any], ...] = ()
        if intent is not None:
            trigger["intent_id"] = intent.intent_id
            trigger["idempotency_key"] = intent.idempotency_key
            trigger["kind"] = intent.kind
            trigger["stage"] = intent.stage
            suppressed = (
                {
                    "intent_id": intent.intent_id,
                    "idempotency_key": intent.idempotency_key,
                    "kind": intent.kind,
                    "reason": reason,
                },
            )
        stop_decision = PlannerDecision(
            decision_id=f"decision-budget-stop-{self.budget.intents_used}",
            reason=reason,
            intents=(),
            done=True,
            rule="budget_stop",
            trigger=trigger,
            suppressed=suppressed,
            budget_snapshot=snapshot,
        )
        self.blackboard.journal.record_decision(stop_decision)

    def _should_continue_on_error(self, intent: Intent) -> bool:
        return (
            self.continue_on_item_error
            and (
                intent.stage in {3, 4, 5}
                or intent.kind in {"retest", "trace_flow", "split_au"}
            )
            and intent.subject.type != "run"
        )

    def _record_item_error(self, intent: Intent, error: BaseException) -> None:
        config = getattr(self.blackboard.context, "config", None)
        if config is not None and hasattr(config, "task_errors"):
            record_task_error(config, f"stage{intent.stage}", intent.subject.id, error)
