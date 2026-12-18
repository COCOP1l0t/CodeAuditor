"""Planner journal, shared observation, HITL outbox, and intent-metric store methods."""

from __future__ import annotations

import contextlib
import json
import sqlite3
import time
from collections.abc import Iterable, Mapping
from typing import TYPE_CHECKING, Any

from .db_scan import _loads_json_dict, _loads_json_list
from .observations import compute_observation_id


class _PlannerStoreMixin:
    """SQLite persistence mixin for planner intents, decisions, work items, observations, outbox, and metrics."""

    if TYPE_CHECKING:
        def _connect(self) -> contextlib.AbstractContextManager[sqlite3.Connection]: ...

    # ── Planner journal ────────────────────────────────────────────────

    def record_planner_intent(self, run_id: int, record: Mapping[str, Any]) -> None:
        """Insert or refresh one planner intent; re-emission is idempotent."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO intents (
                    run_id, intent_id, kind, stage, subject_type, subject_id,
                    idempotency_key, payload, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, intent_id) DO UPDATE SET
                    kind = excluded.kind,
                    stage = excluded.stage,
                    subject_type = excluded.subject_type,
                    subject_id = excluded.subject_id,
                    idempotency_key = excluded.idempotency_key,
                    payload = excluded.payload,
                    created_by = excluded.created_by
                """,
                (
                    run_id,
                    str(record["intent_id"]),
                    str(record["kind"]),
                    int(record["stage"]),
                    str(record["subject_type"]),
                    str(record["subject_id"]),
                    str(record["idempotency_key"]),
                    json.dumps(
                        record.get("payload") or {}, ensure_ascii=False, sort_keys=True
                    ),
                    str(record.get("created_by") or "static"),
                    time.time(),
                ),
            )

    def record_planner_decision(
        self,
        run_id: int,
        record: Mapping[str, Any],
        *,
        trigger: Any = None,
        rule: str | None = None,
        suppressed: Iterable[Any] | None = None,
        budget: Mapping[str, Any] | None = None,
    ) -> None:
        """Insert or refresh one planner decision keyed by its decision id."""
        trigger_val = trigger if trigger is not None else record.get("trigger")
        if trigger_val is None:
            trigger_sql = None
        elif isinstance(trigger_val, str):
            trigger_sql = trigger_val
        else:
            trigger_sql = json.dumps(trigger_val, ensure_ascii=False, sort_keys=True)

        rule_val = rule if rule is not None else record.get("rule")
        rule_sql = str(rule_val) if rule_val is not None else None

        suppressed_val = (
            list(suppressed)
            if suppressed is not None
            else list(record.get("suppressed") or [])
        )
        budget_raw = (
            budget
            if budget is not None
            else (
                record.get("budget")
                if record.get("budget") is not None
                else record.get("budget_snapshot")
            )
        )
        budget_val = dict(budget_raw) if isinstance(budget_raw, Mapping) else {}

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO planner_decisions (
                    run_id, decision_id, intent_ids, reason, trigger, rule,
                    suppressed, budget, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, decision_id) DO UPDATE SET
                    intent_ids = excluded.intent_ids,
                    reason = excluded.reason,
                    trigger = excluded.trigger,
                    rule = excluded.rule,
                    suppressed = excluded.suppressed,
                    budget = excluded.budget
                """,
                (
                    run_id,
                    str(record["decision_id"]),
                    json.dumps(
                        list(record.get("intent_ids") or []), ensure_ascii=False
                    ),
                    str(record.get("reason") or ""),
                    trigger_sql,
                    rule_sql,
                    json.dumps(suppressed_val, ensure_ascii=False),
                    json.dumps(budget_val, ensure_ascii=False, sort_keys=True),
                    time.time(),
                ),
            )

    def record_work_item(
        self,
        run_id: int,
        record: Mapping[str, Any],
        *,
        attempts: int | None = None,
        max_attempts: int | None = None,
        depends_on: Iterable[str] | None = None,
        assigned_intent_id: str | None = None,
        last_report: Any = None,
    ) -> None:
        """Insert or update one work item; resume replaces its status in place."""
        attempts_val = int(
            attempts if attempts is not None else (record.get("attempts") or 0)
        )
        max_attempts_raw = (
            max_attempts if max_attempts is not None else record.get("max_attempts")
        )
        max_attempts_val = int(2 if max_attempts_raw is None else max_attempts_raw)
        depends_on_val = (
            list(depends_on)
            if depends_on is not None
            else list(record.get("depends_on") or [])
        )
        assigned_raw = (
            assigned_intent_id
            if assigned_intent_id is not None
            else record.get("assigned_intent_id")
        )
        assigned_val = str(assigned_raw) if assigned_raw is not None else None
        last_report_raw = (
            last_report if last_report is not None else record.get("last_report")
        )
        if last_report_raw is None:
            last_report_sql = None
        elif isinstance(last_report_raw, str):
            last_report_sql = last_report_raw
        else:
            last_report_sql = json.dumps(
                last_report_raw, ensure_ascii=False, sort_keys=True
            )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO work_items (
                    run_id, work_item_id, intent_id, kind, stage, subject_type,
                    subject_id, status, detail, artifacts, error, attempts,
                    max_attempts, depends_on, assigned_intent_id, last_report,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, work_item_id) DO UPDATE SET
                    status = excluded.status,
                    detail = excluded.detail,
                    artifacts = excluded.artifacts,
                    error = excluded.error,
                    attempts = excluded.attempts,
                    max_attempts = excluded.max_attempts,
                    depends_on = excluded.depends_on,
                    assigned_intent_id = excluded.assigned_intent_id,
                    last_report = excluded.last_report,
                    updated_at = excluded.updated_at
                """,
                (
                    run_id,
                    str(record["work_item_id"]),
                    str(record["intent_id"]),
                    str(record["kind"]),
                    int(record["stage"]),
                    str(record["subject_type"]),
                    str(record["subject_id"]),
                    str(record["status"]),
                    str(record.get("detail") or ""),
                    json.dumps(list(record.get("artifacts") or []), ensure_ascii=False),
                    str(record.get("error") or ""),
                    attempts_val,
                    max_attempts_val,
                    json.dumps(depends_on_val, ensure_ascii=False),
                    assigned_val,
                    last_report_sql,
                    float(record.get("created_at") or time.time()),
                    float(record.get("updated_at") or time.time()),
                ),
            )

    def record_observation(
        self,
        run_id: int,
        record: Mapping[str, Any],
        *,
        file_path: str | None = None,
        function_name: str | None = None,
        lines: str | None = None,
        conclusion: str | None = None,
        evidence: Iterable[str] | None = None,
        source_work_item: str | None = None,
    ) -> None:
        """Persist one shared observation; duplicate ids collapse in place."""
        file_path_val = str(
            file_path
            if file_path is not None
            else (record.get("file_path") or record.get("file") or "")
        )
        raw_fn = (
            function_name
            if function_name is not None
            else (
                record.get("function_name")
                if "function_name" in record
                else record.get("function")
            )
        )
        function_name_val = str(raw_fn) if raw_fn is not None else None
        raw_lines = lines if lines is not None else record.get("lines")
        lines_val = str(raw_lines) if raw_lines is not None else None
        conclusion_val = str(
            conclusion if conclusion is not None else (record.get("conclusion") or "")
        )
        if evidence is not None:
            evidence_val = [str(item) for item in evidence]
        else:
            raw_evidence = record.get("evidence")
            if isinstance(raw_evidence, str):
                evidence_val = [raw_evidence] if raw_evidence else []
            elif isinstance(raw_evidence, (list, tuple)):
                evidence_val = [str(item) for item in raw_evidence]
            else:
                evidence_val = []
        raw_source = (
            source_work_item
            if source_work_item is not None
            else record.get("source_work_item")
        )
        source_work_item_val = str(raw_source) if raw_source is not None else None
        kind_val = str(record["kind"])

        raw_obs_id = record.get("observation_id")
        if raw_obs_id:
            observation_id_val = str(raw_obs_id)
        else:
            observation_id_val = compute_observation_id(
                run_id, file_path_val, function_name_val, kind_val, conclusion_val
            )

        intent_id_val = str(record.get("intent_id") or source_work_item_val or "")
        subject_type_val = str(
            record.get("subject_type") or ("file" if file_path_val else "")
        )
        subject_id_val = str(record.get("subject_id") or file_path_val or "")

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO observations (
                    run_id, observation_id, intent_id, subject_type, subject_id,
                    kind, payload, file_path, function_name, lines, conclusion,
                    evidence, source_work_item, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, observation_id) DO UPDATE SET
                    payload = excluded.payload,
                    file_path = excluded.file_path,
                    function_name = excluded.function_name,
                    lines = excluded.lines,
                    conclusion = excluded.conclusion,
                    evidence = excluded.evidence,
                    source_work_item = excluded.source_work_item
                """,
                (
                    run_id,
                    observation_id_val,
                    intent_id_val,
                    subject_type_val,
                    subject_id_val,
                    kind_val,
                    json.dumps(
                        record.get("payload") or {}, ensure_ascii=False, sort_keys=True
                    ),
                    file_path_val,
                    function_name_val,
                    lines_val,
                    conclusion_val,
                    json.dumps(evidence_val, ensure_ascii=False),
                    source_work_item_val,
                    float(record.get("created_at") or time.time()),
                ),
            )

    @staticmethod
    def _decode_observation_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["payload"] = _loads_json_dict(item.get("payload"))
        item["evidence"] = _loads_json_list(item.get("evidence"))
        return item

    def list_observations(self, run_id: int) -> list[dict[str, Any]]:
        """Return all observations recorded for a run in deterministic order."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM observations
                WHERE run_id = ?
                ORDER BY file_path, COALESCE(function_name, ''), observation_id
                """,
                (run_id,),
            ).fetchall()
        return [self._decode_observation_row(row) for row in rows]

    def observations_for_file(
        self, run_id: int, file_path: str
    ) -> list[dict[str, Any]]:
        """Return all observations recorded for a specific source file in a run."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM observations
                WHERE run_id = ? AND file_path = ?
                ORDER BY COALESCE(function_name, ''), observation_id
                """,
                (run_id, str(file_path)),
            ).fetchall()
        return [self._decode_observation_row(row) for row in rows]

    def record_work_edge(
        self,
        run_id: int,
        src_type: str,
        src_id: str,
        dst_type: str,
        dst_id: str,
        relation: str,
    ) -> None:
        """Insert a directed edge in the run work graph; duplicates are ignored."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO work_edges (
                    run_id, src_type, src_id, dst_type, dst_id, relation
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(src_type),
                    str(src_id),
                    str(dst_type),
                    str(dst_id),
                    str(relation),
                ),
            )

    def list_work_edges(
        self,
        run_id: int,
        *,
        src_id: str | None = None,
        dst_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """List directed work-graph edges for a run with optional endpoint filters."""
        clauses = ["run_id = ?"]
        params: list[Any] = [run_id]
        if src_id is not None:
            clauses.append("src_id = ?")
            params.append(str(src_id))
        if dst_id is not None:
            clauses.append("dst_id = ?")
            params.append(str(dst_id))
        where = " AND ".join(clauses)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT run_id, src_type, src_id, dst_type, dst_id, relation
                FROM work_edges
                WHERE {where}
                ORDER BY src_type, src_id, relation, dst_type, dst_id
                """,
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def list_planner_intents(self, run_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM intents WHERE run_id = ? ORDER BY stage, intent_id",
                (run_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["payload"] = _loads_json_dict(item.get("payload"))
            result.append(item)
        return result

    def list_planner_decisions(self, run_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM planner_decisions WHERE run_id = ? "
                "ORDER BY created_at, id",
                (run_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["intent_ids"] = _loads_json_list(item.get("intent_ids"))
            item["suppressed"] = _loads_json_list(item.get("suppressed"))
            item["budget"] = _loads_json_dict(item.get("budget"))
            raw_trigger = item.get("trigger")
            if isinstance(raw_trigger, str):
                with contextlib.suppress(ValueError):
                    parsed_trigger = json.loads(raw_trigger)
                    if isinstance(parsed_trigger, (dict, list)):
                        item["trigger"] = parsed_trigger
            result.append(item)
        return result

    def list_work_items(self, run_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM work_items WHERE run_id = ? ORDER BY stage, id",
                (run_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["artifacts"] = _loads_json_list(item.get("artifacts"))
            item["depends_on"] = _loads_json_list(item.get("depends_on"))
            raw_report = item.get("last_report")
            if isinstance(raw_report, str):
                with contextlib.suppress(ValueError):
                    parsed_report = json.loads(raw_report)
                    if isinstance(parsed_report, (dict, list)):
                        item["last_report"] = parsed_report
            result.append(item)
        return result

    def get_planner_replay_bundle(
        self, run_id: int
    ) -> dict[str, list[dict[str, Any]]]:
        """Return decisions, intents, and work items for replaying one run atomically."""
        with self._connect() as conn:
            decision_rows = conn.execute(
                "SELECT * FROM planner_decisions WHERE run_id = ? "
                "ORDER BY created_at, id",
                (run_id,),
            ).fetchall()
            intent_rows = conn.execute(
                "SELECT * FROM intents WHERE run_id = ? ORDER BY stage, intent_id",
                (run_id,),
            ).fetchall()
            work_item_rows = conn.execute(
                "SELECT * FROM work_items WHERE run_id = ? ORDER BY stage, id",
                (run_id,),
            ).fetchall()

        decisions = []
        for row in decision_rows:
            item = dict(row)
            item["intent_ids"] = _loads_json_list(item.get("intent_ids"))
            item["suppressed"] = _loads_json_list(item.get("suppressed"))
            item["budget"] = _loads_json_dict(item.get("budget"))
            raw_trigger = item.get("trigger")
            if isinstance(raw_trigger, str):
                with contextlib.suppress(ValueError):
                    parsed_trigger = json.loads(raw_trigger)
                    if isinstance(parsed_trigger, (dict, list)):
                        item["trigger"] = parsed_trigger
            decisions.append(item)

        intents = []
        for row in intent_rows:
            item = dict(row)
            item["payload"] = _loads_json_dict(item.get("payload"))
            intents.append(item)

        work_items = []
        for row in work_item_rows:
            item = dict(row)
            item["artifacts"] = _loads_json_list(item.get("artifacts"))
            item["depends_on"] = _loads_json_list(item.get("depends_on"))
            raw_report = item.get("last_report")
            if isinstance(raw_report, str):
                with contextlib.suppress(ValueError):
                    parsed_report = json.loads(raw_report)
                    if isinstance(parsed_report, (dict, list)):
                        item["last_report"] = parsed_report
            work_items.append(item)

        return {
            "decisions": decisions,
            "intents": intents,
            "work_items": work_items,
        }

    # ── HITL outbox & per-intent metrics (P3) ──────────────────────────

    @staticmethod
    def _decode_outbox_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["payload"] = _loads_json_dict(item.get("payload"))
        raw_result = item.get("result")
        if isinstance(raw_result, str):
            with contextlib.suppress(ValueError):
                item["result"] = json.loads(raw_result)
        return item

    @staticmethod
    def _fetch_outbox_row(
        conn: sqlite3.Connection, run_id: int, action_key: str
    ) -> sqlite3.Row | None:
        return conn.execute(
            """
            SELECT * FROM outbox_actions
            WHERE run_id = ? AND action_id = ?
            """,
            (run_id, action_key),
        ).fetchone()

    def enqueue_outbox_action(
        self, run_id: int, record: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Insert one pending outbox action; idempotent on ``(run_id, action_id)``.

        Existing rows (including approved, rejected, executed, or failed ones)
        are never reset back to ``pending``.
        """
        action_id = str(record["action_id"]).strip()
        if not action_id:
            raise ValueError("action_id must be non-empty")
        action_kind = str(record["action_kind"]).strip()
        if not action_kind:
            raise ValueError("action_kind must be non-empty")
        target = str(record["target"])
        raw_work_item = record.get("work_item_id")
        work_item_id = str(raw_work_item) if raw_work_item is not None else None
        payload_raw = record.get("payload")
        if payload_raw is None:
            payload_sql = "{}"
        elif isinstance(payload_raw, str):
            payload_sql = payload_raw
        else:
            payload_sql = json.dumps(
                payload_raw, ensure_ascii=False, sort_keys=True
            )
        now = time.time()
        created_at = float(record.get("created_at") or now)
        updated_at = float(record.get("updated_at") or now)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO outbox_actions (
                    run_id, action_id, work_item_id, action_kind, target,
                    payload, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (
                    run_id,
                    action_id,
                    work_item_id,
                    action_kind,
                    target,
                    payload_sql,
                    created_at,
                    updated_at,
                ),
            )
            row = self._fetch_outbox_row(conn, run_id, action_id)
        assert row is not None
        return self._decode_outbox_row(row)

    def get_outbox_action(
        self, run_id: int, action_id: str
    ) -> dict[str, Any] | None:
        """Fetch one persisted outbox action by ``(run_id, action_id)``."""
        with self._connect() as conn:
            row = self._fetch_outbox_row(conn, run_id, str(action_id))
        return self._decode_outbox_row(row) if row is not None else None

    def list_outbox_actions(
        self, run_id: int, *, status: str | None = None
    ) -> list[dict[str, Any]]:
        """List outbox actions for a run, optionally filtered by status."""
        clauses = ["run_id = ?"]
        params: list[Any] = [run_id]
        if status is not None:
            clauses.append("status = ?")
            params.append(str(status))
        where = " AND ".join(clauses)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM outbox_actions
                WHERE {where}
                ORDER BY created_at, id
                """,
                params,
            ).fetchall()
        return [self._decode_outbox_row(row) for row in rows]

    def decide_outbox_action(
        self,
        run_id: int,
        action_id: str,
        *,
        decision: str,
        reviewer: str,
        note: str = "",
    ) -> dict[str, Any]:
        """Approve or reject a pending outbox action.

        Only transitions from ``pending`` to ``approved`` or ``rejected`` are
        permitted; any other state or invalid decision raises ``ValueError``.
        """
        if decision not in {"approved", "rejected"}:
            raise ValueError(
                f"Invalid outbox decision {decision!r}; expected 'approved' or 'rejected'"
            )
        action_key = str(action_id)
        now = time.time()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE outbox_actions
                SET status = ?, reviewer = ?, decision_note = ?, updated_at = ?
                WHERE run_id = ? AND action_id = ? AND status = 'pending'
                """,
                (decision, str(reviewer), str(note), now, run_id, action_key),
            )
            if cursor.rowcount == 0:
                existing = self._fetch_outbox_row(conn, run_id, action_key)
                if existing is None:
                    raise ValueError(
                        f"Outbox action not found: run_id={run_id}, action_id={action_key!r}"
                    )
                raise ValueError(
                    f"Cannot transition outbox action {action_key!r} from "
                    f"{existing['status']!r} to {decision!r}; expected 'pending'"
                )
            row = self._fetch_outbox_row(conn, run_id, action_key)
        assert row is not None
        return self._decode_outbox_row(row)

    def claim_outbox_action(
        self,
        run_id: int,
        action_id: str,
    ) -> dict[str, Any] | None:
        """Atomically claim an ``approved`` outbox action for execution.

        Transitions ``approved`` -> ``executing`` via a single conditional
        UPDATE so concurrent callers cannot double-execute the same action.
        Returns the claimed row, or ``None`` if not currently ``approved``.
        """
        action_key = str(action_id)
        now = time.time()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE outbox_actions
                SET status = 'executing', updated_at = ?
                WHERE run_id = ? AND action_id = ? AND status = 'approved'
                """,
                (now, run_id, action_key),
            )
            if cursor.rowcount == 0:
                return None
            row = self._fetch_outbox_row(conn, run_id, action_key)
        return self._decode_outbox_row(row) if row is not None else None

    def mark_outbox_executed(
        self,
        run_id: int,
        action_id: str,
        *,
        status: str = "executed",
        result: Any = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Record execution outcome for an approved/executing outbox action.

        Only transitions from ``approved`` or ``executing`` to ``executed`` or
        ``failed`` are permitted; any other state or status raises ``ValueError``.
        """
        if status not in {"executed", "failed"}:
            raise ValueError(
                f"Invalid outbox execution status {status!r}; expected 'executed' or 'failed'"
            )
        action_key = str(action_id)
        result_sql = (
            None
            if result is None
            else json.dumps(result, ensure_ascii=False, sort_keys=True)
        )
        error_sql = None if error is None else str(error)
        now = time.time()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE outbox_actions
                SET status = ?, result = ?, error = ?, updated_at = ?
                WHERE run_id = ? AND action_id = ? AND status IN ('approved', 'executing')
                """,
                (status, result_sql, error_sql, now, run_id, action_key),
            )
            if cursor.rowcount == 0:
                existing = self._fetch_outbox_row(conn, run_id, action_key)
                if existing is None:
                    raise ValueError(
                        f"Outbox action not found: run_id={run_id}, action_id={action_key!r}"
                    )
                raise ValueError(
                    f"Cannot mark outbox action {action_key!r} as {status!r} from "
                    f"{existing['status']!r}; expected 'approved' or 'executing'"
                )
            row = self._fetch_outbox_row(conn, run_id, action_key)
        assert row is not None
        return self._decode_outbox_row(row)

    def record_intent_metrics(
        self, run_id: int, record: Mapping[str, Any]
    ) -> None:
        """Insert or update per-intent cost/latency metrics; idempotent on ``(run_id, intent_id)``."""
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO intent_metrics (
                    run_id, intent_id, work_item_id, kind, stage, model,
                    status, latency_ms, input_tokens, output_tokens, cost_usd,
                    created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_id, intent_id) DO UPDATE SET
                    work_item_id = excluded.work_item_id,
                    kind = excluded.kind,
                    stage = excluded.stage,
                    model = excluded.model,
                    status = excluded.status,
                    latency_ms = excluded.latency_ms,
                    input_tokens = excluded.input_tokens,
                    output_tokens = excluded.output_tokens,
                    cost_usd = excluded.cost_usd
                """,
                (
                    run_id,
                    str(record["intent_id"]),
                    str(record.get("work_item_id") or ""),
                    str(record.get("kind") or ""),
                    int(record.get("stage") or 0),
                    str(record.get("model") or ""),
                    str(record.get("status") or ""),
                    float(record.get("latency_ms") or 0.0),
                    int(record.get("input_tokens") or 0),
                    int(record.get("output_tokens") or 0),
                    float(record.get("cost_usd") or 0.0),
                    float(record.get("created_at") or time.time()),
                ),
            )

    def list_intent_metrics(self, run_id: int) -> list[dict[str, Any]]:
        """Return all per-intent metric rows for a run in deterministic order."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM intent_metrics
                WHERE run_id = ?
                ORDER BY stage, created_at, id
                """,
                (run_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def summarize_intent_metrics_by_model(
        self, run_id: int
    ) -> dict[str, dict[str, Any]]:
        """Aggregate intent counts, latency, tokens, and USD cost grouped by model."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    model,
                    COUNT(*) AS intents,
                    COALESCE(SUM(latency_ms), 0.0) AS total_latency_ms,
                    COALESCE(SUM(input_tokens), 0) AS input_tokens,
                    COALESCE(SUM(output_tokens), 0) AS output_tokens,
                    COALESCE(SUM(cost_usd), 0.0) AS cost_usd
                FROM intent_metrics
                WHERE run_id = ?
                GROUP BY model
                ORDER BY model
                """,
                (run_id,),
            ).fetchall()
        return {
            str(row["model"]): {
                "intents": int(row["intents"]),
                "total_latency_ms": float(row["total_latency_ms"]),
                "input_tokens": int(row["input_tokens"]),
                "output_tokens": int(row["output_tokens"]),
                "cost_usd": float(row["cost_usd"]),
            }
            for row in rows
        }
