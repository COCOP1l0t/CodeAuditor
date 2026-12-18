"""SQLite schema initialization and incremental migration mixin for :class:`AuditStore`."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time
from typing import TYPE_CHECKING

from .db_constants import (
    _POC_BACKFILL_OUTPUT_LIKE,
    DISCLOSURE_REVIEW_STATUSES,
    RUN_IMPORTED,
    RUN_KIND_MAINTENANCE,
)
from .db_schema import (
    _DISCLOSED_BUGS_V2_SCHEMA,
    _OBSERVATIONS_EXTRA_COLUMNS,
    _PLANNER_DECISIONS_EXTRA_COLUMNS,
    _RUN_EXTRA_COLUMNS,
    _SCHEMA,
    _WORK_EDGES_EXTRA_COLUMNS,
    _WORK_ITEMS_EXTRA_COLUMNS,
)
from .disclosures import build_dedupe_key
from .logger import get_logger
from .repos import capture_repo_identity

logger = get_logger("db")


class _MigrationStoreMixin:
    """SQLite schema setup, table migrations, and historical identity backfills."""

    if TYPE_CHECKING:
        def _connect(self) -> contextlib.AbstractContextManager[sqlite3.Connection]: ...
        def _clear_nonconfirmed_cve_links(self, conn: sqlite3.Connection) -> None: ...
        def _purge_expired_disclosures(
            self,
            conn: sqlite3.Connection,
            now: float,
            identities: set[tuple[str, str]] | None = None,
        ) -> int: ...
        def set_run_identity(self, run_id: int, identity: dict) -> None: ...

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(_SCHEMA)
            # Authentication is intentionally not part of CodeAuditor. Drop
            # credentials and bearer sessions left by older releases so the
            # account/password system cannot remain usable after an upgrade.
            conn.executescript(
                """
                DROP TABLE IF EXISTS sessions;
                DROP TABLE IF EXISTS users;
                """
            )
            existing = {
                row[1] for row in conn.execute("PRAGMA table_info(runs)").fetchall()
            }
            duration_missing = "duration_seconds" not in existing
            active_started_missing = "active_started_at" not in existing
            duration_known_missing = "duration_known" not in existing
            backends_used_missing = "backends_used" not in existing
            for column, ddl in _RUN_EXTRA_COLUMNS.items():
                if column not in existing:
                    conn.execute(f"ALTER TABLE runs ADD COLUMN {ddl}")
            # The PoC recovery command predates explicit run kinds. Reapply
            # this stable classification on every open so an older backfill
            # process sharing a newly migrated database cannot create an
            # audit-looking maintenance row.
            conn.execute(
                "UPDATE runs SET run_kind = ? "
                "WHERE output_dir LIKE ? AND run_kind != ?",
                (
                    RUN_KIND_MAINTENANCE,
                    _POC_BACKFILL_OUTPUT_LIKE,
                    RUN_KIND_MAINTENANCE,
                ),
            )
            # Preserve the original backend for pre-history rows. New runs
            # append only when an agent invocation actually starts, matching
            # models_used semantics.
            if backends_used_missing and "backend" in existing:
                legacy_backends = conn.execute(
                    "SELECT id, backend FROM runs"
                ).fetchall()
                conn.executemany(
                    "UPDATE runs SET backends_used = ? WHERE id = ?",
                    [
                        (
                            json.dumps([str(row["backend"])], ensure_ascii=False)
                            if row["backend"]
                            else "[]",
                            row["id"],
                        )
                        for row in legacy_backends
                    ],
                )
            # Existing terminal runs only have wall-clock timestamps. Retain
            # that raw migration baseline for diagnostics, but mark every
            # pre-accounting row unknown so the API/UI never presents it as an
            # accurate active duration. A legacy running row likewise has no
            # recoverable session start because started_at may predate pauses.
            if duration_missing and {"started_at", "ended_at"} <= existing:
                conn.execute(
                    """
                    UPDATE runs
                    SET duration_seconds = CASE
                        WHEN status = ? THEN 0
                        WHEN started_at IS NOT NULL AND ended_at IS NOT NULL
                        THEN MAX(0, ended_at - started_at)
                        ELSE 0
                    END
                    """,
                    (RUN_IMPORTED,),
                )
            if active_started_missing:
                conn.execute("UPDATE runs SET active_started_at = NULL")
            if duration_known_missing:
                conn.execute("UPDATE runs SET duration_known = 0")
            poc_existing = {
                row[1] for row in conn.execute("PRAGMA table_info(pocs)").fetchall()
            }
            if "trigger_graph_path" not in poc_existing:
                conn.execute("ALTER TABLE pocs ADD COLUMN trigger_graph_path TEXT")
            if "asan_report_path" not in poc_existing:
                conn.execute("ALTER TABLE pocs ADD COLUMN asan_report_path TEXT")
            disclosure_existing = {
                row[1]
                for row in conn.execute("PRAGMA table_info(disclosures)").fetchall()
            }
            if "trigger_graph_path" not in disclosure_existing:
                conn.execute(
                    "ALTER TABLE disclosures ADD COLUMN trigger_graph_path TEXT"
                )
            if "asan_report_path" not in disclosure_existing:
                conn.execute("ALTER TABLE disclosures ADD COLUMN asan_report_path TEXT")
            if "discovered_path" in existing:
                conn.execute("ALTER TABLE runs DROP COLUMN discovered_path")
            disclosed_existing = {
                row[1]
                for row in conn.execute("PRAGMA table_info(disclosed_bugs)").fetchall()
            }
            if "source_html" in disclosed_existing:
                if "artifact_links" not in disclosed_existing:
                    conn.execute(
                        "ALTER TABLE disclosed_bugs ADD COLUMN "
                        "artifact_links TEXT NOT NULL DEFAULT '[]'"
                    )
                self._migrate_disclosed_bugs(conn)
            disclosed_existing = {
                row[1]
                for row in conn.execute("PRAGMA table_info(disclosed_bugs)").fetchall()
            }
            if "deleted_at" not in disclosed_existing:
                conn.execute("ALTER TABLE disclosed_bugs ADD COLUMN deleted_at REAL")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_disclosed_deleted "
                "ON disclosed_bugs(deleted_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_runs_target_key ON runs(target_key)"
            )
            for table_name, extra_columns in (
                ("work_items", _WORK_ITEMS_EXTRA_COLUMNS),
                ("planner_decisions", _PLANNER_DECISIONS_EXTRA_COLUMNS),
                ("observations", _OBSERVATIONS_EXTRA_COLUMNS),
                ("work_edges", _WORK_EDGES_EXTRA_COLUMNS),
            ):
                table_existing = {
                    row[1]
                    for row in conn.execute(
                        f"PRAGMA table_info({table_name})"
                    ).fetchall()
                }
                for column, ddl in extra_columns.items():
                    if column not in table_existing:
                        conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {ddl}")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_work_items_run_status "
                "ON work_items(run_id, status)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_observations_run_file "
                "ON observations(run_id, file_path)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_work_edges_src "
                "ON work_edges(run_id, src_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_work_edges_dst "
                "ON work_edges(run_id, dst_id)"
            )
            conn.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_work_edges_unique "
                "ON work_edges(run_id, src_type, src_id, dst_type, dst_id, relation)"
            )
            self._clear_nonconfirmed_cve_links(conn)
            self._purge_expired_disclosures(conn, time.time())

    @staticmethod
    def _migrate_disclosed_bugs(conn: sqlite3.Connection) -> None:
        """Collapse legacy file-backed rows into one database-owned record."""
        rows = conn.execute("SELECT * FROM disclosed_bugs").fetchall()
        grouped: dict[tuple[str, str], list[sqlite3.Row]] = {}
        for row in rows:
            key = (str(row["project"] or ""), str(row["dedupe_key"] or ""))
            if key[0] and key[1]:
                grouped.setdefault(key, []).append(row)

        conn.execute("DROP TABLE IF EXISTS disclosed_bugs_v2")
        conn.execute(_DISCLOSED_BUGS_V2_SCHEMA)

        def artifact_score(row: sqlite3.Row) -> tuple[int, float, int]:
            try:
                artifacts = json.loads(row["artifact_links"] or "[]")
            except (json.JSONDecodeError, TypeError):
                artifacts = []
            existing_files = sum(
                1
                for artifact in artifacts
                if isinstance(artifact, dict)
                and os.path.isfile(str(artifact.get("path") or ""))
            )
            return (
                existing_files,
                float(row["updated_at"] or 0),
                int(row["id"] or 0),
            )

        for project, dedupe_key in sorted(grouped):
            candidates = grouped[(project, dedupe_key)]
            chosen = max(candidates, key=artifact_score)
            status_candidates = [
                row
                for row in candidates
                if row["review_status"] in DISCLOSURE_REVIEW_STATUSES
            ]
            status_row = max(status_candidates, key=artifact_score, default=None)
            review_status = (
                str(status_row["review_status"])
                if status_row is not None
                else "unreviewed"
            )
            conn.execute(
                """
                INSERT INTO disclosed_bugs_v2 (
                    project, dedupe_key, title, location, cwe,
                    vulnerability_class, trigger, summary, repo_url,
                    audited_commit, audit_finished_date, model_backend,
                    review_status, artifact_links, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    project,
                    dedupe_key,
                    chosen["title"] or "",
                    chosen["location"] or "",
                    chosen["cwe"] or "",
                    chosen["vulnerability_class"] or "",
                    chosen["trigger"] or "",
                    chosen["summary"] or "",
                    chosen["repo_url"] or "",
                    chosen["audited_commit"] or "",
                    chosen["audit_finished_date"] or "",
                    chosen["model_backend"] or "",
                    review_status,
                    chosen["artifact_links"] or "[]",
                    chosen["updated_at"] or time.time(),
                ),
            )

        conn.execute("DROP TABLE disclosed_bugs")
        conn.execute("ALTER TABLE disclosed_bugs_v2 RENAME TO disclosed_bugs")
        conn.execute(
            "CREATE INDEX idx_disclosed_status ON disclosed_bugs(review_status)"
        )
        conn.execute("CREATE INDEX idx_disclosed_project ON disclosed_bugs(project)")

    def _backfill_identities(self) -> None:
        """Best-effort identity capture for rows recorded before it existed."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT id, target FROM runs WHERE target_key = ''"
                ).fetchall()
            for row in rows:
                identity = capture_repo_identity(row["target"])
                if identity["commit"]:
                    self.set_run_identity(row["id"], identity)
        except Exception:
            # Identity backfill must never break store initialization.
            pass

    def _backfill_vulnerability_dedupe_keys(self) -> None:
        """Rebuild legacy vulnerability keys with the run's repository URL."""
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT v.id, v.raw_json, v.dedupe_key, r.repo_url
                    FROM vulnerabilities v
                    JOIN runs r ON r.id = v.run_id
                    """
                ).fetchall()
                updates = []
                for row in rows:
                    try:
                        raw = json.loads(row["raw_json"])
                        if not isinstance(raw, dict):
                            continue
                        dedupe_key = build_dedupe_key(
                            raw, repo_url=row["repo_url"] or ""
                        )
                    except (TypeError, json.JSONDecodeError):
                        continue
                    if dedupe_key != row["dedupe_key"]:
                        updates.append((dedupe_key, row["id"]))
                conn.executemany(
                    "UPDATE vulnerabilities SET dedupe_key = ? WHERE id = ?",
                    updates,
                )
        except Exception:
            # A compatibility migration must never prevent opening the history DB.
            pass
