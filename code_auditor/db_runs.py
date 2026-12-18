"""Run lifecycle, artifact persistence, and analysis-unit store mixin for :class:`AuditStore`."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .config import AuditConfig
from .db_constants import (
    _POC_BACKFILL_OUTPUT_LIKE,
    _POC_BACKFILL_OUTPUT_SUFFIX,
    RUN_CANCELLED,
    RUN_DONE,
    RUN_FAILED,
    RUN_IMPORTED,
    RUN_KIND_AUDIT,
    RUN_KIND_MAINTENANCE,
    RUN_KINDS,
    RUN_RUNNING,
    RUN_STATUSES,
    RUN_SUPERSEDED,
)
from .db_scan import (
    _as_list,
    _find_output_dirs,
    _map_repo_target,
    _parse_output_dir_date,
    _run_project,
    compute_target_key,
    scan_output_dir,
)
from .logger import get_logger
from .poc_artifacts import resolve_stage5_report_path
from .repos import DEFAULT_REPOS_DIR, capture_repo_identity, list_cloned_repos
from .reproduction_status import REPRODUCED_STATUSES
from .utils import (
    is_nonfatal_sandbox_cleanup_error,
    natural_sort_key,
    path_is_within,
)

logger = get_logger("db")


class _RunStoreMixin:
    """SQLite persistence mixin for audit runs, artifact indexing, and analysis units."""

    if TYPE_CHECKING:
        managed_results_dir: str | None
        def _connect(self) -> contextlib.AbstractContextManager[sqlite3.Connection]: ...
        def purge_expired_disclosures(self, *, now: float | None = None) -> int: ...
        @staticmethod
        def _sync_disclosures_from_run(
            conn: sqlite3.Connection,
            run_id: int,
            output_dir: str,
            *,
            vuln_id: str | None = None,
        ) -> None: ...

    def set_run_identity(self, run_id: int, identity: dict) -> None:
        """Store the repo identity (repo name, commit, submodule commits)."""
        target_key = compute_target_key(identity)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE runs SET repo_name = ?, repo_url = ?, branch = ?,
                    "commit" = ?, dirty = ?, submodules = ?, target_key = ?
                WHERE id = ?
                """,
                (
                    identity.get("repo_name") or "",
                    identity.get("repo_url") or "",
                    identity.get("branch") or "",
                    identity.get("commit") or "",
                    1 if identity.get("dirty") else 0,
                    json.dumps(identity.get("submodules") or [], ensure_ascii=False),
                    target_key,
                    run_id,
                ),
            )
            conn.execute(
                "UPDATE analysis_units SET target_key = ? WHERE run_id = ?",
                (target_key, run_id),
            )

    def create_run(
        self,
        config: AuditConfig,
        status: str = RUN_RUNNING,
        started_at: float | None = None,
        *,
        run_kind: str = RUN_KIND_AUDIT,
    ) -> int:
        if run_kind not in RUN_KINDS:
            raise ValueError(f"Unsupported run kind: {run_kind}")
        active_started_at = started_at if status == RUN_RUNNING else None
        duration_known = 0 if status == RUN_IMPORTED else 1
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO runs (
                    target, output_dir, wiki_path,
                    backend, model, max_parallel, target_au_count, full_analysis,
                    log_level, status, run_kind, started_at, active_started_at,
                    duration_known, created_at, backends_used
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    config.target,
                    config.output_dir,
                    config.wiki_path,
                    config.backend,
                    config.model,
                    config.max_parallel,
                    config.target_au_count,
                    int(config.full_analysis),
                    config.log_level,
                    status,
                    run_kind,
                    started_at,
                    active_started_at,
                    duration_known,
                    time.time(),
                    json.dumps(config.backends_used, ensure_ascii=False),
                ),
            )
            assert cursor.lastrowid is not None
            return int(cursor.lastrowid)

    def update_running_run_usage(
        self,
        run_id: int,
        usage_stats: Mapping[str, float],
    ) -> bool:
        """Persist partial token/cost accounting while a run is still active."""
        with self._connect() as conn:
            cursor = conn.execute(
                "UPDATE runs SET usage_stats = ? WHERE id = ? AND status = ?",
                (
                    json.dumps(dict(usage_stats), ensure_ascii=False),
                    run_id,
                    RUN_RUNNING,
                ),
            )
        return bool(cursor.rowcount)

    def finish_run(
        self,
        run_id: int,
        status: str,
        error: str = "",
        ended_at: float | None = None,
        backends_used: list[str] | None = None,
        models_used: list[str] | None = None,
        usage_stats: dict[str, float] | None = None,
        warning: str | None = None,
    ) -> None:
        finished_at = time.time() if ended_at is None else ended_at
        with self._connect() as conn:
            row = conn.execute(
                "SELECT target, output_dir, target_key FROM runs WHERE id = ?",
                (run_id,),
            ).fetchone()
        if row and not row["target_key"]:
            # Captured at the end of the audit, i.e. after stage 0's git pull:
            # the identity pins the exact code that was audited.
            identity = capture_repo_identity(row["target"])
            if identity["commit"]:
                self.set_run_identity(run_id, identity)
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE runs
                SET status = ?, error = ?, ended_at = ?,
                    duration_seconds = MAX(0, COALESCE(duration_seconds, 0)) +
                        CASE WHEN active_started_at IS NOT NULL
                             THEN MAX(0, ? - active_started_at)
                             ELSE 0 END,
                    active_started_at = NULL
                WHERE id = ?
                """,
                (status, error, finished_at, finished_at, run_id),
            )
            if backends_used is not None:
                conn.execute(
                    "UPDATE runs SET backends_used = ? WHERE id = ?",
                    (json.dumps(backends_used, ensure_ascii=False), run_id),
                )
            if models_used is not None:
                conn.execute(
                    "UPDATE runs SET models_used = ? WHERE id = ?",
                    (json.dumps(models_used, ensure_ascii=False), run_id),
                )
            if usage_stats is not None:
                conn.execute(
                    "UPDATE runs SET usage_stats = ? WHERE id = ?",
                    (json.dumps(usage_stats, ensure_ascii=False), run_id),
                )
            if warning is not None:
                conn.execute(
                    "UPDATE runs SET warning = ? WHERE id = ?",
                    (warning, run_id),
                )
        if row and row["output_dir"]:
            self.persist_artifacts(run_id, row["output_dir"])

    @staticmethod
    def _maintenance_report_path(output_dir: str, value: object) -> str | None:
        """Resolve a Stage 5 report for either a reproduced or FP outcome."""
        return resolve_stage5_report_path(
            output_dir, value, allow_false_positive=True
        )

    def repair_maintenance_statuses(self, *, apply: bool = False) -> dict[str, Any]:
        """Reconcile stale PoC-backfill lifecycle rows using later evidence.

        A maintenance row is only marked ``superseded`` when a later clean
        maintenance run at the same repository commit has a registered Stage 5
        outcome for every vulnerability in the old row. This preserves failed
        attempts as history while removing them from the actionable failure
        queue. A completed run whose sole error is the Docker "removal already
        in progress" race is normalized to ``done`` with a separate warning
        after its affected PoC report is confirmed on disk.

        The default is a read-only plan. ``apply=True`` performs one atomic
        update and returns the same plan with ``applied`` set to true.
        """
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, target, output_dir, status, error, warning, target_key,
                       "commit"
                FROM runs
                WHERE run_kind = ? OR output_dir LIKE ?
                ORDER BY id
                """,
                (RUN_KIND_MAINTENANCE, _POC_BACKFILL_OUTPUT_LIKE),
            ).fetchall()

            run_data: dict[int, dict[str, Any]] = {}
            for row in rows:
                run_id = int(row["id"])
                vuln_ids = {
                    str(item[0])
                    for item in conn.execute(
                        "SELECT vuln_id FROM vulnerabilities WHERE run_id = ?",
                        (run_id,),
                    ).fetchall()
                    if item[0]
                }
                poc_rows = conn.execute(
                    "SELECT vuln_id, report_path FROM pocs WHERE run_id = ?",
                    (run_id,),
                ).fetchall()
                run_data[run_id] = {
                    "row": row,
                    "vuln_ids": vuln_ids,
                    "pocs": {
                        str(item["vuln_id"]): item["report_path"] for item in poc_rows
                    },
                }

            clean_later: dict[int, list[tuple[int, set[str]]]] = {}
            for run_id, data in run_data.items():
                row = data["row"]
                if row["status"] not in {
                    RUN_FAILED,
                    RUN_DONE,
                    RUN_SUPERSEDED,
                }:
                    continue
                identity = (
                    str(row["target"] or ""),
                    str(row["commit"] or ""),
                )
                for later_id, later in run_data.items():
                    if later_id <= run_id:
                        continue
                    later_row = later["row"]
                    later_identity = (
                        str(later_row["target"] or ""),
                        str(later_row["commit"] or ""),
                    )
                    if later_identity != identity:
                        continue
                    if (
                        later_row["status"] != RUN_DONE
                        or str(later_row["error"] or "").strip()
                    ):
                        continue
                    clean_later.setdefault(run_id, []).append(
                        (later_id, set(later["pocs"]))
                    )

            changes: list[dict[str, Any]] = []
            for run_id, data in run_data.items():
                row = data["row"]
                status = str(row["status"] or "")
                error = str(row["error"] or "").strip()
                if not error or status not in {RUN_FAILED, RUN_DONE}:
                    continue
                vuln_ids = data["vuln_ids"]
                superseded_by = next(
                    (
                        later_id
                        for later_id, covered in clean_later.get(run_id, [])
                        if vuln_ids and vuln_ids <= covered
                    ),
                    None,
                )
                if superseded_by is not None:
                    changes.append(
                        {
                            "run_id": run_id,
                            "from_status": status,
                            "to_status": RUN_SUPERSEDED,
                            "superseded_by": superseded_by,
                            "warning": (
                                f"Superseded by Run #{superseded_by}. "
                                f"Original error: {error}"
                            ),
                        }
                    )
                    continue

                # Docker's asynchronous removal race is non-fatal when the
                # affected task already left a valid report. Do not hide any
                # other task error behind this normalization.
                if status == RUN_DONE and is_nonfatal_sandbox_cleanup_error(error):
                    affected = error.split(":", 1)[0].strip().split("/")[-1]
                    if self._maintenance_report_path(
                        str(row["output_dir"] or ""), data["pocs"].get(affected)
                    ):
                        changes.append(
                            {
                                "run_id": run_id,
                                "from_status": status,
                                "to_status": RUN_DONE,
                                "warning": f"Non-fatal cleanup warning: {error}",
                            }
                        )

            if apply and changes:
                conn.execute("BEGIN IMMEDIATE")
                for change in changes:
                    conn.execute(
                        "UPDATE runs SET status = ?, error = '', warning = ? "
                        "WHERE id = ? AND status = ?",
                        (
                            change["to_status"],
                            change["warning"],
                            change["run_id"],
                            change["from_status"],
                        ),
                    )

        return {
            "inspected": len(rows),
            "planned": len(changes),
            "applied": bool(apply),
            "changes": changes,
            "unresolved": [
                {
                    "run_id": int(data["row"]["id"]),
                    "status": str(data["row"]["status"]),
                    "error": str(data["row"]["error"] or ""),
                }
                for data in run_data.values()
                if str(data["row"]["error"] or "").strip()
                and int(data["row"]["id"])
                not in {int(change["run_id"]) for change in changes}
            ],
        }

    def cancel_running_run(
        self,
        run_id: int,
        error: str,
        *,
        ended_at: float | None = None,
    ) -> bool:
        """Atomically make one orphaned running audit resumable."""
        finished_at = time.time() if ended_at is None else ended_at
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE runs
                SET status = ?, error = ?, ended_at = ?,
                    duration_seconds = MAX(0, COALESCE(duration_seconds, 0)) +
                        CASE WHEN active_started_at IS NOT NULL
                             THEN MAX(0, ? - active_started_at)
                             ELSE 0 END,
                    active_started_at = NULL
                WHERE id = ? AND status = ? AND run_kind = ?
                    AND output_dir NOT LIKE ?
                """,
                (
                    RUN_CANCELLED,
                    error,
                    finished_at,
                    finished_at,
                    run_id,
                    RUN_RUNNING,
                    RUN_KIND_AUDIT,
                    _POC_BACKFILL_OUTPUT_LIKE,
                ),
            )
            return cursor.rowcount == 1

    def cancel_running_runs(
        self,
        error: str,
        *,
        ended_at: float | None = None,
    ) -> list[int]:
        """Make all running rows left by a previous Web worker resumable."""
        finished_at = time.time() if ended_at is None else ended_at
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            run_ids = [
                int(row["id"])
                for row in conn.execute(
                    "SELECT id FROM runs "
                    "WHERE status = ? AND run_kind = ? "
                    "AND output_dir NOT LIKE ? ORDER BY id",
                    (
                        RUN_RUNNING,
                        RUN_KIND_AUDIT,
                        _POC_BACKFILL_OUTPUT_LIKE,
                    ),
                ).fetchall()
            ]
            if run_ids:
                conn.execute(
                    """
                    UPDATE runs
                    SET status = ?, error = ?, ended_at = ?,
                        duration_seconds = MAX(0, COALESCE(duration_seconds, 0)) +
                            CASE WHEN active_started_at IS NOT NULL
                                 THEN MAX(0, ? - active_started_at)
                                 ELSE 0 END,
                        active_started_at = NULL
                    WHERE status = ? AND run_kind = ?
                        AND output_dir NOT LIKE ?
                    """,
                    (
                        RUN_CANCELLED,
                        error,
                        finished_at,
                        finished_at,
                        RUN_RUNNING,
                        RUN_KIND_AUDIT,
                        _POC_BACKFILL_OUTPUT_LIKE,
                    ),
                )
        return run_ids

    def resume_cancelled_run(
        self,
        run_id: int,
        *,
        resumed_at: float | None = None,
        backend: str | None = None,
        model: str | None = None,
    ) -> bool:
        """Atomically move one resumable run back to the running state.

        Resumable means cancelled, failed, or done with recorded task errors
        (partial failure). The original row and ``started_at`` are preserved
        so History keeps one lifecycle for a checkpoint-resumed audit instead
        of inventing a second audit record for the same output tree. Duration
        is accumulated separately from each active session, excluding gaps.
        """
        active_started_at = time.time() if resumed_at is None else resumed_at
        with self._connect() as conn:
            if backend is None:
                cursor = conn.execute(
                    """
                    UPDATE runs
                    SET status = ?, error = '', ended_at = NULL,
                        active_started_at = ?
                    WHERE id = ? AND run_kind = ?
                        AND output_dir NOT LIKE ?
                        AND (status IN (?, ?) OR (status = ? AND error != ''))
                    """,
                    (
                        RUN_RUNNING,
                        active_started_at,
                        run_id,
                        RUN_KIND_AUDIT,
                        _POC_BACKFILL_OUTPUT_LIKE,
                        RUN_CANCELLED,
                        RUN_FAILED,
                        RUN_DONE,
                    ),
                )
            else:
                cursor = conn.execute(
                    """
                    UPDATE runs
                    SET status = ?, error = '', ended_at = NULL,
                        active_started_at = ?, backend = ?, model = ?
                    WHERE id = ? AND run_kind = ?
                        AND output_dir NOT LIKE ?
                        AND (status IN (?, ?) OR (status = ? AND error != ''))
                    """,
                    (
                        RUN_RUNNING,
                        active_started_at,
                        backend,
                        model,
                        run_id,
                        RUN_KIND_AUDIT,
                        _POC_BACKFILL_OUTPUT_LIKE,
                        RUN_CANCELLED,
                        RUN_FAILED,
                        RUN_DONE,
                    ),
                )
            return cursor.rowcount == 1

    def update_running_run_agent_settings(
        self, run_id: int, *, backend: str, model: str | None
    ) -> bool:
        """Record the backend/model selected for the active execution segment."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE runs SET backend = ?, model = ?
                WHERE id = ? AND status = ?
                """,
                (backend, model, run_id, RUN_RUNNING),
            )
            return cursor.rowcount == 1

    def update_running_run_agent_history(
        self,
        run_id: int,
        *,
        backends_used: list[str],
        models_used: list[str],
    ) -> bool:
        """Persist actual agent usage while a run is still active."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE runs SET backends_used = ?, models_used = ?
                WHERE id = ? AND status = ?
                """,
                (
                    json.dumps(backends_used, ensure_ascii=False),
                    json.dumps(models_used, ensure_ascii=False),
                    run_id,
                    RUN_RUNNING,
                ),
            )
            return cursor.rowcount == 1

    def update_run_output_dir(self, run_id: int, output_dir: str) -> None:
        """Update the output directory of an existing run.

        Used when a git-clone audit's preliminary output_dir (date-based) is
        replaced by the commit-stamped directory after cloning completes.
        """
        resolved = os.path.realpath(output_dir)
        # History read endpoints treat the stored output_dir as the file-access
        # containment root, so it must stay inside the managed results root.
        if self.managed_results_dir and not path_is_within(
            resolved, self.managed_results_dir
        ):
            raise ValueError(
                "Output directory is outside the managed results directory: "
                f"{resolved}"
            )
        with self._connect() as conn:
            conn.execute(
                "UPDATE runs SET output_dir = ? WHERE id = ?",
                (resolved, run_id),
            )

    def record_run(
        self,
        config: AuditConfig,
        status: str,
        error: str = "",
        started_at: float | None = None,
        ended_at: float | None = None,
    ) -> int:
        """Create a completed run row and scan its filesystem artifacts."""
        run_id = self.create_run(config, status=status, started_at=started_at)
        identity = capture_repo_identity(config.target)
        if identity["commit"]:
            self.set_run_identity(run_id, identity)
        finished_at = time.time() if ended_at is None else ended_at
        duration_seconds = (
            max(0.0, finished_at - started_at) if started_at is not None else 0.0
        )
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE runs
                SET error = ?, ended_at = ?, duration_seconds = ?,
                    active_started_at = NULL, backends_used = ?, models_used = ?,
                    usage_stats = ?
                WHERE id = ?
                """,
                (
                    error,
                    finished_at,
                    duration_seconds,
                    json.dumps(config.backends_used, ensure_ascii=False),
                    json.dumps(config.models_used, ensure_ascii=False),
                    json.dumps(config.usage_stats, ensure_ascii=False),
                    run_id,
                ),
            )
        self.persist_artifacts(run_id, config.output_dir)
        return run_id

    def import_output_dir(
        self,
        output_dir: str,
        target: str | None = None,
        started_at: float | None = None,
    ) -> int:
        """Backfill a run row from an existing output directory."""
        output_dir = os.path.realpath(output_dir)
        if not os.path.isdir(output_dir):
            raise ValueError(f"Output directory not found: {output_dir}")
        # Importing must never register a directory outside the managed results
        # root: history read endpoints trust the stored output_dir as the
        # containment boundary for file access.
        if self.managed_results_dir and not path_is_within(
            output_dir, self.managed_results_dir
        ):
            raise ValueError(
                "Output directory is outside the managed results directory: "
                f"{output_dir}"
            )
        target = target or os.path.dirname(output_dir)
        latest_mtime: float | None = None
        for candidate in Path(output_dir).rglob("*"):
            try:
                if not candidate.is_file():
                    continue
                mtime = candidate.stat().st_mtime
            except OSError:
                # A file can vanish between the walk and the stat; an import
                # must not fail because of a concurrent cleanup.
                continue
            if latest_mtime is None or mtime > latest_mtime:
                latest_mtime = mtime
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            # Importing the same directory twice must not create two History
            # rows (and duplicated artifact counts); reuse the existing row.
            existing = conn.execute(
                "SELECT id FROM runs WHERE output_dir = ? ORDER BY id LIMIT 1",
                (output_dir,),
            ).fetchone()
            if existing is not None:
                run_id = int(existing["id"])
                conn.execute(
                    "UPDATE runs SET ended_at = COALESCE(?, ended_at) WHERE id = ?",
                    (latest_mtime, run_id),
                )
            else:
                cursor = conn.execute(
                    """
                    INSERT INTO runs (
                        target, output_dir, status, started_at, ended_at,
                        duration_known, created_at
                    ) VALUES (?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        target,
                        output_dir,
                        RUN_IMPORTED,
                        started_at,
                        latest_mtime,
                        time.time(),
                    ),
                )
                assert cursor.lastrowid is not None
                run_id = int(cursor.lastrowid)
        identity = capture_repo_identity(target)
        if identity["commit"]:
            self.set_run_identity(run_id, identity)
        self.persist_artifacts(run_id, output_dir)
        return run_id

    def import_results_tree(
        self, root: str, repos_dir: str = DEFAULT_REPOS_DIR
    ) -> list[int]:
        """Batch-import every ``audit-output-*`` directory found under ``root``.

        Targets are mapped to matching cloned repositories under ``repos_dir``
        (by project directory name) when one exists, so history links up with
        the web UI's repository selector; otherwise the output directory's
        parent is used. ``started_at`` is derived from the directory date.
        """
        root = os.path.realpath(os.path.expanduser(root))
        if not os.path.isdir(root):
            raise ValueError(f"Directory not found: {root}")
        output_dirs = _find_output_dirs(root)
        if not output_dirs:
            raise ValueError(f"No audit-output-* directories found under {root}")

        import sys

        db_mod = sys.modules.get("code_auditor.db")
        list_repos = getattr(db_mod, "list_cloned_repos", list_cloned_repos)
        cloned = list_repos(repos_dir)
        run_ids = []
        for output_dir in output_dirs:
            target = _map_repo_target(output_dir, cloned)
            started_at = _parse_output_dir_date(os.path.basename(output_dir))
            run_ids.append(
                self.import_output_dir(output_dir, target=target, started_at=started_at)
            )
        return run_ids

    def persist_artifacts(self, run_id: int, output_dir: str) -> None:
        """Scan the output directory and upsert artifacts; refresh run counts."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT target_key, repo_url FROM runs WHERE id = ?", (run_id,)
            ).fetchone()
            target_key = str(row["target_key"] or "") if row else ""
            repo_url = str(row["repo_url"] or "") if row else ""
        artifacts = scan_output_dir(output_dir, repo_url=repo_url)
        with self._connect() as conn:
            for au in artifacts["analysis_units"]:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO analysis_units (
                        run_id, au_id, description, files, focus, raw_json, target_key
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        au["au_id"],
                        au["description"],
                        au["files"],
                        au["focus"],
                        au["raw_json"],
                        target_key,
                    ),
                )
            for finding in artifacts["findings"]:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO findings (
                        run_id, finding_key, au_id, title, location,
                        vulnerability_class, root_cause, preliminary_severity, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        *[
                            finding[k]
                            for k in (
                                "finding_key",
                                "au_id",
                                "title",
                                "location",
                                "vulnerability_class",
                                "root_cause",
                                "preliminary_severity",
                                "raw_json",
                            )
                        ],
                    ),
                )
            for vuln in artifacts["vulnerabilities"]:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO vulnerabilities (
                        run_id, vuln_id, severity, cvss_score, title, location,
                        trigger, cwe_ids, vulnerability_class, entry_point, sink,
                        propagation_chain, neutralizing_checks, prerequisites,
                        impact, code_snippet, dedupe_key, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        *[
                            vuln[k]
                            for k in (
                                "vuln_id",
                                "severity",
                                "cvss_score",
                                "title",
                                "location",
                                "trigger",
                                "cwe_ids",
                                "vulnerability_class",
                                "entry_point",
                                "sink",
                                "propagation_chain",
                                "neutralizing_checks",
                                "prerequisites",
                                "impact",
                                "code_snippet",
                                "dedupe_key",
                                "raw_json",
                            )
                        ],
                    ),
                )
            for poc in artifacts["pocs"]:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO pocs (
                        run_id, vuln_id, status, report_path,
                        trigger_graph_path, asan_report_path
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        poc["vuln_id"],
                        poc["status"],
                        poc["report_path"],
                        poc["trigger_graph_path"],
                        poc["asan_report_path"],
                    ),
                )
            for disclosure in artifacts["disclosures"]:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO disclosures (
                        run_id, vuln_id, report_path, email_path, zip_path,
                        trigger_graph_path, asan_report_path
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        disclosure["vuln_id"],
                        disclosure["report_path"],
                        disclosure["email_path"],
                        disclosure["zip_path"],
                        disclosure["trigger_graph_path"],
                        disclosure["asan_report_path"],
                    ),
                )
            reproduced = sum(
                1 for p in artifacts["pocs"] if p["status"] in REPRODUCED_STATUSES
            )
            # INSERT OR REPLACE mirrors the filesystem but never drops rows for
            # artifacts that disappeared (for example a purged PoC). Left in
            # place they make the stored counts, the list-endpoint counts, and
            # the detail view disagree and keep pointing at deleted files. A
            # file that still exists but failed to parse is protected instead:
            # a transient read of a half-written artifact must not delete rows.
            unreadable = artifacts.get("unreadable_keys", {})
            self._prune_missing_artifacts(
                conn, run_id, "analysis_units", "au_id",
                [str(au["au_id"]) for au in artifacts["analysis_units"]],
                unreadable.get("analysis_units", []),
            )
            self._prune_missing_artifacts(
                conn, run_id, "findings", "finding_key",
                [str(item["finding_key"]) for item in artifacts["findings"]],
                unreadable.get("findings", []),
            )
            self._prune_missing_artifacts(
                conn, run_id, "vulnerabilities", "vuln_id",
                [str(item["vuln_id"]) for item in artifacts["vulnerabilities"]],
                unreadable.get("vulnerabilities", []),
            )
            self._prune_missing_artifacts(
                conn, run_id, "pocs", "vuln_id",
                [str(item["vuln_id"]) for item in artifacts["pocs"]],
            )
            self._prune_missing_artifacts(
                conn, run_id, "disclosures", "vuln_id",
                [str(item["vuln_id"]) for item in artifacts["disclosures"]],
            )
            # Derive the counters from the retained rows so a transient read
            # failure cannot make them disagree with what is stored.
            findings_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS count FROM findings WHERE run_id = ?",
                    (run_id,),
                ).fetchone()["count"]
            )
            vulns_count = int(
                conn.execute(
                    "SELECT COUNT(*) AS count FROM vulnerabilities WHERE run_id = ?",
                    (run_id,),
                ).fetchone()["count"]
            )
            reproduced = int(
                conn.execute(
                    "SELECT COUNT(*) AS count FROM pocs "
                    "WHERE run_id = ? AND status IN ("
                    + ",".join("?" * len(REPRODUCED_STATUSES))
                    + ")",
                    (run_id, *sorted(REPRODUCED_STATUSES)),
                ).fetchone()["count"]
            )
            disclosure_rows = conn.execute(
                "SELECT vuln_id FROM disclosures "
                "WHERE run_id = ? AND report_path != ''",
                (run_id,),
            ).fetchall()
            # Stage 6 checkpoints are written only after static validation.
            # Prefer them when present so failed drafts in directories do not
            # inflate disclosures_count while historical output trees without
            # markers retain the previous filesystem-derived behavior.
            stage6_markers = {
                path.name.removeprefix("stage6--")
                for path in (Path(output_dir) / ".markers").glob("stage6--*")
            }
            disclosures_count = (
                sum(1 for row in disclosure_rows if row["vuln_id"] in stage6_markers)
                if stage6_markers
                else len(disclosure_rows)
            )
            conn.execute(
                """
                UPDATE runs SET findings_count = ?, vulns_count = ?,
                    pocs_reproduced_count = ?, disclosures_count = ?
                WHERE id = ?
                """,
                (
                    findings_count,
                    vulns_count,
                    reproduced,
                    disclosures_count,
                    run_id,
                ),
            )
            self._sync_disclosures_from_run(conn, run_id, output_dir)

    @staticmethod
    def _prune_missing_artifacts(
        conn: sqlite3.Connection,
        run_id: int,
        table: str,
        key_column: str,
        keys: list[str],
        protected_keys: list[str] | None = None,
    ) -> None:
        """Delete this run's artifact rows whose scan key is no longer present.

        ``protected_keys`` are artifacts that still exist on disk but could not
        be parsed; they are kept so a transient failure cannot destroy rows.
        """
        retained = list(keys)
        if protected_keys:
            retained.extend(str(key) for key in protected_keys)
        retained = sorted(set(retained))
        retained_set = set(retained)
        if retained_set:
            if len(retained_set) <= 500:
                sorted_retained = sorted(retained_set)
                placeholders = ",".join("?" * len(sorted_retained))
                conn.execute(
                    f"DELETE FROM {table} WHERE run_id = ? "
                    f"AND {key_column} NOT IN ({placeholders})",
                    (run_id, *sorted_retained),
                )
            else:
                existing_keys = [
                    str(row[0])
                    for row in conn.execute(
                        f"SELECT {key_column} FROM {table} WHERE run_id = ?",
                        (run_id,),
                    ).fetchall()
                ]
                to_delete = [k for k in existing_keys if k not in retained_set]
                for offset in range(0, len(to_delete), 500):
                    chunk = to_delete[offset : offset + 500]
                    placeholders = ",".join("?" * len(chunk))
                    conn.execute(
                        f"DELETE FROM {table} WHERE run_id = ? "
                        f"AND {key_column} IN ({placeholders})",
                        (run_id, *chunk),
                    )
        else:
            conn.execute(f"DELETE FROM {table} WHERE run_id = ?", (run_id,))

    def list_runs(
        self,
        limit: int = 100,
        offset: int = 0,
        target: str | None = None,
        target_key: str | None = None,
        status: str | None = None,
        run_kind: str | None = None,
        query: str | None = None,
    ) -> tuple[list[dict], int]:
        clauses = []
        args: list = []
        if target:
            clauses.append("r.target = ?")
            args.append(target)
        if target_key:
            clauses.append("r.target_key = ?")
            args.append(target_key)
        if status:
            if status not in RUN_STATUSES:
                raise ValueError(f"Unsupported run status: {status}")
            clauses.append("r.status = ?")
            args.append(status)
        if run_kind:
            if run_kind not in RUN_KINDS:
                raise ValueError(f"Unsupported run kind: {run_kind}")
            if run_kind == RUN_KIND_MAINTENANCE:
                clauses.append("(r.run_kind = ? OR r.output_dir LIKE ?)")
                args.extend([run_kind, _POC_BACKFILL_OUTPUT_LIKE])
            else:
                clauses.append("r.run_kind = ? AND r.output_dir NOT LIKE ?")
                args.extend([run_kind, _POC_BACKFILL_OUTPUT_LIKE])
        if query and (needle := query.strip().lower()):
            searchable = (
                "CAST(r.id AS TEXT)",
                "COALESCE(r.repo_name, '')",
                "COALESCE(r.target, '')",
                "COALESCE(r.output_dir, '')",
                "COALESCE(r.\"commit\", '')",
                "COALESCE(r.backend, '')",
                "COALESCE(r.backends_used, '')",
                "COALESCE(r.models_used, '')",
            )
            clauses.append(
                "("
                + " OR ".join(f"instr(lower({field}), ?) > 0" for field in searchable)
                + ")"
            )
            args.extend([needle] * len(searchable))
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        statuses = sorted(REPRODUCED_STATUSES)
        status_placeholders = ",".join("?" * len(statuses))
        with self._connect() as conn:
            total = conn.execute(
                f"SELECT COUNT(*) FROM runs r {where}", args
            ).fetchone()[0]
            rows = conn.execute(
                f"""
                SELECT r.*
                FROM runs r
                {where}
                ORDER BY r.id DESC
                LIMIT ? OFFSET ?
                """,
                (*args, limit, offset),
            ).fetchall()
            link_rows = []
            registry_rows = []
            result = [dict(row) for row in rows]
            project_by_run = {run["id"]: _run_project(run) for run in result}
            if result:
                run_ids = [run["id"] for run in result]
                placeholders = ",".join("?" * len(run_ids))
                link_rows = conn.execute(
                    f"""
                    SELECT v.run_id, v.vuln_id, v.dedupe_key
                    FROM vulnerabilities v
                    JOIN pocs p
                      ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                    WHERE v.run_id IN ({placeholders})
                      AND p.status IN ({status_placeholders})
                    """,
                    (*run_ids, *statuses),
                ).fetchall()
                if link_rows:
                    projects = sorted(set(project_by_run.values()))
                    project_placeholders = ",".join("?" * len(projects))
                    registry_rows = conn.execute(
                        f"""SELECT project, dedupe_key, deleted_at
                        FROM disclosed_bugs
                        WHERE project IN ({project_placeholders})""",
                        projects,
                    ).fetchall()
        by_run = {run["id"]: run for run in result}
        registry = {
            (row["project"], row["dedupe_key"]): row for row in registry_rows
        }
        for run in result:
            run["reproduced_vulns_count"] = 0
            run["disclosure_counts"] = {"active": 0, "trashed": 0, "missing": 0}
        for link in link_rows:
            run_id = link["run_id"]
            run = by_run[run_id]
            run["reproduced_vulns_count"] += 1
            entry = registry.get((project_by_run[run_id], link["dedupe_key"]))
            state = (
                "trashed" if entry and entry["deleted_at"] is not None
                else "active" if entry else "missing"
            )
            run["disclosure_counts"][state] += 1
        for run in result:
            if str(run.get("output_dir") or "").endswith(_POC_BACKFILL_OUTPUT_SUFFIX):
                run["run_kind"] = RUN_KIND_MAINTENANCE
        return result, total

    def list_running_maintenance_runs(self) -> list[dict]:
        """Return database-owned maintenance rows for the Web job snapshot."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM runs WHERE status = ? "
                "AND (run_kind = ? OR output_dir LIKE ?) ORDER BY id",
                (
                    RUN_RUNNING,
                    RUN_KIND_MAINTENANCE,
                    _POC_BACKFILL_OUTPUT_LIKE,
                ),
            ).fetchall()
        result = [dict(row) for row in rows]
        for run in result:
            run["run_kind"] = RUN_KIND_MAINTENANCE
        return result

    def dashboard_summary(self) -> dict[str, Any]:
        """Return compact aggregate counts for the Web dashboard."""
        reproduced_statuses = sorted(REPRODUCED_STATUSES)
        status_placeholders = ",".join("?" * len(reproduced_statuses))
        with self._connect() as conn:
            run_counts = {
                str(row["status"]): int(row["total"])
                for row in conn.execute(
                    "SELECT status, COUNT(*) AS total FROM runs GROUP BY status"
                ).fetchall()
            }
            reproduced = int(
                conn.execute(
                    f"""
                    SELECT COUNT(*)
                    FROM vulnerabilities v
                    JOIN pocs p
                      ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                    WHERE p.status IN ({status_placeholders})
                    """,
                    reproduced_statuses,
                ).fetchone()[0]
            )
            disclosure_counts = {
                str(row["review_status"] or "unreviewed"): int(row["total"])
                for row in conn.execute(
                    """
                    SELECT review_status, COUNT(*) AS total
                    FROM disclosed_bugs
                    WHERE deleted_at IS NULL
                    GROUP BY review_status
                    """
                ).fetchall()
            }
            trash_total = int(
                conn.execute(
                    "SELECT COUNT(*) FROM disclosed_bugs WHERE deleted_at IS NOT NULL"
                ).fetchone()[0]
            )
            cve_total = int(conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0])

        return {
            "runs": {
                "total": sum(run_counts.values()),
                "counts": run_counts,
                "reproduced": reproduced,
            },
            "disclosures": {
                "total": sum(disclosure_counts.values()),
                "counts": disclosure_counts,
            },
            "cves": {"total": cve_total},
            "trash": {"total": trash_total},
        }

    def get_run(self, run_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
            if row is None:
                return None
            run = dict(row)
            if str(run.get("output_dir") or "").endswith(_POC_BACKFILL_OUTPUT_SUFFIX):
                run["run_kind"] = RUN_KIND_MAINTENANCE
            statuses = sorted(REPRODUCED_STATUSES)
            status_placeholders = ",".join("?" * len(statuses))
            run["vulnerabilities"] = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT v.*, p.status AS poc_status, p.report_path AS poc_report_path,
                           d.report_path AS disclosure_report_path,
                           d.email_path AS disclosure_email_path,
                           d.zip_path AS disclosure_zip_path
                    FROM vulnerabilities v
                    JOIN pocs p ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                    LEFT JOIN disclosures d ON d.run_id = v.run_id AND d.vuln_id = v.vuln_id
                    WHERE v.run_id = ? AND p.status IN ({status_placeholders})
                    ORDER BY v.vuln_id
                    """,
                    (run_id, *statuses),
                ).fetchall()
            ]
            project = _run_project(run)
            registry = {}
            for raw in conn.execute(
                """
                SELECT * FROM disclosed_bugs
                WHERE project = ?
                """,
                (project,),
            ).fetchall():
                entry = dict(raw)
                entry.pop("artifact_links", None)
                registry[entry["dedupe_key"]] = entry
            disclosure_counts = {"active": 0, "trashed": 0, "missing": 0}
            for vuln in run["vulnerabilities"]:
                matched_entry = registry.get(vuln.get("dedupe_key") or "")
                if matched_entry is None:
                    state = "missing"
                    reason = (
                        "not_registered"
                        if vuln.get("disclosure_report_path")
                        else "no_stage6"
                    )
                else:
                    state = (
                        "trashed"
                        if matched_entry.get("deleted_at") is not None
                        else "active"
                    )
                    reason = None
                vuln["disclosure_project"] = project
                vuln["disclosure_state"] = state
                vuln["disclosure_missing_reason"] = reason
                vuln["disclosure"] = matched_entry
                disclosure_counts[state] += 1
            run["disclosure_counts"] = disclosure_counts
            run["reproduced_vulns_count"] = len(run["vulnerabilities"])
            # Non-reproduced PoC outcomes (error/false-positive/not-reproduced)
            # so the detail view can show which tasks did not produce a PoC.
            run["poc_issues"] = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT v.vuln_id, v.severity, v.cvss_score, v.title,
                           p.status AS poc_status
                    FROM vulnerabilities v
                    JOIN pocs p ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                    WHERE v.run_id = ? AND p.status NOT IN ({status_placeholders})
                    ORDER BY v.vuln_id
                    """,
                    (run_id, *statuses),
                ).fetchall()
            ]
            aus = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM analysis_units WHERE run_id = ?",
                    (run_id,),
                ).fetchall()
            ]
            aus.sort(key=lambda a: natural_sort_key(a["au_id"]))
            run["analysis_units"] = aus
            if run.get("target_key"):
                run["related_run_ids"] = [
                    row[0]
                    for row in conn.execute(
                        "SELECT id FROM runs WHERE target_key = ? AND id != ?"
                        " ORDER BY id DESC",
                        (run["target_key"], run_id),
                    ).fetchall()
                ]
            else:
                run["related_run_ids"] = []
        return run

    def get_target_merged(self, target_key: str) -> dict | None:
        """Merged view of all runs sharing one target identity.

        Reproduced vulnerabilities from every run are unioned (they carry
        their source run id). Distinct analysis units are merged across all
        runs, with identical definitions collapsed and attributed to every
        source run.
        """
        runs, total = self.list_runs(limit=1000, target_key=target_key)
        if total == 0:
            return None
        vulns: list[dict] = []
        with self._connect() as conn:
            run_ids = [r["id"] for r in runs]
            statuses = sorted(REPRODUCED_STATUSES)
            status_placeholders = ",".join("?" * len(statuses))
            for offset in range(0, len(run_ids), 500):
                chunk = run_ids[offset : offset + 500]
                placeholders = ",".join("?" * len(chunk))
                rows = conn.execute(
                    f"""
                    SELECT v.*, p.status AS poc_status, p.report_path AS poc_report_path,
                           d.report_path AS disclosure_report_path,
                           d.zip_path AS disclosure_zip_path
                    FROM vulnerabilities v
                    JOIN pocs p ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                    LEFT JOIN disclosures d ON d.run_id = v.run_id AND d.vuln_id = v.vuln_id
                    WHERE v.run_id IN ({placeholders})
                      AND p.status IN ({status_placeholders})
                    """,
                    (*chunk, *statuses),
                ).fetchall()
                vulns.extend(dict(r) for r in rows)
        severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        vulns.sort(
            key=lambda v: (
                severity_rank.get(v.get("severity") or "", 4),
                -(v.get("cvss_score") or 0.0),
                v["run_id"],
                v["vuln_id"],
            )
        )
        return {
            "target_key": target_key,
            "runs": runs,
            "vulnerabilities": vulns,
            "analysis_units": self.merged_analysis_units(target_key),
        }

    def latest_analysis_units(self, target_key: str) -> list[dict]:
        """Analysis units from the most recent run with this target identity."""
        if not target_key:
            return []
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM analysis_units
                WHERE target_key = ? AND run_id = (
                    SELECT MAX(run_id) FROM analysis_units WHERE target_key = ?
                )
                ORDER BY au_id
                """,
                (target_key, target_key),
            ).fetchall()
        return [dict(row) for row in rows]

    def merged_analysis_units(self, target_key: str) -> list[dict]:
        """Merge distinct AU definitions from every run of one target.

        Runs are considered newest-first. An AU is identical only when its
        description, normalized file list, and focus all match; overlapping
        file lists with different audit guidance remain separate work units.
        Each result carries its source run/AU pairs and receives a stable,
        sequential merged AU id suitable for seeding a new output directory.
        """
        if not target_key:
            return []
        with self._connect() as conn:
            rows = [
                dict(row)
                for row in conn.execute(
                    """
                    SELECT * FROM analysis_units
                    WHERE target_key = ?
                    ORDER BY run_id DESC
                    """,
                    (target_key,),
                ).fetchall()
            ]

        rows.sort(key=lambda au: (-au["run_id"], natural_sort_key(au["au_id"])))
        merged: list[dict] = []
        by_definition: dict[tuple[str, tuple[str, ...], str], dict] = {}
        for au in rows:
            try:
                stored_files = json.loads(au["files"] or "[]")
            except (TypeError, json.JSONDecodeError):
                stored_files = []
            files = tuple(sorted(set(_as_list(stored_files))))
            definition = (
                (au.get("description") or "").strip(),
                files,
                (au.get("focus") or "").strip(),
            )
            source = {"run_id": au["run_id"], "au_id": au["au_id"]}
            existing = by_definition.get(definition)
            if existing is not None:
                existing["source_units"].append(source)
                continue

            item = dict(au)
            item["original_au_id"] = au["au_id"]
            item["source_units"] = [source]
            by_definition[definition] = item
            merged.append(item)

        for index, au in enumerate(merged, start=1):
            au["au_id"] = f"AU-{index}"
        return merged

    def seed_analysis_units(self, target_key: str, output_dir: str) -> int:
        """Copy a previous run's analysis units into a fresh output directory.

        Stage 2's resume logic validates and reuses existing AU files, so
        seeding lets a new audit of the same repo+commit skip decomposition.
        Returns the number of seeded files (0 when nothing was seeded).
        """
        if not target_key:
            return 0
        result_dir = Path(output_dir) / "stage2-analysis-units"
        if result_dir.is_dir() and list(result_dir.glob("AU-*.json")):
            return 0
        aus = self.merged_analysis_units(target_key)
        if not aus:
            return 0
        result_dir.mkdir(parents=True, exist_ok=True)
        for au in aus:
            (result_dir / f"{au['au_id']}.json").write_text(
                au["raw_json"], encoding="utf-8"
            )
        return len(aus)
