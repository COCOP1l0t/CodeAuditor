"""SQLite persistence for audit runs and their artifacts.

Every Web audit is recorded in a local SQLite database
(default ``~/.code_auditor/audits.db``). Run metadata
comes from the :class:`~code_auditor.config.AuditConfig`; artifacts are parsed
from the output directory layout produced by stages 3-6.

Only stdlib ``sqlite3`` is used. A fresh connection is opened per operation,
which keeps the store safe to share between the web server's thread pool and
the asyncio event loop.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from .config import AuditConfig
from .db_constants import (
    RUN_CANCELLED as RUN_CANCELLED,
    RUN_DONE as RUN_DONE,
    RUN_FAILED as RUN_FAILED,
    RUN_IMPORTED as RUN_IMPORTED,
    RUN_KIND_AUDIT as RUN_KIND_AUDIT,
    RUN_KIND_MAINTENANCE as RUN_KIND_MAINTENANCE,
    RUN_KINDS as RUN_KINDS,
    RUN_RUNNING as RUN_RUNNING,
    RUN_STATUSES as RUN_STATUSES,
    RUN_SUPERSEDED as RUN_SUPERSEDED,
)
from .db_planner import _PlannerStoreMixin
from .db_scan import (
    _OUTPUT_DIR_DATE_RE as _OUTPUT_DIR_DATE_RE,
    _VULN_ID_PATTERN as _VULN_ID_PATTERN,
    _as_float as _as_float,
    _as_list as _as_list,
    _find_output_dirs as _find_output_dirs,
    _has_local_disclosure_report as _has_local_disclosure_report,
    _json_text as _json_text,
    _loads_json_dict as _loads_json_dict,
    _loads_json_list as _loads_json_list,
    _lower as _lower,
    _map_repo_target as _map_repo_target,
    _parse_finding as _parse_finding,
    _parse_output_dir_date as _parse_output_dir_date,
    _parse_vuln as _parse_vuln,
    _project_name_from_repo_url as _project_name_from_repo_url,
    _prune_trajectory_refs as _prune_trajectory_refs,
    _registered_stage5_report as _registered_stage5_report,
    _retained_stage6_evidence as _retained_stage6_evidence,
    _run_project as _run_project,
    _stage5_terminal_paths as _stage5_terminal_paths,
    _stage6_terminal_paths as _stage6_terminal_paths,
    _terminal_paths as _terminal_paths,
    _trajectory_ref_removed as _trajectory_ref_removed,
    compute_target_key as compute_target_key,
    scan_output_dir as scan_output_dir,
)
from .db_schema import (
    _DISCLOSED_BUGS_V2_SCHEMA as _DISCLOSED_BUGS_V2_SCHEMA,
    _OBSERVATIONS_EXTRA_COLUMNS as _OBSERVATIONS_EXTRA_COLUMNS,
    _PLANNER_DECISIONS_EXTRA_COLUMNS as _PLANNER_DECISIONS_EXTRA_COLUMNS,
    _RUN_EXTRA_COLUMNS as _RUN_EXTRA_COLUMNS,
    _SCHEMA as _SCHEMA,
    _WORK_EDGES_EXTRA_COLUMNS as _WORK_EDGES_EXTRA_COLUMNS,
    _WORK_ITEMS_EXTRA_COLUMNS as _WORK_ITEMS_EXTRA_COLUMNS,
)
from .disclosures import build_dedupe_key, extract_email_subject
from .logger import get_logger
from .poc_artifacts import (
    ASAN_REPORT_FILENAME,
    TRIGGER_GRAPH_FILENAME,
    resolve_stage5_report_path,
)
from .repos import DEFAULT_REPOS_DIR, capture_repo_identity, list_cloned_repos
from .reproduction_status import FAILED_STATUSES, REPRODUCED_STATUSES
from .secret_cipher import (
    ENCRYPTED_PREFIX,
    SecretCipher,
    SecretCipherError,
)
from .utils import (
    is_nonfatal_sandbox_cleanup_error,
    natural_sort_key,
    path_is_within,
)

DEFAULT_DB_PATH = os.path.join("~", ".code_auditor", "audits.db")

_POC_BACKFILL_OUTPUT_SUFFIX = "-poc-backfill"
_POC_BACKFILL_OUTPUT_LIKE = f"%{_POC_BACKFILL_OUTPUT_SUFFIX}"
DISCLOSURE_REVIEW_STATUSES = {
    "unreviewed",
    "reported",
    "confirmed",
    "rejected",
    "duplicated",
    "triage",
    "bug",
    "slop",
}
DISCLOSURE_TRASH_RETENTION_DAYS = 30
DISCLOSURE_TRASH_RETENTION_SECONDS = DISCLOSURE_TRASH_RETENTION_DAYS * 86400
logger = get_logger("db")


class AuditStore(_PlannerStoreMixin):
    def __init__(
        self,
        db_path: str = DEFAULT_DB_PATH,
        *,
        managed_results_dir: str | None = None,
        secret_key_path: str | None = None,
    ) -> None:
        self.db_path = os.path.realpath(os.path.expanduser(db_path))
        self.managed_results_dir = (
            os.path.realpath(os.path.expanduser(managed_results_dir))
            if managed_results_dir
            else None
        )
        # Provider API keys are encrypted at rest with a host-owned key kept
        # beside the database (override with CODE_AUDITOR_SECRET_KEY).
        self._secret_cipher = SecretCipher(
            os.path.realpath(os.path.expanduser(secret_key_path))
            if secret_key_path
            else f"{self.db_path}.secret-key"
        )
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._init_schema()
        self._backfill_identities()
        self._backfill_vulnerability_dedupe_keys()
        try:
            self.backfill_retained_stage6_evidence()
        except Exception as exc:
            # Evidence discovery is a compatibility backfill and must not
            # prevent the history database from opening.
            logger.warning("Stage 6 evidence backfill failed: %s", exc)

    @contextlib.contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a short-lived connection, committing or rolling back on exit.

        ``sqlite3.Connection`` used directly as a context manager only manages
        its transaction; it never closes the handle. Every caller here uses
        ``with self._connect() as conn``, so this generator both preserves the
        commit/rollback semantics and guarantees the connection is closed,
        which prevents file-descriptor exhaustion in the long-running server.
        """
        conn = sqlite3.connect(self.db_path, timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        # Concurrent web jobs write run/artifact rows from multiple tasks;
        # WAL (configured once in _init_schema) + a busy timeout keep readers
        # and writers from tripping over each other's short transactions.
        conn.execute("PRAGMA busy_timeout = 30000")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    # ── Agent provider settings ───────────────────────────────────────────

    def get_provider_settings(self) -> dict[str, dict[str, str]]:
        """Return any explicitly configured custom provider per backend.

        Provider credentials live in the database rather than settings.json so
        the local CLI configuration stays authoritative and the API key is not
        written to a world-readable config file. The API key is decrypted for
        the caller; a legacy plaintext row is upgraded to ciphertext in place.
        """
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT backend, mode, base_url, api_key, model FROM provider_settings"
            ).fetchall()
        settings: dict[str, dict[str, str]] = {}
        legacy: list[str] = []
        for row in rows:
            backend = str(row["backend"])
            stored_key = str(row["api_key"] or "")
            if stored_key and not stored_key.startswith(ENCRYPTED_PREFIX):
                # Written before encryption was introduced.
                legacy.append(backend)
                api_key = stored_key
            else:
                try:
                    api_key = self._secret_cipher.decrypt(stored_key)
                except SecretCipherError as exc:
                    logger.warning(
                        "Cannot decrypt the stored %s API key; re-enter it in "
                        "the Web settings: %s",
                        backend,
                        exc,
                    )
                    api_key = ""
            settings[backend] = {
                "mode": str(row["mode"] or "local"),
                "base_url": str(row["base_url"] or ""),
                "api_key": api_key,
                "model": str(row["model"] or ""),
            }
        for backend in legacy:
            entry = settings[backend]
            try:
                encrypted = self._secret_cipher.encrypt(entry["api_key"])
                with self._connect() as conn:
                    conn.execute(
                        """
                        UPDATE provider_settings
                        SET api_key = ?, updated_at = ?
                        WHERE backend = ? AND api_key = ?
                        """,
                        (encrypted, time.time(), backend, entry["api_key"]),
                    )
            except SecretCipherError as exc:
                logger.warning(
                    "Could not encrypt the stored %s API key: %s", backend, exc
                )
        return settings

    def save_provider_settings(
        self,
        backend: str,
        *,
        mode: str,
        base_url: str,
        api_key: str,
        model: str,
    ) -> bool:
        """Persist a provider. Returns True when this call created the key file."""
        created_before = self._secret_cipher.created
        encrypted_key = self._secret_cipher.encrypt(api_key)
        created_now = self._secret_cipher.created and not created_before
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO provider_settings (
                    backend, mode, base_url, api_key, model, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(backend) DO UPDATE SET
                    mode = excluded.mode,
                    base_url = excluded.base_url,
                    api_key = excluded.api_key,
                    model = excluded.model,
                    updated_at = excluded.updated_at
                """,
                (backend, mode, base_url, encrypted_key, model, time.time()),
            )
        return created_now

    def secret_key_info(self) -> dict[str, object]:
        """Describe the provider encryption key for the Web settings UI."""
        if self._secret_cipher.uses_env_key:
            return {
                "external": True,
                "file_available": False,
                "backup_acknowledged": True,
                "prompt_required": False,
            }
        available = self._secret_cipher.key_file_exists()
        acknowledged = available and self._secret_cipher.backup_acknowledged()
        return {
            "external": False,
            "file_available": available,
            "backup_acknowledged": acknowledged,
            "prompt_required": available and not acknowledged,
        }

    def read_secret_key(self) -> str | None:
        """Return the managed key file text for download, or None if unavailable."""
        return self._secret_cipher.read_key_text()

    def acknowledge_secret_key_backup(self) -> bool:
        """Record that the operator stored the key file; False when not managed."""
        return self._secret_cipher.acknowledge_backup()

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
    def _clear_nonconfirmed_cve_links(conn: sqlite3.Connection) -> None:
        """Enforce that only confirmed Disclosures can own CVE links.

        A ``dedupe_key`` is only unique per project, so the owning Disclosure is
        matched on ``(project, dedupe_key)`` using the project of the CVE that
        owns the link. Without the project predicate a link could be justified
        by an unrelated project's disclosure that happens to share the key.

        The project comparison is case-insensitive on purpose. Every other
        identity check in this module normalizes case (``import_cve`` and
        ``list_cves`` ``casefold``, ``set_disclosed_status`` and
        ``update_disclosed_entry`` use ``lower``), and a CVE row written by an
        earlier build may carry a differently-cased project (``QEMU``) than the
        Disclosure it belongs to (``qemu``). An exact match here deletes those
        links on every store open, and the cascading ``cves`` cleanup below then
        removes the CVE record itself.
        """
        conn.execute(
            """
            DELETE FROM cve_links
            WHERE NOT EXISTS (
                SELECT 1 FROM disclosed_bugs
                WHERE disclosed_bugs.dedupe_key = cve_links.dedupe_key
                  AND disclosed_bugs.review_status = 'confirmed'
                  AND disclosed_bugs.deleted_at IS NULL
                  AND lower(disclosed_bugs.project) = lower((
                      SELECT project FROM cves WHERE cves.cve_id = cve_links.cve_id
                  ))
            )
            """
        )
        conn.execute(
            """
            DELETE FROM cves
            WHERE NOT EXISTS (
                SELECT 1 FROM cve_links WHERE cve_links.cve_id = cves.cve_id
            )
            """
        )

    def _managed_artifact_dirs(
        self,
        artifacts_json: str,
        registered_stage_dirs: set[str],
        *,
        matches_label: Callable[[str], bool],
        stage_dirname: str,
        leaf_dirname: str | None = None,
    ) -> set[str]:
        """Resolve registered Stage 5/6 directories that are safe to delete.

        Artifact paths are database input, so structural checks alone are not
        enough for a recursive delete.  A candidate must also live below the
        configured Web results root or exactly below a run output directory
        already registered in this database.

        ``leaf_dirname`` names the removable directory when it is not the
        vulnerability directory itself (Stage 6 keeps files in
        ``<vuln>/disclosure``).  The returned set always holds the directory
        that may be removed.
        """
        try:
            artifacts = json.loads(artifacts_json or "[]")
        except (json.JSONDecodeError, TypeError):
            return set()
        if not isinstance(artifacts, list):
            return set()

        result: set[str] = set()
        for artifact in artifacts:
            if not isinstance(artifact, dict) or not matches_label(
                str(artifact.get("label") or "")
            ):
                continue
            path = artifact.get("path")
            if not isinstance(path, str) or not path or "\x00" in path:
                continue
            artifact_path = os.path.realpath(os.path.expanduser(path))
            delete_dir = os.path.dirname(artifact_path)
            if leaf_dirname is not None:
                if os.path.basename(delete_dir) != leaf_dirname:
                    continue
                vuln_dir = os.path.dirname(delete_dir)
            else:
                vuln_dir = delete_dir
            stage_dir = os.path.dirname(vuln_dir)
            vuln_id = os.path.basename(vuln_dir)
            if (
                os.path.basename(stage_dir) != stage_dirname
                or _VULN_ID_PATTERN.fullmatch(vuln_id) is None
            ):
                continue

            below_managed_results = bool(
                self.managed_results_dir
                and path_is_within(stage_dir, self.managed_results_dir)
            )
            if below_managed_results or stage_dir in registered_stage_dirs:
                result.add(delete_dir)
        return result

    def _stage6_disclosure_dirs(
        self,
        artifacts_json: str,
        registered_stage6_dirs: set[str],
    ) -> set[str]:
        """Resolve only registered Stage 6 ``<vuln>/disclosure`` directories."""
        return self._managed_artifact_dirs(
            artifacts_json,
            registered_stage6_dirs,
            matches_label=lambda label: label.startswith("Stage 6 "),
            stage_dirname="stage6-disclosures",
            leaf_dirname="disclosure",
        )

    def _stage5_poc_dirs(
        self,
        artifacts_json: str,
        registered_stage5_dirs: set[str],
    ) -> set[str]:
        """Resolve only registered Stage 5 ``<vuln>`` PoC directories."""
        return self._managed_artifact_dirs(
            artifacts_json,
            registered_stage5_dirs,
            matches_label=lambda label: label == "Stage 5 Report",
            stage_dirname="stage5-pocs",
        )

    @staticmethod
    def _restore_quarantined_paths(
        quarantined: list[tuple[str, str]],
        context_label: str,
    ) -> None:
        for artifact_dir, quarantine in reversed(quarantined):
            try:
                if os.path.lexists(quarantine) and not os.path.lexists(artifact_dir):
                    os.replace(quarantine, artifact_dir)
            except OSError:
                logger.exception(
                    "Could not restore Disclosure artifact after %s failed: %s",
                    context_label,
                    artifact_dir,
                )

    def _purge_expired_disclosures(
        self,
        conn: sqlite3.Connection,
        now: float,
        identities: set[tuple[str, str]] | None = None,
    ) -> int:
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
        cutoff = now - DISCLOSURE_TRASH_RETENTION_SECONDS
        expired = conn.execute(
            """
            SELECT project, dedupe_key, artifact_links FROM disclosed_bugs
            WHERE deleted_at IS NOT NULL AND deleted_at <= ?
            """,
            (cutoff,),
        ).fetchall()
        if identities is not None:
            expired = [
                row
                for row in expired
                if (str(row["project"]), str(row["dedupe_key"])) in identities
            ]
        if not expired:
            return 0

        registered_stage6_runs: dict[str, list[int]] = {}
        registered_stage5_runs: dict[str, list[int]] = {}
        for row in conn.execute(
            """
            SELECT id, output_dir FROM runs
            WHERE output_dir IS NOT NULL AND output_dir != ''
            """
        ).fetchall():
            output_root = os.path.realpath(os.path.expanduser(str(row["output_dir"])))
            run_id = int(row["id"])
            registered_stage6_runs.setdefault(
                os.path.join(output_root, "stage6-disclosures"), []
            ).append(run_id)
            registered_stage5_runs.setdefault(
                os.path.join(output_root, "stage5-pocs"), []
            ).append(run_id)
        registered_stage6_dirs = set(registered_stage6_runs)
        registered_stage5_dirs = set(registered_stage5_runs)
        protected_disclosure_dirs: set[str] = set()
        protected_poc_dirs: set[str] = set()
        purge_identities = {
            (str(row["project"]), str(row["dedupe_key"])) for row in expired
        }
        for row in conn.execute(
            """
            SELECT project, dedupe_key, artifact_links FROM disclosed_bugs
            """,
        ).fetchall():
            if (str(row["project"]), str(row["dedupe_key"])) in purge_identities:
                continue
            protected_disclosure_dirs.update(
                self._stage6_disclosure_dirs(
                    row["artifact_links"] or "[]", registered_stage6_dirs
                )
            )
            protected_poc_dirs.update(
                self._stage5_poc_dirs(
                    row["artifact_links"] or "[]", registered_stage5_dirs
                )
            )

        deleted_disclosure_dirs: set[str] = set()
        deleted_poc_dirs: set[str] = set()
        for row in expired:
            deleted_disclosure_dirs.update(
                self._stage6_disclosure_dirs(
                    row["artifact_links"] or "[]", registered_stage6_dirs
                )
                - protected_disclosure_dirs
            )
            deleted_poc_dirs.update(
                self._stage5_poc_dirs(
                    row["artifact_links"] or "[]", registered_stage5_dirs
                )
                - protected_poc_dirs
            )

        # Trajectories mirror the managed artifact layout (and contain the
        # same prompts, exploit code and tool output). A permanent purge has to
        # remove them too, otherwise the evidence survives in the run tree.
        deleted_trajectory_paths: set[str] = set()
        trajectory_cleanup: dict[str, tuple[set[str], set[str]]] = {}
        for poc_dir in deleted_poc_dirs:
            stage5_dir = os.path.dirname(poc_dir)
            output_dir = os.path.dirname(stage5_dir)
            vuln_id = os.path.basename(poc_dir)
            deleted_trajectory_paths.add(
                os.path.join(output_dir, "trajectories", "stage5-pocs", vuln_id)
            )
            prefixes, files = trajectory_cleanup.setdefault(output_dir, (set(), set()))
            prefixes.add(f"stage5-pocs/{vuln_id}")
        for disclosure_dir in deleted_disclosure_dirs:
            vuln_dir = os.path.dirname(disclosure_dir)
            output_dir = os.path.dirname(os.path.dirname(vuln_dir))
            vuln_id = os.path.basename(vuln_dir)
            deleted_trajectory_paths.add(
                os.path.join(output_dir, "trajectories", "stage6-disclosures", vuln_id)
            )
            deleted_trajectory_paths.add(
                os.path.join(
                    output_dir,
                    "trajectories",
                    "stage6-disclosures",
                    ".dedupe-logs",
                    f"{vuln_id}.json",
                )
            )
            prefixes, files = trajectory_cleanup.setdefault(output_dir, (set(), set()))
            prefixes.add(f"stage6-disclosures/{vuln_id}")
            files.add(f"stage6-disclosures/.dedupe-logs/{vuln_id}.json")

        # Stage every managed artifact path (directories and the occasional
        # single-file child trajectory) with same-filesystem renames before
        # changing SQLite. A failure restores the entire batch, avoiding a
        # record whose Stage 5 directory vanished while Stage 6 remained.
        quarantined: list[tuple[str, str]] = []
        try:
            for artifact_dir in sorted(
                deleted_disclosure_dirs | deleted_poc_dirs | deleted_trajectory_paths
            ):
                if not os.path.lexists(artifact_dir):
                    continue
                quarantine = os.path.join(
                    os.path.dirname(artifact_dir),
                    f".{os.path.basename(artifact_dir)}.purge-{uuid4().hex}",
                )
                os.replace(artifact_dir, quarantine)
                quarantined.append((artifact_dir, quarantine))
        except OSError as exc:
            self._restore_quarantined_paths(quarantined, "cleanup staging")
            logger.warning(
                "Retaining %d expired Disclosure record(s) because artifact cleanup "
                "could not be staged: %s",
                len(expired),
                exc,
            )
            return 0

        removed = 0
        try:
            for row in expired:
                cursor = conn.execute(
                    """
                    DELETE FROM disclosed_bugs
                    WHERE project = ? AND dedupe_key = ?
                      AND deleted_at IS NOT NULL AND deleted_at <= ?
                    """,
                    (row["project"], row["dedupe_key"], cutoff),
                )
                removed += cursor.rowcount

            affected_run_ids: set[int] = set()
            for disclosure_dir in deleted_disclosure_dirs:
                vuln_dir = os.path.dirname(disclosure_dir)
                stage6_dir = os.path.dirname(vuln_dir)
                vuln_id = os.path.basename(vuln_dir)
                for run_id in registered_stage6_runs.get(stage6_dir, []):
                    cursor = conn.execute(
                        "DELETE FROM disclosures WHERE run_id = ? AND vuln_id = ?",
                        (run_id, vuln_id),
                    )
                    if cursor.rowcount:
                        affected_run_ids.add(run_id)
            for poc_dir in deleted_poc_dirs:
                stage5_dir = os.path.dirname(poc_dir)
                vuln_id = os.path.basename(poc_dir)
                for run_id in registered_stage5_runs.get(stage5_dir, []):
                    cursor = conn.execute(
                        "DELETE FROM pocs WHERE run_id = ? AND vuln_id = ?",
                        (run_id, vuln_id),
                    )
                    if cursor.rowcount:
                        affected_run_ids.add(run_id)
            reproduced_statuses = sorted(REPRODUCED_STATUSES)
            reproduced_placeholders = ",".join("?" * len(reproduced_statuses))
            for run_id in affected_run_ids:
                conn.execute(
                    f"""
                    UPDATE runs SET pocs_reproduced_count = (
                        SELECT COUNT(*) FROM pocs
                        WHERE pocs.run_id = runs.id
                          AND pocs.status IN ({reproduced_placeholders})
                    ), disclosures_count = (
                        SELECT COUNT(*) FROM disclosures
                        WHERE disclosures.run_id = runs.id
                          AND COALESCE(disclosures.report_path, '') != ''
                    ) WHERE id = ?
                    """,
                    (*reproduced_statuses, run_id),
                )
            self._clear_nonconfirmed_cve_links(conn)
            conn.commit()
        except BaseException:
            conn.rollback()
            self._restore_quarantined_paths(quarantined, "database cleanup")
            raise

        for output_dir, (prefixes, files) in trajectory_cleanup.items():
            try:
                _prune_trajectory_refs(output_dir, prefixes, files)
            except Exception:  # pragma: no cover - defensive
                logger.exception(
                    "Disclosure artifacts were removed but trajectory references "
                    "under %s could not be pruned.",
                    output_dir,
                )

        for _artifact_dir, quarantine in quarantined:
            try:
                if os.path.islink(quarantine) or not os.path.isdir(quarantine):
                    os.unlink(quarantine)
                else:
                    shutil.rmtree(quarantine)
            except OSError:
                logger.exception(
                    "Disclosure metadata was removed but quarantined artifacts could "
                    "not be erased: %s",
                    quarantine,
                )
        return removed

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

    def backfill_retained_stage6_evidence(self) -> dict[str, int]:
        """Register validated runtime evidence already retained by Stage 6.

        The backfill deliberately ignores report prose and ZIP contents.  Only
        exact root-level evidence files listed with the ``evidence`` role in a
        valid retention manifest can be registered.
        """
        with self._connect() as conn:
            registered_stage6_dirs = {
                os.path.join(
                    os.path.realpath(os.path.expanduser(str(row["output_dir"]))),
                    "stage6-disclosures",
                )
                for row in conn.execute(
                    "SELECT output_dir FROM runs "
                    "WHERE output_dir IS NOT NULL AND output_dir != ''"
                ).fetchall()
            }
            disclosure_rows = conn.execute(
                """
                SELECT d.id, d.vuln_id, d.report_path, r.output_dir
                FROM disclosures d JOIN runs r ON r.id = d.run_id
                WHERE d.report_path IS NOT NULL AND d.report_path != ''
                """
            ).fetchall()
            catalogue_rows = conn.execute(
                """
                SELECT id, artifact_links FROM disclosed_bugs
                WHERE deleted_at IS NULL
                """
            ).fetchall()

            cache: dict[str, tuple[str, str]] = {}

            def evidence_for(disclosure_dir: str) -> tuple[str, str]:
                resolved = os.path.realpath(disclosure_dir)
                if resolved not in cache:
                    cache[resolved] = _retained_stage6_evidence(
                        Path(resolved), os.path.basename(os.path.dirname(resolved))
                    )
                return cache[resolved]

            updated_disclosure_rows = 0
            for row in disclosure_rows:
                output_dir = os.path.realpath(
                    os.path.expanduser(str(row["output_dir"] or ""))
                )
                report_value = str(row["report_path"] or "")
                report_path = os.path.realpath(
                    report_value
                    if os.path.isabs(report_value)
                    else os.path.join(output_dir, report_value)
                )
                disclosure_dir = os.path.dirname(report_path)
                expected_dir = os.path.join(
                    output_dir,
                    "stage6-disclosures",
                    str(row["vuln_id"]),
                    "disclosure",
                )
                if disclosure_dir != expected_dir or not os.path.isfile(report_path):
                    continue
                graph_path, asan_path = evidence_for(disclosure_dir)
                stored_graph = (
                    Path(os.path.relpath(graph_path, output_dir)).as_posix()
                    if graph_path
                    else ""
                )
                stored_asan = (
                    Path(os.path.relpath(asan_path, output_dir)).as_posix()
                    if asan_path
                    else ""
                )

                cursor = conn.execute(
                    """
                    UPDATE disclosures
                    SET trigger_graph_path = ?, asan_report_path = ?
                    WHERE id = ? AND (
                        COALESCE(trigger_graph_path, '') != ? OR
                        COALESCE(asan_report_path, '') != ?
                    )
                    """,
                    (
                        stored_graph,
                        stored_asan,
                        row["id"],
                        stored_graph,
                        stored_asan,
                    ),
                )
                updated_disclosure_rows += cursor.rowcount

            registered_graphs = 0
            registered_asan_reports = 0
            updated_catalogue_rows = 0
            for row in catalogue_rows:
                try:
                    artifacts = json.loads(row["artifact_links"] or "[]")
                except (json.JSONDecodeError, TypeError):
                    continue
                if not isinstance(artifacts, list):
                    continue

                disclosure_dirs = self._stage6_disclosure_dirs(
                    row["artifact_links"] or "[]", registered_stage6_dirs
                )
                evidence: list[tuple[str, str]] = []
                for disclosure_dir in sorted(disclosure_dirs):
                    graph_path, asan_path = evidence_for(disclosure_dir)
                    if graph_path:
                        evidence.append(("Stage 5 Trigger Graph", graph_path))
                    if asan_path:
                        evidence.append(("Stage 5 ASan Report", asan_path))

                valid_stage6_paths = {path for _label, path in evidence}
                retained_artifacts: list[dict[str, Any]] = []
                for artifact in artifacts:
                    if not isinstance(artifact, dict):
                        retained_artifacts.append(artifact)
                        continue
                    label = artifact.get("label")
                    path = artifact.get("path")
                    if (
                        label in {"Stage 5 Trigger Graph", "Stage 5 ASan Report"}
                        and isinstance(path, str)
                        and any(
                            path_is_within(
                                os.path.realpath(os.path.expanduser(path)),
                                disclosure_dir,
                            )
                            for disclosure_dir in disclosure_dirs
                        )
                        and os.path.realpath(os.path.expanduser(path))
                        not in valid_stage6_paths
                    ):
                        continue
                    retained_artifacts.append(artifact)

                known_paths = {
                    os.path.realpath(os.path.expanduser(str(artifact.get("path"))))
                    for artifact in retained_artifacts
                    if isinstance(artifact, dict) and artifact.get("path")
                }
                for label, path in evidence:
                    if path in known_paths:
                        continue
                    retained_artifacts.append({"label": label, "path": path})
                    known_paths.add(path)
                    if label == "Stage 5 Trigger Graph":
                        registered_graphs += 1
                    else:
                        registered_asan_reports += 1

                if retained_artifacts != artifacts:
                    conn.execute(
                        "UPDATE disclosed_bugs SET artifact_links = ?, updated_at = ? "
                        "WHERE id = ?",
                        (
                            json.dumps(retained_artifacts, ensure_ascii=False),
                            time.time(),
                            row["id"],
                        ),
                    )
                    updated_catalogue_rows += 1

        return {
            "disclosure_rows": updated_disclosure_rows,
            "catalogue_rows": updated_catalogue_rows,
            "trigger_graphs": registered_graphs,
            "asan_reports": registered_asan_reports,
        }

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

    # ── Writes ───────────────────────────────────────────────────────────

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

        cloned = list_cloned_repos(repos_dir)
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

    @staticmethod
    def _sync_disclosures_from_run(
        conn: sqlite3.Connection, run_id: int, output_dir: str,
        *, vuln_id: str | None = None,
    ) -> None:
        """Upsert Stage 6 records directly into the Web Disclosure catalogue."""
        output_root = os.path.realpath(output_dir)
        run_row = conn.execute(
            "SELECT repo_name, repo_url, target FROM runs WHERE id = ?", (run_id,)
        ).fetchone()
        fallback_name = str(run_row["repo_name"] or "") if run_row else ""
        fallback_target = str(run_row["target"] or "") if run_row else ""
        run_project = _project_name_from_repo_url(
            str(run_row["repo_url"] or "") if run_row else "",
            fallback_name or os.path.basename(os.path.realpath(fallback_target or output_root)),
        )

        def resolved_file(path: str | None) -> str | None:
            if not path or "\x00" in path:
                return None
            candidate = os.path.realpath(
                path if os.path.isabs(path) else os.path.join(output_root, path)
            )
            if not path_is_within(candidate, output_root):
                return None
            return candidate if os.path.isfile(candidate) else None

        # A cleared report path must not hide a later negative/partial result.
        # Keep the evidence and human decisions: only unreviewed records move
        # to triage, and another retained successful run takes precedence.
        bad_rows = conn.execute(
            """
            SELECT b.id, b.dedupe_key, b.summary, p.status
            FROM disclosed_bugs b
            JOIN vulnerabilities v ON v.dedupe_key = b.dedupe_key
            JOIN pocs p ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
            WHERE v.run_id = ? AND (? IS NULL OR v.vuln_id = ?)
              AND b.project = ?
              AND b.deleted_at IS NULL
              AND b.review_status = 'unreviewed'
              AND p.status != 'reproduced'
            """,
            (run_id, vuln_id, vuln_id, run_project),
        ).fetchall()
        for bad in bad_rows:
            if bad["status"] not in FAILED_STATUSES:
                # Unknown/in-progress evidence is not a completed negative review.
                continue
            alternatives = conn.execute(
                """
                SELECT r.output_dir, r.repo_name, r.repo_url, r.target,
                       p.report_path, d.report_path AS disclosure_report
                FROM vulnerabilities v JOIN runs r ON r.id = v.run_id
                JOIN pocs p ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                LEFT JOIN disclosures d ON d.run_id = v.run_id AND d.vuln_id = v.vuln_id
                WHERE v.dedupe_key = ? AND p.status = 'reproduced'
                """,
                (bad["dedupe_key"],),
            ).fetchall()
            retained_success = False
            for alternative in alternatives:
                # The key is only unique per project; another project's
                # reproduced record must not keep this one out of triage.
                alternative_project = _project_name_from_repo_url(
                    alternative["repo_url"] or "",
                    alternative["repo_name"]
                    or os.path.basename(
                        os.path.realpath(
                            alternative["target"] or alternative["output_dir"]
                        )
                    ),
                )
                if alternative_project != run_project:
                    continue
                root = Path(alternative["output_dir"]).resolve()
                for name in ("report_path", "disclosure_report"):
                    raw = alternative[name]
                    if not raw:
                        continue
                    path = Path(raw)
                    path = (path if path.is_absolute() else root / path).resolve()
                    if path.is_relative_to(root) and path.is_file():
                        retained_success = True
                        break
                if retained_success:
                    break
            if retained_success:
                continue
            note = (
                f"Evidence review required: run {run_id} records Stage 5 "
                f"status {bad['status']}; no retained successful run was found."
            )
            summary = "\n\n".join(value for value in (bad["summary"], note) if value)
            conn.execute(
                """UPDATE disclosed_bugs SET review_status = 'triage',
                   summary = ?, updated_at = ? WHERE id = ? AND review_status = 'unreviewed'""",
                (summary, time.time(), bad["id"]),
            )

        rows = conn.execute(
            """
            SELECT v.vuln_id, v.title, v.location, v.trigger, v.cwe_ids,
                   v.vulnerability_class, v.dedupe_key, v.raw_json,
                   d.report_path, d.email_path, d.zip_path,
                   d.trigger_graph_path AS disclosure_trigger_graph_path,
                   d.asan_report_path AS disclosure_asan_report_path,
                   p.report_path AS poc_report_path,
                   p.trigger_graph_path AS poc_trigger_graph_path,
                   p.asan_report_path AS poc_asan_report_path,
                   p.status AS p_status,
                   r.repo_name, r.repo_url, r.target, r."commit",
                   r.backend, r.ended_at, r.started_at, r.created_at
            FROM disclosures d
            JOIN vulnerabilities v
              ON v.run_id = d.run_id AND v.vuln_id = d.vuln_id
            JOIN runs r ON r.id = d.run_id
            LEFT JOIN pocs p
              ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
            WHERE d.run_id = ? AND (? IS NULL OR v.vuln_id = ?)
              AND d.report_path != ''
            """,
            (run_id, vuln_id, vuln_id),
        ).fetchall()
        reproduced = REPRODUCED_STATUSES
        now = time.time()
        for row in rows:
            if row["p_status"] not in reproduced:
                continue
            report_path = resolved_file(row["report_path"])
            if report_path is None or not row["dedupe_key"]:
                continue
            email_path = resolved_file(row["email_path"])
            zip_path = resolved_file(row["zip_path"])
            poc_path = resolved_file(row["poc_report_path"])
            trigger_graph_path = resolved_file(
                row["disclosure_trigger_graph_path"]
            ) or resolved_file(row["poc_trigger_graph_path"])
            asan_report_path = resolved_file(
                row["disclosure_asan_report_path"]
            ) or resolved_file(row["poc_asan_report_path"])
            finding_path = resolved_file(
                os.path.join("stage4-vulnerabilities", f"{row['vuln_id']}.json")
            )
            stage_artifacts = (
                ("Stage 4 Finding", finding_path),
                ("Stage 5 Report", poc_path),
                ("Stage 5 Trigger Graph", trigger_graph_path),
                ("Stage 5 ASan Report", asan_report_path),
                ("Stage 6 Report", report_path),
                ("Stage 6 Email", email_path),
                ("Stage 6 Zip", zip_path),
            )
            artifacts = [
                {"label": label, "path": artifact_path}
                for label, artifact_path in stage_artifacts
                if artifact_path
            ]
            finding = _loads_json_dict(row["raw_json"])
            cwe_values = _loads_json_list(row["cwe_ids"])
            class_values = _loads_json_list(row["vulnerability_class"])
            project_fallback = row["repo_name"] or os.path.basename(
                os.path.realpath(row["target"] or output_root)
            )
            project = _project_name_from_repo_url(
                row["repo_url"] or "", project_fallback
            )
            # Refresh generated links while retaining registered review notes
            # and other supplemental attachments across future run syncs.
            previous = conn.execute(
                "SELECT artifact_links FROM disclosed_bugs WHERE project = ? AND dedupe_key = ?",
                (project, row["dedupe_key"]),
            ).fetchone()
            supplements = _loads_json_list(
                previous["artifact_links"] if previous else "[]"
            )
            stage_labels = {label for label, _ in stage_artifacts}
            known_paths = {artifact["path"] for artifact in artifacts}
            for attachment in supplements if isinstance(supplements, list) else []:
                if (
                    not isinstance(attachment, dict)
                    or not isinstance(attachment.get("label"), str)
                    or not isinstance(attachment.get("path"), str)
                    or not attachment["path"]
                    or attachment["label"] in stage_labels
                    or attachment["path"] in known_paths
                ):
                    continue
                artifacts.append(attachment)
                known_paths.add(attachment["path"])
            finished_at = row["ended_at"] or row["started_at"] or row["created_at"]
            audit_date = (
                datetime.fromtimestamp(float(finished_at)).date().isoformat()
                if finished_at
                else ""
            )
            conn.execute(
                """
                INSERT INTO disclosed_bugs (
                    project, dedupe_key, title, location, cwe,
                    vulnerability_class, trigger, summary, repo_url,
                    audited_commit, audit_finished_date, model_backend,
                    review_status, artifact_links, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(project, dedupe_key) DO UPDATE SET
                    title = CASE WHEN excluded.title != ''
                        AND disclosed_bugs.review_status = 'unreviewed'
                        THEN excluded.title ELSE disclosed_bugs.title END,
                    location = CASE WHEN excluded.location != ''
                        THEN excluded.location ELSE disclosed_bugs.location END,
                    cwe = CASE WHEN excluded.cwe != ''
                        THEN excluded.cwe ELSE disclosed_bugs.cwe END,
                    vulnerability_class = CASE
                        WHEN excluded.vulnerability_class != ''
                        THEN excluded.vulnerability_class
                        ELSE disclosed_bugs.vulnerability_class END,
                    trigger = CASE WHEN excluded.trigger != ''
                        THEN excluded.trigger ELSE disclosed_bugs.trigger END,
                    summary = CASE WHEN COALESCE(disclosed_bugs.summary, '') = ''
                        THEN excluded.summary ELSE disclosed_bugs.summary END,
                    repo_url = CASE WHEN excluded.repo_url != ''
                        THEN excluded.repo_url ELSE disclosed_bugs.repo_url END,
                    audited_commit = CASE WHEN excluded.audited_commit != ''
                        THEN excluded.audited_commit
                        ELSE disclosed_bugs.audited_commit END,
                    audit_finished_date = CASE
                        WHEN excluded.audit_finished_date != ''
                        THEN excluded.audit_finished_date
                        ELSE disclosed_bugs.audit_finished_date END,
                    model_backend = CASE WHEN excluded.model_backend != ''
                        THEN excluded.model_backend
                        ELSE disclosed_bugs.model_backend END,
                    artifact_links = excluded.artifact_links,
                    updated_at = excluded.updated_at
                WHERE disclosed_bugs.deleted_at IS NULL
                """,
                (
                    project,
                    row["dedupe_key"],
                    extract_email_subject(email_path) or row["title"] or "",
                    row["location"] or "",
                    ", ".join(str(value) for value in _as_list(cwe_values)),
                    ", ".join(str(value) for value in _as_list(class_values)),
                    row["trigger"] or "",
                    finding.get("summary") or finding.get("description") or "",
                    row["repo_url"] or "",
                    row["commit"] or "",
                    audit_date,
                    row["backend"] or "",
                    "unreviewed",
                    json.dumps(artifacts, ensure_ascii=False),
                    now,
                ),
            )

    # ── Reads ────────────────────────────────────────────────────────────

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

    def register_history_disclosure(self, run_id: int, vuln_id: str) -> dict:
        """Create the catalogue link from one retained reproduced Run finding."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT r.*, v.dedupe_key, d.report_path
                FROM runs r
                JOIN vulnerabilities v ON v.run_id = r.id
                JOIN pocs p
                  ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                JOIN disclosures d
                  ON d.run_id = v.run_id AND d.vuln_id = v.vuln_id
                WHERE r.id = ? AND v.vuln_id = ? AND p.status = 'reproduced'
                """,
                (run_id, vuln_id),
            ).fetchone()
            if row is None or not row["dedupe_key"] or not row["report_path"]:
                raise ValueError(
                    "No reproduced finding with a retained Stage 6 report."
                )
            project = _run_project(dict(row))
            identity = (project, row["dedupe_key"])
            existing = conn.execute(
                """SELECT deleted_at FROM disclosed_bugs
                WHERE project = ? AND dedupe_key = ?""",
                identity,
            ).fetchone()
            if existing is not None:
                if existing["deleted_at"] is not None:
                    raise ValueError(
                        "Disclosure is in the recycle bin; restore that entry instead."
                    )
                return {"project": project, "dedupe_key": row["dedupe_key"]}
            self._sync_disclosures_from_run(
                conn, run_id, row["output_dir"], vuln_id=vuln_id
            )
            linked = conn.execute(
                """SELECT 1 FROM disclosed_bugs
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL""",
                identity,
            ).fetchone()
            if linked is None:
                raise ValueError("The retained Stage 6 report is no longer available.")
        return {"project": project, "dedupe_key": row["dedupe_key"]}

    def _disclosure_reproduction_source(
        self,
        conn: sqlite3.Connection,
        dedupe_key: str,
        project: str,
    ) -> dict | None:
        rows = conn.execute(
            """
            SELECT v.run_id, v.vuln_id, v.severity, v.cvss_score, v.title,
                   v.location, v.raw_json, r.repo_name, r.repo_url, r.branch,
                   r."commit", r.target, r.output_dir, r.wiki_path,
                   p.status AS poc_status, p.report_path AS poc_report_path
            FROM vulnerabilities v
            JOIN runs r ON r.id = v.run_id
            LEFT JOIN pocs p
              ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
            WHERE v.dedupe_key = ?
            ORDER BY CASE WHEN p.status = 'reproduced' THEN 0 ELSE 1 END,
                     r.id DESC
            """,
            (dedupe_key,),
        ).fetchall()
        rows = [
            row
            for row in rows
            if _project_name_from_repo_url(
                str(row["repo_url"] or ""),
                str(row["repo_name"] or "")
                or os.path.basename(
                    os.path.realpath(str(row["target"] or row["output_dir"] or ""))
                ),
            )
            == project
        ]
        if not rows:
            return None
        # Prefer a still-present source checkout, while retaining a database
        # source row when the checkout can be reacquired from repo_url.
        for row in rows:
            if os.path.isdir(str(row["target"] or "")):
                return dict(row)
        return dict(rows[0])

    def _registered_disclosure_reference(self, artifact_links: str) -> str:
        try:
            artifacts = json.loads(artifact_links or "[]")
        except (json.JSONDecodeError, TypeError):
            return ""
        if not isinstance(artifacts, list):
            return ""
        preferred = ("Stage 6 Report", "Stage 5 Report")
        for label in preferred:
            for artifact in artifacts:
                if not isinstance(artifact, dict) or artifact.get("label") != label:
                    continue
                raw = artifact.get("path")
                if not isinstance(raw, str) or not raw or "\x00" in raw:
                    continue
                path = os.path.realpath(raw)
                if not os.path.isfile(path):
                    continue
                if self.managed_results_dir and not path_is_within(
                    path, self.managed_results_dir
                ):
                    continue
                return os.path.dirname(path)
        return ""

    @staticmethod
    def _batch_disclosure_reproduction_sources(
        conn: sqlite3.Connection,
        identities: Iterable[tuple[str, str]],
    ) -> dict[tuple[str, str], dict[str, Any]]:
        """Resolve reproduction source rows for many disclosures in batched SQL queries."""
        wanted = set(identities)
        dedupe_keys = sorted({key for _project, key in wanted if key})
        if not dedupe_keys:
            return {}
        grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
        chunk_size = 500
        for start in range(0, len(dedupe_keys), chunk_size):
            chunk = dedupe_keys[start : start + chunk_size]
            placeholders = ",".join("?" * len(chunk))
            rows = conn.execute(
                f"""
                SELECT v.dedupe_key, v.run_id, v.vuln_id, v.severity, v.cvss_score,
                       v.title, v.location, v.raw_json, r.repo_name, r.repo_url,
                       r.branch, r."commit", r.target, r.output_dir, r.wiki_path,
                       p.status AS poc_status, p.report_path AS poc_report_path
                FROM vulnerabilities v
                JOIN runs r ON r.id = v.run_id
                LEFT JOIN pocs p
                  ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                WHERE v.dedupe_key IN ({placeholders})
                ORDER BY CASE WHEN p.status = 'reproduced' THEN 0 ELSE 1 END,
                         r.id DESC
                """,
                chunk,
            ).fetchall()
            for row in rows:
                identity = (_run_project(row), str(row["dedupe_key"] or ""))
                if identity in wanted:
                    grouped.setdefault(identity, []).append(dict(row))

        resolved: dict[tuple[str, str], dict[str, Any]] = {}
        for identity, rows in grouped.items():
            chosen = next(
                (r for r in rows if os.path.isdir(str(r.get("target") or ""))),
                rows[0],
            )
            chosen.pop("dedupe_key", None)
            resolved[identity] = chosen
        return resolved

    def list_reproduction_candidates(self) -> list[dict]:
        """List active Disclosure records that can be retested on remote HEAD."""
        latest: dict[tuple[str, str], dict] = {}
        for row in self.list_reproductions():
            latest.setdefault((row["project"], row["dedupe_key"]), row)
        candidates: list[dict] = []
        with self._connect() as conn:
            disclosures = conn.execute(
                """
                SELECT * FROM disclosed_bugs
                WHERE deleted_at IS NULL
                ORDER BY project, audit_finished_date DESC, id
                """
            ).fetchall()
            sources_by_identity = self._batch_disclosure_reproduction_sources(
                conn,
                (
                    (str(d["project"] or ""), str(d["dedupe_key"] or ""))
                    for d in disclosures
                ),
            )
            for disclosure in disclosures:
                item = dict(disclosure)
                identity = (
                    str(item.get("project") or ""),
                    str(item.get("dedupe_key") or ""),
                )
                source = sources_by_identity.get(identity)
                if source:
                    item.update(source)
                item["source_run_id"] = source.get("run_id") if source else None
                item["source_vuln_id"] = source.get("vuln_id") if source else ""
                # Preserve the public candidate names used by the existing UI
                # and operator API while making Disclosure identity canonical.
                item["run_id"] = item["source_run_id"]
                item["vuln_id"] = item["source_vuln_id"]
                item["commit"] = item.get("audited_commit") or item.get("commit") or ""
                item["reference_dir"] = self._registered_disclosure_reference(
                    str(item.get("artifact_links") or "[]")
                )
                reasons: list[str] = []
                if source is None or not item.get("raw_json"):
                    reasons.append(
                        "No linked Stage 4 vulnerability record is available."
                    )
                target = str(item.get("target") or "")
                repo_url = str(item.get("repo_url") or "")
                if not (os.path.isdir(os.path.join(target, ".git")) or repo_url):
                    reasons.append("No Git checkout or repository URL is available.")
                if not item.get("reference_dir"):
                    reasons.append(
                        "No retained Stage 5/6 reproduction context is registered."
                    )
                item["can_reproduce"] = not reasons
                item["unavailable_reasons"] = reasons
                item["latest_reproduction"] = latest.get(
                    (str(item.get("project") or ""), str(item.get("dedupe_key") or ""))
                )
                item.pop("artifact_links", None)
                item.pop("deleted_at", None)
                item.pop("updated_at", None)
                item.pop("raw_json", None)
                candidates.append(item)
        return candidates

    def get_disclosure_reproduction_candidate(
        self, project: str, dedupe_key: str
    ) -> dict | None:
        """Return one active Disclosure plus the source finding used to retest it."""
        with self._connect() as conn:
            disclosure = conn.execute(
                """
                SELECT * FROM disclosed_bugs
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL
                """,
                (project, dedupe_key),
            ).fetchone()
            if disclosure is None:
                return None
            item = dict(disclosure)
            source = self._disclosure_reproduction_source(conn, dedupe_key, project)
        if source is None:
            return None
        item.update(source)
        item["disclosure_id"] = int(disclosure["id"])
        item["project"] = project
        item["dedupe_key"] = dedupe_key
        item["source_run_id"] = source["run_id"]
        item["source_vuln_id"] = source["vuln_id"]
        item["run_id"] = source["run_id"]
        item["vuln_id"] = source["vuln_id"]
        item["base_commit"] = item.get("audited_commit") or source.get("commit") or ""
        item["reference_dir"] = self._registered_disclosure_reference(
            str(disclosure["artifact_links"] or "[]")
        )
        return item

    def create_reproduction(
        self,
        *,
        job_key: str,
        candidate: dict,
        output_dir: str,
        backend: str,
        model: str | None,
        sandbox_mode: str,
        sandbox_runtime: str,
        started_at: float,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reproduction_runs (
                    job_key, disclosure_id, project, dedupe_key,
                    source_run_id, source_vuln_id, repo_url, base_commit,
                    state, backend, model, sandbox_mode, sandbox_runtime,
                    output_dir, started_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_key,
                    candidate.get("disclosure_id"),
                    candidate.get("project") or "",
                    candidate.get("dedupe_key") or "",
                    candidate.get("source_run_id") or candidate.get("run_id"),
                    candidate.get("source_vuln_id") or candidate.get("vuln_id"),
                    candidate.get("repo_url") or "",
                    candidate.get("base_commit")
                    or candidate.get("audited_commit")
                    or "",
                    backend,
                    model,
                    sandbox_mode,
                    sandbox_runtime,
                    output_dir,
                    started_at,
                    time.time(),
                ),
            )

    def set_reproduction_revision(
        self, job_key: str, *, target_ref: str, tested_commit: str
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE reproduction_runs SET target_ref = ?, tested_commit = ?
                WHERE job_key = ? AND state = 'running'
                """,
                (target_ref, tested_commit, job_key),
            )

    def finish_reproduction(
        self,
        job_key: str,
        *,
        state: str,
        ended_at: float,
        outcome: str = "",
        disposition: str = "",
        evidence_level: str = "",
        summary: str = "",
        source_analysis: str = "",
        disclosure_update: str = "",
        result_path: str = "",
        assessment_path: str = "",
        retest_report_path: str = "",
        draft_path: str = "",
        error: str = "",
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE reproduction_runs
                SET state = ?, ended_at = ?, outcome = ?, disposition = ?,
                    evidence_level = ?, summary = ?, source_analysis = ?,
                    disclosure_update = ?, result_path = ?, assessment_path = ?,
                    retest_report_path = ?, draft_path = ?, error = ?
                WHERE job_key = ?
                """,
                (
                    state,
                    ended_at,
                    outcome,
                    disposition,
                    evidence_level,
                    summary,
                    source_analysis,
                    disclosure_update,
                    result_path,
                    assessment_path,
                    retest_report_path,
                    draft_path,
                    error,
                    job_key,
                ),
            )

    def cancel_running_reproductions(self, error: str) -> list[str]:
        ended_at = time.time()
        with self._connect() as conn:
            # Match cancel_running_runs: the immediate write lock makes the
            # SELECT and UPDATE one atomic step, so a job inserted between them
            # cannot be cancelled without being reported (or vice versa).
            conn.execute("BEGIN IMMEDIATE")
            keys = [
                str(row[0])
                for row in conn.execute(
                    "SELECT job_key FROM reproduction_runs WHERE state = 'running'"
                ).fetchall()
            ]
            if keys:
                conn.execute(
                    """
                    UPDATE reproduction_runs
                    SET state = 'cancelled', error = ?, ended_at = ?
                    WHERE state = 'running'
                    """,
                    (error, ended_at),
                )
        return keys

    def get_reproduction(self, job_key: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM reproduction_runs WHERE job_key = ?", (job_key,)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_reproductions(
        self, *, project: str | None = None, dedupe_key: str | None = None
    ) -> list[dict]:
        clauses: list[str] = []
        values: list[object] = []
        if project:
            clauses.append("project = ?")
            values.append(project)
        if dedupe_key:
            clauses.append("dedupe_key = ?")
            values.append(dedupe_key)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM reproduction_runs"
                + where
                + " ORDER BY started_at DESC, job_key DESC",
                values,
            ).fetchall()
        return [dict(row) for row in rows]

    def mark_reproduction_applied(self, job_key: str, disclosure_dir: str) -> bool:
        """Make a validated local draft the active Disclosure artifact set."""
        active = Path(disclosure_dir).resolve()
        files = {
            "Stage 6 Report": active / "report.md",
            "Stage 6 Email": active / "email.txt",
            "Stage 6 Zip": active / "disclosure.zip",
            "Stage 5 Trigger Graph": active / TRIGGER_GRAPH_FILENAME,
            "Stage 5 ASan Report": active / ASAN_REPORT_FILENAME,
        }
        with self._connect() as conn:
            # Serialize the eligibility check with the metadata update so two
            # concurrent Apply requests cannot both replace the active row.
            conn.execute("BEGIN IMMEDIATE")
            reproduction = conn.execute(
                """
                SELECT * FROM reproduction_runs
                WHERE job_key = ? AND state = 'done' AND outcome = 'reproduced'
                  AND applied_at IS NULL
                """,
                (job_key,),
            ).fetchone()
            if reproduction is None:
                return False
            disclosure = conn.execute(
                """
                SELECT artifact_links FROM disclosed_bugs
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL
                """,
                (reproduction["project"], reproduction["dedupe_key"]),
            ).fetchone()
            if disclosure is None:
                return False
            try:
                previous = json.loads(disclosure["artifact_links"] or "[]")
            except (json.JSONDecodeError, TypeError):
                previous = []
            replaced_labels = set(files)
            artifacts = [
                artifact
                for artifact in previous
                if isinstance(artifact, dict)
                and artifact.get("label") not in replaced_labels
            ]
            artifacts.extend(
                {"label": label, "path": str(path)}
                for label, path in files.items()
                if path.is_file()
            )
            now = time.time()
            conn.execute(
                """
                UPDATE disclosed_bugs
                SET audited_commit = ?, audit_finished_date = ?, model_backend = ?,
                    artifact_links = ?, updated_at = ?
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL
                """,
                (
                    reproduction["tested_commit"] or "",
                    datetime.fromtimestamp(now).date().isoformat(),
                    reproduction["backend"] or "",
                    json.dumps(artifacts, ensure_ascii=False),
                    now,
                    reproduction["project"],
                    reproduction["dedupe_key"],
                ),
            )
            cursor = conn.execute(
                "UPDATE reproduction_runs SET applied_at = ? "
                "WHERE job_key = ? AND applied_at IS NULL",
                (now, job_key),
            )
        return cursor.rowcount == 1

    def get_reproduction_candidate(self, run_id: int, vuln_id: str) -> dict | None:
        """Return one exactly reproduced vulnerability and its source run."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT v.*, r.repo_name, r.repo_url, r.branch, r."commit",
                       r.target, r.output_dir, r.wiki_path,
                       p.status AS poc_status,
                       p.report_path AS poc_report_path
                FROM vulnerabilities v
                JOIN runs r ON r.id = v.run_id
                JOIN pocs p
                  ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                WHERE v.run_id = ? AND v.vuln_id = ?
                  AND p.status = 'reproduced'
                """,
                (run_id, vuln_id),
            ).fetchone()
        if row is None:
            return None
        candidate = dict(row)
        fallback = candidate.get("repo_name") or os.path.basename(
            os.path.realpath(
                candidate.get("target") or candidate.get("output_dir") or ""
            )
        )
        candidate["project"] = _project_name_from_repo_url(
            str(candidate.get("repo_url") or ""), str(fallback or "")
        )
        return candidate

    def get_poc_terminal_candidate(self, run_id: int, vuln_id: str) -> dict | None:
        """Resolve one reproduced PoC to its server-owned working directory."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT v.run_id, v.vuln_id, v.title, v.dedupe_key,
                       r.repo_name, r.output_dir, p.status AS poc_status,
                       p.report_path AS poc_report_path,
                       d.report_path AS disclosure_report_path
                FROM vulnerabilities v
                JOIN runs r ON r.id = v.run_id
                JOIN pocs p
                  ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                LEFT JOIN disclosures d
                  ON d.run_id = v.run_id AND d.vuln_id = v.vuln_id
                WHERE v.run_id = ? AND v.vuln_id = ?
                  AND p.status = 'reproduced'
                """,
                (run_id, vuln_id),
            ).fetchone()
        if row is None:
            return None
        candidate = dict(row)
        output_dir = os.path.realpath(candidate["output_dir"])

        def registered_file(value: object) -> str | None:
            if not isinstance(value, str) or not value or "\x00" in value:
                return None
            resolved = os.path.realpath(
                value if os.path.isabs(value) else os.path.join(output_dir, value)
            )
            if not path_is_within(resolved, output_dir):
                return None
            return resolved if os.path.isfile(resolved) else None

        artifacts = []
        for label, value in (
            ("Stage 6 Report", candidate.get("disclosure_report_path")),
            ("Stage 5 Report", candidate.get("poc_report_path")),
        ):
            report_file = registered_file(value)
            if report_file:
                artifacts.append({"label": label, "path": report_file})
        terminal_paths = _terminal_paths(
            artifacts, root=self.managed_results_dir
        )
        if terminal_paths is None or terminal_paths[0] != output_dir:
            return None
        candidate["poc_dir"] = terminal_paths[1]
        candidate["poc_report_path"] = terminal_paths[2]
        return candidate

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


    # ── Database-backed Disclosure catalogue ───────────────────────────

    def list_cve_import_candidates(self) -> list[dict[str, Any]]:
        """Return confirmed local Disclosures that can be associated with a CVE."""
        result = []
        for entry in self.list_disclosed(status="confirmed"):
            if not entry.get("has_disclosure_report"):
                continue
            result.append(
                {
                    "dedupe_key": entry["dedupe_key"],
                    "project": entry["project"],
                    "title": entry.get("title") or "",
                    "review_status": entry.get("review_status") or "unreviewed",
                    "location": entry.get("location") or "",
                    "trigger": entry.get("trigger") or "",
                    "repo_url": entry.get("repo_url") or "",
                    "artifacts": entry.get("artifacts") or [],
                }
            )
        return result

    def import_cve(self, record: dict[str, Any]) -> dict[str, Any]:
        """Create or replace one CVE explicitly linked to local disclosures."""
        dedupe_keys = list(dict.fromkeys(record.get("dedupe_keys") or []))
        # A dedupe_key is only unique per project; collect every candidate so an
        # ambiguous key is rejected instead of silently binding the CVE to
        # another project's disclosure.
        available: dict[str, list[dict[str, Any]]] = {}
        for entry in self.list_cve_import_candidates():
            available.setdefault(entry["dedupe_key"], []).append(entry)
        missing = [key for key in dedupe_keys if key not in available]
        if not dedupe_keys or missing:
            raise ValueError(
                "Every selected vulnerability must be confirmed and have a local "
                "Stage 6 disclosure report."
            )
        selected: list[dict[str, Any]] = []
        for key in dedupe_keys:
            entries = available[key]
            projects = {entry["project"].casefold() for entry in entries}
            if len(projects) != 1:
                raise ValueError(
                    "Vulnerability identity is ambiguous across projects: " + key
                )
            selected.append(entries[0])
        project_names = {entry["project"].casefold() for entry in selected}
        if len(project_names) != 1:
            raise ValueError("All selected vulnerabilities must belong to one project.")

        cve_id = str(record["cve_id"])
        project = selected[0]["project"]
        project_url = str(record.get("project_url") or selected[0]["repo_url"] or "")
        now = time.time()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cves (
                    cve_id, project, year, cvss_score, severity,
                    project_url, cve_url, reference_links, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    project = excluded.project,
                    year = excluded.year,
                    cvss_score = excluded.cvss_score,
                    severity = excluded.severity,
                    project_url = excluded.project_url,
                    cve_url = excluded.cve_url,
                    reference_links = excluded.reference_links,
                    updated_at = excluded.updated_at
                """,
                (
                    cve_id,
                    project,
                    int(cve_id.split("-")[1]),
                    record.get("cvss_score"),
                    record.get("severity") or "",
                    project_url,
                    record["cve_url"],
                    json.dumps(record.get("references") or [], ensure_ascii=False),
                    now,
                ),
            )
            conn.execute("DELETE FROM cve_links WHERE cve_id = ?", (cve_id,))
            conn.executemany(
                "INSERT INTO cve_links (cve_id, dedupe_key) VALUES (?, ?)",
                [(cve_id, dedupe_key) for dedupe_key in dedupe_keys],
            )
        return next(entry for entry in self.list_cves() if entry["cve_id"] == cve_id)

    def update_cve(self, cve_id: str, record: dict[str, Any]) -> dict[str, Any] | None:
        """Update an existing CVE while keeping its identifier immutable."""
        with self._connect() as conn:
            exists = conn.execute(
                "SELECT 1 FROM cves WHERE cve_id = ?", (cve_id,)
            ).fetchone()
        if exists is None:
            return None
        return self.import_cve({**record, "cve_id": cve_id})

    def list_cves(self, project: str | None = None) -> list[dict]:
        """Return manually imported CVEs backed by local disclosure reports."""
        local_disclosures = {
            (entry["project"].casefold(), entry["dedupe_key"]): entry
            for entry in self.list_cve_import_candidates()
        }
        with self._connect() as conn:
            if project:
                rows = conn.execute(
                    "SELECT * FROM cves WHERE lower(project) = lower(?)",
                    (project,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM cves").fetchall()
            cve_projects = {
                row["cve_id"]: str(row["project"] or "").casefold() for row in rows
            }
            links = conn.execute("SELECT cve_id, dedupe_key FROM cve_links").fetchall()
            candidates = conn.execute(
                """
                SELECT l.cve_id, v.run_id, v.vuln_id, v.title, v.dedupe_key,
                       r.repo_name, r.repo_url, r.target, r."commit", r.output_dir,
                       p.report_path AS poc_report_path
                FROM cve_links l
                JOIN vulnerabilities v ON v.dedupe_key = l.dedupe_key
                JOIN runs r ON r.id = v.run_id
                JOIN pocs p
                  ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                WHERE p.status = 'reproduced'
                ORDER BY v.run_id DESC, v.vuln_id
                """
            ).fetchall()

        keys_by_cve: dict[str, list[str]] = {}
        for link in links:
            cve_project = cve_projects.get(link["cve_id"], "")
            if (cve_project, link["dedupe_key"]) in local_disclosures:
                keys_by_cve.setdefault(link["cve_id"], []).append(link["dedupe_key"])
        pocs_by_cve: dict[str, list[dict]] = {}
        seen_pocs: set[tuple[str, int, str]] = set()
        for raw in candidates:
            item = dict(raw)
            # Only attach PoCs from the CVE's own project; a shared dedupe_key
            # must not pull in another project's runs.
            candidate_project = _project_name_from_repo_url(
                item.get("repo_url") or "",
                item.get("repo_name")
                or os.path.basename(
                    os.path.realpath(item.get("target") or item["output_dir"])
                ),
            ).casefold()
            item.pop("repo_url", None)
            item.pop("target", None)
            if candidate_project != cve_projects.get(item["cve_id"], ""):
                continue
            identity = (item["cve_id"], item["run_id"], item["vuln_id"])
            if identity in seen_pocs:
                continue
            seen_pocs.add(identity)
            pocs_by_cve.setdefault(item.pop("cve_id"), []).append(item)

        result = []
        for raw in rows:
            item = dict(raw)
            if item["cve_id"] not in keys_by_cve:
                continue
            try:
                item["references"] = json.loads(item.pop("reference_links") or "[]")
            except json.JSONDecodeError:
                item["references"] = []
            item.pop("updated_at", None)
            item["dedupe_keys"] = keys_by_cve.get(item["cve_id"], [])
            item_project = str(item["project"] or "").casefold()
            item["local_disclosures"] = [
                local_disclosures[(item_project, key)]
                for key in item["dedupe_keys"]
            ]
            item["confirmed_disclosures"] = [
                entry
                for entry in item["local_disclosures"]
                if entry.get("review_status") == "confirmed"
            ]
            item["pocs"] = pocs_by_cve.get(item["cve_id"], [])
            result.append(item)

        def cve_sort_key(item: dict) -> tuple[int, int]:
            parts = item["cve_id"].split("-")
            return (-int(parts[1]), -int(parts[2]))

        result.sort(key=cve_sort_key)
        return result

    def list_disclosed(
        self,
        status: str | None = None,
        project: str | None = None,
        search: str | None = None,
        *,
        trashed: bool = False,
    ) -> list[dict]:
        self.purge_expired_disclosures()
        clauses = ["deleted_at IS NOT NULL" if trashed else "deleted_at IS NULL"]
        params: list[object] = []
        if status:
            clauses.append("review_status = ?")
            params.append(status)
        if project:
            clauses.append("project = ?")
            params.append(project)
        where_sql = " AND ".join(clauses)
        with self._connect() as conn:
            entries = [
                dict(row)
                for row in conn.execute(
                    f"""
                    SELECT * FROM disclosed_bugs
                    WHERE {where_sql}
                    ORDER BY project, audit_finished_date DESC, id
                    """,
                    params,
                ).fetchall()
            ]
            if not entries:
                return []
            cve_rows = conn.execute(
                """
                SELECT l.dedupe_key, c.project, c.cve_id, c.cve_url
                FROM cve_links l JOIN cves c ON c.cve_id = l.cve_id
                ORDER BY c.cve_id
                """
            ).fetchall()
            reproduced_rows = conn.execute(
                """
                SELECT v.dedupe_key, v.run_id, v.vuln_id, v.title,
                       p.report_path AS poc_report_path,
                       r."commit", r.repo_name, r.repo_url, r.target, r.output_dir,
                       p.status AS poc_status
                FROM vulnerabilities v
                JOIN runs r ON r.id = v.run_id
                JOIN pocs p
                  ON p.run_id = v.run_id AND p.vuln_id = v.vuln_id
                WHERE p.status = 'reproduced'
                ORDER BY v.run_id DESC, v.vuln_id
                """
            ).fetchall()
            repro_sql = (
                "SELECT * FROM reproduction_runs"
                + (" WHERE project = ?" if project else "")
                + " ORDER BY started_at DESC, job_key DESC"
            )
            reproduction_rows = conn.execute(
                repro_sql,
                (project,) if project else (),
            ).fetchall()

        needed_projects = {row["project"] for row in entries}
        needed_identities = {(row["project"], row["dedupe_key"]) for row in entries}

        cves_by_key: dict[tuple[str, str], list[dict[str, str]]] = {}
        keys_by_cve: dict[str, list[str]] = {}
        for cve in cve_rows:
            cve_identity = (
                str(cve["project"] or "").casefold(),
                str(cve["dedupe_key"] or ""),
            )
            cves_by_key.setdefault(cve_identity, []).append(
                {"cve_id": cve["cve_id"], "cve_url": cve["cve_url"]}
            )
            keys_by_cve.setdefault(cve["cve_id"], []).append(cve["dedupe_key"])

        history_by_identity: dict[tuple[str, str], list[dict]] = {}
        poc_by_key: dict[tuple[str, str], dict] = {}
        for raw in reproduced_rows:
            proj = _run_project(raw)
            if proj not in needed_projects:
                continue
            identity = (proj, raw["dedupe_key"])
            if identity in needed_identities:
                history_by_identity.setdefault(identity, []).append(
                    {
                        "dedupe_key": raw["dedupe_key"],
                        "run_id": raw["run_id"],
                        "vuln_id": raw["vuln_id"],
                        "title": raw["title"],
                        "commit": raw["commit"],
                        "poc_status": raw["poc_status"],
                    }
                )
            if identity in poc_by_key:
                continue
            report_path = _registered_stage5_report(
                str(raw["output_dir"] or ""), raw["poc_report_path"]
            )
            if report_path is None:
                # A stale historical ``reproduced`` row without a retained
                # report is not a runnable Terminal target.  Leave it out so
                # the Disclosure view can show the explicit missing reason.
                continue
            poc_by_key[identity] = {
                "dedupe_key": raw["dedupe_key"],
                "run_id": raw["run_id"],
                "vuln_id": raw["vuln_id"],
                "title": raw["title"],
                "poc_report_path": raw["poc_report_path"],
            }

        latest_reproductions: dict[tuple[str, str], dict] = {}
        for repro_row in reproduction_rows:
            reproduction = dict(repro_row)
            latest_reproductions.setdefault(
                (reproduction["project"], reproduction["dedupe_key"]),
                reproduction,
            )

        for row in entries:
            identity = (row["project"], row["dedupe_key"])
            row["history_sources"] = history_by_identity.get(identity, [])
            try:
                artifacts = json.loads(row.pop("artifact_links") or "[]")
            except (json.JSONDecodeError, TypeError):
                artifacts = []
            terminal_paths = (
                None
                if trashed
                else _terminal_paths(artifacts, root=self.managed_results_dir)
            )
            row["has_disclosure_report"] = _has_local_disclosure_report(artifacts)
            row["artifacts"] = [
                {"index": index, "label": artifact.get("label") or "Artifact"}
                for index, artifact in enumerate(artifacts)
                if isinstance(artifact, dict) and artifact.get("path")
            ]
            row["terminal"] = (
                {
                    "vuln_id": terminal_paths[3],
                    "title": row.get("title") or terminal_paths[3],
                }
                if terminal_paths is not None and not trashed
                else None
            )
            row["cves"] = (
                cves_by_key.get(
                    (
                        str(row.get("project") or "").casefold(),
                        str(row.get("dedupe_key") or ""),
                    ),
                    [],
                )
                if row.get("review_status") == "confirmed"
                else []
            )
            row["poc"] = poc_by_key.get(identity)
            row["latest_reproduction"] = latest_reproductions.get(
                (str(row.get("project") or ""), str(row.get("dedupe_key") or ""))
            )
            if row["poc"] is None:
                for cve in row["cves"]:
                    row["poc"] = next(
                        (
                            poc_by_key[(row["project"], key)]
                            for key in keys_by_cve.get(cve["cve_id"], [])
                            if (row["project"], key) in poc_by_key
                        ),
                        None,
                    )
                    if row["poc"] is not None:
                        break
        terms = (search or "").casefold().split()
        if terms:
            filtered: list[dict] = []
            for row in entries:
                values = [
                    row.get("project"),
                    row.get("title"),
                    row.get("location"),
                    row.get("cwe"),
                    row.get("vulnerability_class"),
                    row.get("trigger"),
                    row.get("summary"),
                    row.get("repo_url"),
                    row.get("audited_commit"),
                    row.get("audit_finished_date"),
                    row.get("model_backend"),
                    row.get("review_status"),
                    row.get("dedupe_key"),
                ]
                values.extend(
                    value
                    for cve in row.get("cves") or []
                    for value in (cve.get("cve_id"), cve.get("cve_url"))
                )
                values.extend(
                    value
                    for source in row.get("history_sources") or []
                    for value in (f"Run #{source['run_id']}", source["vuln_id"], source["title"])
                )
                poc = row.get("terminal") or row.get("poc") or {}
                values.extend((poc.get("run_id"), poc.get("vuln_id"), poc.get("title")))
                values.extend(
                    artifact.get("label") for artifact in row.get("artifacts") or []
                )
                haystack = "\n".join(
                    str(value).casefold() for value in values if value is not None
                )
                if all(term in haystack for term in terms):
                    filtered.append(row)
            entries = filtered
        return entries

    def list_disclosure_trash(
        self,
        project: str | None = None,
        search: str | None = None,
    ) -> list[dict]:
        """Return recoverable Disclosure records awaiting expiry."""
        entries = self.list_disclosed(project=project, search=search, trashed=True)
        for entry in entries:
            deleted_at = float(entry.get("deleted_at") or 0)
            entry["purge_at"] = deleted_at + DISCLOSURE_TRASH_RETENTION_SECONDS
        return entries

    def purge_expired_disclosures(self, *, now: float | None = None) -> int:
        """Permanently remove Disclosure records after the trash retention period."""
        with self._connect() as conn:
            return self._purge_expired_disclosures(
                conn, time.time() if now is None else now
            )

    def purge_all_trashed_disclosures(self) -> int:
        """Permanently remove every Disclosure record currently in the trash."""
        with self._connect() as conn:
            return self._purge_expired_disclosures(
                conn, time.time() + DISCLOSURE_TRASH_RETENTION_SECONDS + 1
            )

    def purge_trashed_disclosures(self, identities: Iterable[tuple[str, str]]) -> int:
        """Permanently remove selected Disclosure records from the trash."""
        selected = {
            (str(project), str(dedupe_key))
            for project, dedupe_key in identities
            if project and dedupe_key
        }
        if not selected:
            return 0
        with self._connect() as conn:
            return self._purge_expired_disclosures(
                conn,
                time.time() + DISCLOSURE_TRASH_RETENTION_SECONDS + 1,
                selected,
            )

    def trash_disclosure(
        self,
        project: str,
        dedupe_key: str,
        *,
        deleted_at: float | None = None,
    ) -> bool:
        """Move one active Disclosure into recoverable trash."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE disclosed_bugs
                SET deleted_at = ?, updated_at = ?
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL
                """,
                (
                    time.time() if deleted_at is None else deleted_at,
                    time.time(),
                    project,
                    dedupe_key,
                ),
            )
        return cursor.rowcount > 0

    def restore_disclosure(self, project: str, dedupe_key: str) -> bool:
        """Restore one Disclosure from trash with its prior status intact."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE disclosed_bugs
                SET deleted_at = NULL, updated_at = ?
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NOT NULL
                """,
                (time.time(), project, dedupe_key),
            )
        return cursor.rowcount > 0

    def disclosure_dedupe_index(self) -> list[dict[str, str]]:
        """Return minimal database metadata used by Stage 6 deduplication."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT project, dedupe_key, title, location, cwe,
                       vulnerability_class, trigger, summary, artifact_links
                FROM disclosed_bugs
                WHERE deleted_at IS NULL
                ORDER BY project, id
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def get_disclosed_terminal_candidate(
        self, project: str, dedupe_key: str
    ) -> dict | None:
        """Resolve one Disclosure's registered Stage 5 report directory."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT project, title, artifact_links
                FROM disclosed_bugs
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL
                """,
                (project, dedupe_key),
            ).fetchone()
        if row is None:
            return None
        try:
            artifacts = json.loads(row["artifact_links"] or "[]")
        except (json.JSONDecodeError, TypeError):
            return None
        if not isinstance(artifacts, list):
            return None
        terminal_paths = _terminal_paths(
            artifacts, root=self.managed_results_dir
        )
        if terminal_paths is None:
            return None
        output_dir, poc_dir, report_file, vuln_id = terminal_paths

        run_id = 0
        poc_status = ""
        with self._connect() as conn:
            run_rows = conn.execute(
                """
                SELECT r.id, r.output_dir, p.status AS poc_status
                FROM runs r
                LEFT JOIN pocs p
                  ON p.run_id = r.id AND p.vuln_id = ?
                ORDER BY r.id DESC
                """,
                (vuln_id,),
            ).fetchall()
        for run_row in run_rows:
            if os.path.realpath(run_row["output_dir"] or "") == output_dir:
                run_id = int(run_row["id"])
                poc_status = run_row["poc_status"] or ""
                break
        return {
            "run_id": run_id,
            "vuln_id": vuln_id,
            "title": row["title"] or vuln_id,
            "project": row["project"] or "",
            "dedupe_key": dedupe_key,
            "output_dir": output_dir,
            "poc_dir": poc_dir,
            "poc_report_path": report_file,
            "poc_status": poc_status,
        }

    def get_disclosed_artifact(
        self, project: str, dedupe_key: str, artifact_index: int
    ) -> dict | None:
        """Resolve one indexed artifact from a database Disclosure record."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT artifact_links FROM disclosed_bugs
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL
                """,
                (project, dedupe_key),
            ).fetchone()
        if row is None:
            return None
        try:
            artifacts = json.loads(row["artifact_links"] or "[]")
        except (json.JSONDecodeError, TypeError):
            return None
        if (
            not isinstance(artifacts, list)
            or artifact_index < 0
            or artifact_index >= len(artifacts)
            or not isinstance(artifacts[artifact_index], dict)
        ):
            return None
        artifact = artifacts[artifact_index]
        path = artifact.get("path")
        if not isinstance(path, str) or not path:
            return None
        return {"label": artifact.get("label") or "Artifact", "path": path}

    def disclosed_summary(self) -> dict:
        self.purge_expired_disclosures()
        with self._connect() as conn:
            count_rows = conn.execute(
                """
                SELECT COALESCE(review_status, 'unreviewed') AS review_status,
                       COUNT(*) AS count
                FROM disclosed_bugs
                WHERE deleted_at IS NULL
                GROUP BY COALESCE(review_status, 'unreviewed')
                """
            ).fetchall()
            project_rows = conn.execute(
                """
                SELECT DISTINCT project
                FROM disclosed_bugs
                WHERE deleted_at IS NULL
                ORDER BY project
                """
            ).fetchall()
        counts = {str(row["review_status"]): int(row["count"]) for row in count_rows}
        projects = [str(row["project"]) for row in project_rows]
        return {"counts": counts, "projects": projects}

    def set_disclosed_status(self, project: str, dedupe_key: str, status: str) -> bool:
        """Persist one disclosure review status exclusively in SQLite."""
        if status not in DISCLOSURE_REVIEW_STATUSES:
            return False
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE disclosed_bugs SET review_status = ?, updated_at = ?
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL
                """,
                (status, time.time(), project, dedupe_key),
            )
            if cursor.rowcount > 0 and status != "confirmed":
                conn.execute(
                    """
                    DELETE FROM cve_links WHERE dedupe_key = ?
                      AND cve_id IN (
                          SELECT cve_id FROM cves WHERE lower(project) = lower(?)
                      )
                    """,
                    (dedupe_key, project),
                )
                conn.execute(
                    """
                    DELETE FROM cves
                    WHERE NOT EXISTS (
                        SELECT 1 FROM cve_links
                        WHERE cve_links.cve_id = cves.cve_id
                    )
                    """
                )
        return cursor.rowcount > 0

    def update_disclosed_entry(
        self,
        project: str,
        dedupe_key: str,
        metadata: dict[str, str],
        *,
        cve_ids: list[str] | None = None,
    ) -> bool:
        """Update metadata and, for confirmed records, CVE associations atomically."""
        fields = (
            "title",
            "location",
            "cwe",
            "vulnerability_class",
            "trigger",
            "summary",
            "repo_url",
            "audited_commit",
            "audit_finished_date",
            "model_backend",
        )
        values = [str(metadata.get(field) or "") for field in fields]
        assignments = ", ".join(f"{field} = ?" for field in fields)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            disclosed = conn.execute(
                """
                SELECT review_status FROM disclosed_bugs
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL
                """,
                (project, dedupe_key),
            ).fetchone()
            if disclosed is None:
                return False

            normalized_cve_ids = (
                list(dict.fromkeys(cve_ids)) if cve_ids is not None else None
            )
            if normalized_cve_ids is not None:
                if disclosed["review_status"] != "confirmed":
                    raise ValueError(
                        "CVE associations can only be edited for confirmed Disclosures."
                    )
                placeholders = ", ".join("?" for _ in normalized_cve_ids)
                cve_rows = (
                    conn.execute(
                        f"SELECT cve_id, project FROM cves "
                        f"WHERE cve_id IN ({placeholders})",
                        normalized_cve_ids,
                    ).fetchall()
                    if normalized_cve_ids
                    else []
                )
                found = {row["cve_id"]: row["project"] for row in cve_rows}
                missing = [
                    cve_id for cve_id in normalized_cve_ids if cve_id not in found
                ]
                if missing:
                    raise ValueError(f"Unknown CVE: {', '.join(missing)}")
                wrong_project = [
                    cve_id
                    for cve_id, cve_project in found.items()
                    if str(cve_project).casefold() != project.casefold()
                ]
                if wrong_project:
                    raise ValueError(
                        "CVE project does not match this Disclosure: "
                        + ", ".join(wrong_project)
                    )

            cursor = conn.execute(
                f"""
                UPDATE disclosed_bugs
                SET {assignments}, updated_at = ?
                WHERE project = ? AND dedupe_key = ? AND deleted_at IS NULL
                """,
                (*values, time.time(), project, dedupe_key),
            )
            if normalized_cve_ids is not None:
                conn.execute(
                    """
                    DELETE FROM cve_links WHERE dedupe_key = ?
                      AND cve_id IN (
                          SELECT cve_id FROM cves WHERE lower(project) = lower(?)
                      )
                    """,
                    (dedupe_key, project),
                )
                conn.executemany(
                    "INSERT INTO cve_links (cve_id, dedupe_key) VALUES (?, ?)",
                    [(cve_id, dedupe_key) for cve_id in normalized_cve_ids],
                )
                conn.execute(
                    """
                    DELETE FROM cves
                    WHERE NOT EXISTS (
                        SELECT 1 FROM cve_links
                        WHERE cve_links.cve_id = cves.cve_id
                    )
                    """
                )
        return cursor.rowcount > 0
