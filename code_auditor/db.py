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
import os
import sqlite3
import time
from collections.abc import Iterator

from .db_constants import (
    _POC_BACKFILL_OUTPUT_LIKE as _POC_BACKFILL_OUTPUT_LIKE,
    _POC_BACKFILL_OUTPUT_SUFFIX as _POC_BACKFILL_OUTPUT_SUFFIX,
    DISCLOSURE_REVIEW_STATUSES as DISCLOSURE_REVIEW_STATUSES,
    DISCLOSURE_TRASH_RETENTION_DAYS as DISCLOSURE_TRASH_RETENTION_DAYS,
    DISCLOSURE_TRASH_RETENTION_SECONDS as DISCLOSURE_TRASH_RETENTION_SECONDS,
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
from .db_disclosures import _DisclosureStoreMixin
from .db_migrations import _MigrationStoreMixin
from .db_planner import _PlannerStoreMixin
from .db_reproductions import _ReproductionStoreMixin
from .db_runs import _RunStoreMixin
from .db_scan import (
    _VULN_ID_PATTERN as _VULN_ID_PATTERN,
    _as_list as _as_list,
    _find_output_dirs as _find_output_dirs,
    _has_local_disclosure_report as _has_local_disclosure_report,
    _loads_json_dict as _loads_json_dict,
    _loads_json_list as _loads_json_list,
    _map_repo_target as _map_repo_target,
    _parse_output_dir_date as _parse_output_dir_date,
    _project_name_from_repo_url as _project_name_from_repo_url,
    _prune_trajectory_refs as _prune_trajectory_refs,
    _registered_stage5_report as _registered_stage5_report,
    _retained_stage6_evidence as _retained_stage6_evidence,
    _run_project as _run_project,
    _terminal_paths as _terminal_paths,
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
from .logger import get_logger
from .repos import list_cloned_repos as list_cloned_repos
from .secret_cipher import (
    ENCRYPTED_PREFIX,
    SecretCipher,
    SecretCipherError,
)

DEFAULT_DB_PATH = os.path.join("~", ".code_auditor", "audits.db")
logger = get_logger("db")


class AuditStore(
    _MigrationStoreMixin,
    _RunStoreMixin,
    _ReproductionStoreMixin,
    _DisclosureStoreMixin,
    _PlannerStoreMixin,
):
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
