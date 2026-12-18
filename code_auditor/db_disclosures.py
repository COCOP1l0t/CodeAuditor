"""Disclosure catalogue, recycle bin/purge, and CVE registry mixin for :class:`AuditStore`."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import sqlite3
import time
from collections.abc import Callable, Iterable
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from .db_constants import (
    DISCLOSURE_REVIEW_STATUSES,
    DISCLOSURE_TRASH_RETENTION_SECONDS,
)
from .db_scan import (
    _VULN_ID_PATTERN,
    _as_list,
    _has_local_disclosure_report,
    _loads_json_dict,
    _loads_json_list,
    _project_name_from_repo_url,
    _prune_trajectory_refs,
    _registered_stage5_report,
    _retained_stage6_evidence,
    _run_project,
    _terminal_paths,
)
from .disclosures import extract_email_subject
from .logger import get_logger
from .reproduction_status import FAILED_STATUSES, REPRODUCED_STATUSES
from .utils import path_is_within

logger = get_logger("db")


class _DisclosureStoreMixin:
    """SQLite persistence mixin for disclosures, trash/purge, and CVEs."""

    if TYPE_CHECKING:
        managed_results_dir: str | None
        def _connect(self) -> contextlib.AbstractContextManager[sqlite3.Connection]: ...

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
