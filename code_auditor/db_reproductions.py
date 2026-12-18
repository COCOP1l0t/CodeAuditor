"""Latest-source reproduction and terminal candidate store mixin for :class:`AuditStore`."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import time
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .db_scan import (
    _project_name_from_repo_url,
    _run_project,
    _terminal_paths,
)
from .logger import get_logger
from .poc_artifacts import (
    ASAN_REPORT_FILENAME,
    TRIGGER_GRAPH_FILENAME,
)
from .utils import path_is_within

logger = get_logger("db")


class _ReproductionStoreMixin:
    """SQLite persistence mixin for latest-source reproduction runs and terminal targets."""

    if TYPE_CHECKING:
        managed_results_dir: str | None
        def _connect(self) -> contextlib.AbstractContextManager[sqlite3.Connection]: ...
        def purge_expired_disclosures(self, *, now: float | None = None) -> int: ...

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
