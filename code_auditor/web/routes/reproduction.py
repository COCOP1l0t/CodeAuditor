"""Latest-source reproduction lifecycle, draft apply, and evidence routes."""

from __future__ import annotations

import os
import secrets
import shutil
import sqlite3
import stat
import time
from typing import TYPE_CHECKING

from fastapi import Header, HTTPException, Query
from fastapi.responses import PlainTextResponse, StreamingResponse

from ...logger import get_logger
from ...retention import RetentionError, export_retained_artifacts
from ...sandbox_records import list_sandbox_executions
from ...utils import path_is_within
from .. import server as _server
from ..job import (
    JOB_REPRODUCTION,
    JobConflictError,
    JobValidationError,
    ReproductionStartParams,
)
from ..schemas import ReproductionStartRequest

if TYPE_CHECKING:
    from ..server import _AppContext

logger = get_logger("web.server")


def register_reproduction_routes(ctx: _AppContext) -> None:
    app = ctx.app
    store = ctx.store
    manager = ctx.manager

    @app.get("/api/reproduction/candidates")
    def reproduction_candidates() -> dict:
        candidates = store.list_reproduction_candidates()
        return {"candidates": candidates, "total": len(candidates)}

    @app.get("/api/reproduction/history")
    def reproduction_history(
        project: str | None = Query(
            default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$"
        ),
    ) -> dict:
        entries = store.list_reproductions(project=project)
        return {"entries": entries, "total": len(entries)}

    @app.post("/api/reproduction/{job_key}/apply")
    def apply_reproduction_draft(job_key: str) -> dict:
        with ctx.apply_draft_lock:
            return _apply_reproduction_draft_locked(job_key)

    def _apply_reproduction_draft_locked(job_key: str) -> dict:
        settings = ctx.settings
        record = ctx.reproduction_record_or_404(job_key)
        if record.get("state") != "done" or record.get("outcome") != "reproduced":
            raise HTTPException(
                status_code=409,
                detail="Only a completed successful reproduction draft can be applied.",
            )
        if record.get("applied_at"):
            raise HTTPException(status_code=409, detail="That draft is already active.")
        draft = os.path.realpath(str(record.get("draft_path") or ""))
        if not path_is_within(draft, settings.reproductions_dir) or not os.path.isdir(
            draft
        ):
            raise HTTPException(status_code=404, detail="Disclosure draft not found.")
        issues = _server.validate_stage6_disclosure(draft)
        if issues:
            raise HTTPException(
                status_code=400,
                detail="Disclosure draft validation failed: "
                + "; ".join(issue.description for issue in issues),
            )
        candidate = store.get_disclosure_reproduction_candidate(
            str(record["project"]), str(record["dedupe_key"])
        )
        active = os.path.realpath(
            str(candidate.get("reference_dir") if candidate else "")
        )
        if (
            not active
            or os.path.basename(active) != "disclosure"
            or not path_is_within(active, settings.results_dir)
            or not os.path.isdir(active)
        ):
            raise HTTPException(
                status_code=409,
                detail="The active managed Disclosure directory cannot be resolved.",
            )
        parent = os.path.dirname(active)
        revisions = os.path.join(parent, "revisions")
        try:
            revisions_stat = os.lstat(revisions)
        except FileNotFoundError:
            try:
                os.mkdir(revisions, mode=0o700)
                revisions_stat = os.lstat(revisions)
            except OSError as exc:
                raise HTTPException(
                    status_code=409,
                    detail=f"Could not prepare Disclosure revision directory: {exc}",
                ) from exc
        except OSError as exc:
            raise HTTPException(
                status_code=409,
                detail=f"Could not inspect Disclosure revision directory: {exc}",
            ) from exc
        if not stat.S_ISDIR(revisions_stat.st_mode) or not path_is_within(
            revisions, settings.results_dir
        ):
            raise HTTPException(
                status_code=409,
                detail="Disclosure revision path must be a managed real directory.",
            )
        stamp = time.strftime("%Y%m%d-%H%M%S")
        backup = os.path.join(
            revisions,
            f"{stamp}-{_server._safe_revision_component(record.get('base_commit'))}",
        )
        staging = os.path.join(parent, f".disclosure-update-{secrets.token_hex(6)}")
        if os.path.exists(backup) or os.path.exists(staging):
            raise HTTPException(
                status_code=409, detail="Disclosure revision path collision."
            )
        moved_old = False
        installed_new = False
        try:
            export_retained_artifacts(
                draft,
                staging,
                required_paths=(
                    "report.md",
                    "email.txt",
                    "disclosure.zip",
                    "reproduce.sh",
                ),
            )
            os.replace(active, backup)
            moved_old = True
            os.replace(staging, active)
            installed_new = True
            if not store.mark_reproduction_applied(job_key, active):
                raise RuntimeError(
                    "reproduction record changed before the draft was applied"
                )
        except (OSError, RetentionError, RuntimeError, sqlite3.Error) as exc:
            if installed_new and os.path.isdir(active):
                try:
                    shutil.rmtree(active)
                except OSError as rollback_exc:
                    logger.warning("Rollback failed removing %s: %s", active, rollback_exc)
            if moved_old and os.path.isdir(backup) and not os.path.exists(active):
                try:
                    os.replace(backup, active)
                except OSError as rollback_exc:
                    logger.warning(
                        "Rollback failed restoring %s to %s: %s",
                        backup,
                        active,
                        rollback_exc,
                    )
            if os.path.isdir(staging):
                shutil.rmtree(staging, ignore_errors=True)
            raise HTTPException(
                status_code=409, detail=f"Could not apply draft: {exc}"
            ) from exc
        return {
            "ok": True,
            "backup_dir": backup,
            "entry": store.get_reproduction(job_key),
        }

    @app.post("/api/reproduction", status_code=202)
    async def start_reproduction(request: ReproductionStartRequest) -> dict:
        settings = ctx.settings
        await ctx.require_sandbox_environment(
            settings.backend, settings.sandbox_mode, settings.sandbox_runtime
        )
        provider = settings.provider()
        try:
            job = await manager.start_reproduction(
                ReproductionStartParams(
                    project=request.project or "",
                    dedupe_key=request.dedupe_key or "",
                    run_id=request.run_id,
                    vuln_id=request.vuln_id or "",
                    backend=settings.backend,
                    model=provider.model if provider.mode == "custom" else None,
                    provider_mode=provider.mode,
                    provider_base_url=provider.base_url or None,
                    provider_api_key=provider.api_key or None,
                    log_level=settings.log_level,
                    reproductions_dir=settings.reproductions_dir,
                    repos_dir=settings.repos_dir,
                    wikis_dir=settings.wikis_dir,
                    sandbox_mode=settings.sandbox_mode,
                    sandbox_runtime=settings.sandbox_runtime,
                )
            )
        except JobValidationError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        except JobConflictError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
        return job.status()

    @app.post("/api/reproduction/{job_key}/stop")
    def stop_reproduction(job_key: str) -> dict:
        job = ctx.reproduction_job_or_404(job_key)
        if not job.stop():
            raise HTTPException(
                status_code=409, detail="That reproduction is not running."
            )
        return job.status()

    @app.get("/api/reproduction/{job_key}/status")
    def reproduction_status(job_key: str) -> dict:
        job = manager.get_job(job_key)
        if job is not None and job.kind == JOB_REPRODUCTION:
            return job.status()
        return ctx.reproduction_record_or_404(job_key)

    @app.get("/api/reproduction/{job_key}/events")
    def reproduction_events(
        job_key: str,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        return _server._sse_stream(ctx.reproduction_job_or_404(job_key).bus, last_event_id)

    @app.get("/api/reproduction/{job_key}/results")
    def reproduction_results(job_key: str) -> dict:
        return _server._scan_results(ctx.reproduction_output_or_404(job_key))

    @app.get("/api/reproduction/{job_key}/agent-log")
    def reproduction_agent_log(
        job_key: str,
        download: bool = Query(default=False),
    ):
        return _server._agent_log_response(ctx.reproduction_output_or_404(job_key), download)

    @app.get("/api/reproduction/{job_key}/results/file")
    def reproduction_result_file(
        job_key: str,
        path: str = Query(min_length=1, max_length=4096),
    ) -> PlainTextResponse:
        return _server._output_file_response(
            ctx.reproduction_output_or_404(job_key), path, download=False
        )

    @app.get("/api/reproduction/{job_key}/sandbox-executions")
    def reproduction_sandbox_executions(job_key: str) -> dict:
        output_dir = ctx.reproduction_output_or_404(job_key)
        records = (
            list_sandbox_executions(output_dir, job_key=job_key)
            if output_dir
            else []
        )
        return {
            "executions": records,
            "total": len(records),
            "coverage": "recorded-container-launches",
        }
