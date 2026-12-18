"""Audit job lifecycle, SSE streaming, and global job registry routes."""

from __future__ import annotations

import time
from typing import TYPE_CHECKING

from fastapi import Header, HTTPException
from fastapi.responses import StreamingResponse

from ...repos import RepoError, validate_remote_repo_url
from .. import server as _server
from ..job import AuditStartParams, JobConflictError, JobValidationError
from ..local_directories import LocalDirectoryPickerError, validate_local_audit_target
from ..schemas import AuditStartRequest

if TYPE_CHECKING:
    from ..server import _AppContext

def register_audit_and_job_routes(ctx: _AppContext) -> None:
    app = ctx.app
    manager = ctx.manager

    @app.post("/api/audit", status_code=202)
    async def start_audit(request: AuditStartRequest) -> dict:
        settings = ctx.settings
        target_choices = sum(
            bool(value)
            for value in (
                request.repository,
                request.git_url,
                request.local_directory,
            )
        )
        if target_choices != 1:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Select exactly one managed repository, Git repository URL, "
                    "or local code folder."
                ),
            )
        target = None
        git_url = None
        wiki_path = (
            _server._resolve_managed_wiki(request.wiki, settings.wikis_dir)
            if request.wiki
            else None
        )
        if request.repository:
            target = _server._resolve_managed_repository(request.repository, settings.repos_dir)
        elif request.local_directory:
            selection = app.state.local_directory_selections.pop(
                request.local_directory, None
            )
            if selection is None or selection[1] < time.monotonic():
                raise HTTPException(
                    status_code=400,
                    detail="The local folder selection is missing or expired; choose it again.",
                )
            try:
                target = validate_local_audit_target(selection[0])
            except LocalDirectoryPickerError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        else:
            try:
                git_url = validate_remote_repo_url(request.git_url or "")
            except RepoError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        await ctx.require_sandbox_environment(
            settings.backend, settings.sandbox_mode, settings.sandbox_runtime
        )
        provider = settings.provider()
        try:
            job = await manager.start(
                AuditStartParams(
                    target=target,
                    git_url=git_url,
                    update_repo=not bool(request.local_directory),
                    wiki=wiki_path,
                    max_parallel=request.max_parallel,
                    full_analysis=request.full_analysis,
                    backend=settings.backend,
                    model=provider.model if provider.mode == "custom" else None,
                    provider_mode=provider.mode,
                    provider_base_url=provider.base_url or None,
                    provider_api_key=provider.api_key or None,
                    target_au_count=-1,
                    log_level=settings.log_level,
                    repos_dir=settings.repos_dir,
                    results_dir=settings.results_dir,
                    sandbox_mode=settings.sandbox_mode,
                    sandbox_runtime=settings.sandbox_runtime,
                )
            )
        except JobValidationError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        except JobConflictError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
        return job.status()

    @app.post("/api/audit/{run_id}/stop")
    def stop_audit(run_id: int) -> dict:
        job = ctx.audit_job_or_404(run_id)
        if not job.stop():
            raise HTTPException(status_code=409, detail="That audit is not running.")
        return job.status()

    @app.get("/api/audit/{run_id}/status")
    def audit_status(run_id: int) -> dict:
        return ctx.audit_job_or_404(run_id).status()

    @app.get("/api/audit/{run_id}/processes")
    def audit_processes(run_id: int) -> dict:
        try:
            return ctx.audit_job_or_404(run_id).process_tree()
        except JobConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/api/audit/{run_id}/events")
    def audit_events(
        run_id: int,
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        return _server._sse_stream(ctx.audit_job_or_404(run_id).bus, last_event_id)

    @app.get("/api/jobs")
    def list_jobs() -> dict:
        """Active and recently finished jobs (sidebar + History live badges)."""
        return {
            "jobs": ctx.jobs_snapshot(),
            "external_maintenance_supported": True,
        }

    @app.get("/api/jobs/events")
    def job_events(
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    ) -> StreamingResponse:
        """Run-tagged lifecycle events for every job."""
        return _server._sse_stream(manager.bus, last_event_id)
