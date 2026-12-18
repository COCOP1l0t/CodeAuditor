"""Repositories, wikis, audit history, trajectories, planner, and HITL outbox routes."""

from __future__ import annotations

import asyncio
import re
import secrets
import time
from typing import TYPE_CHECKING

from fastapi import Header, HTTPException, Query

from ...sandbox_records import list_sandbox_executions
from ...wikis import list_local_wikis
from .. import server as _server
from ..job import JobConflictError, JobValidationError
from ..local_directories import (
    LocalDirectoryPickerError,
    LocalDirectoryPickerUnavailable,
    validate_local_audit_target,
)
from ..schemas import (
    _DEDUPE_KEY_PATTERN,
    _REPOSITORY_NAME_PATTERN,
    ImportRequest,
    OutboxDecisionRequest,
    RunKind,
    RunStatus,
)
from ..server import (
    _LOCAL_DIRECTORY_TOKEN_TTL_SECONDS,
    _resolve_managed_repository,
)

if TYPE_CHECKING:
    from ..server import _AppContext

def register_history_and_planner_routes(ctx: _AppContext) -> None:
    app = ctx.app
    store = ctx.store
    manager = ctx.manager

    @app.get("/api/repos")
    def list_repos() -> dict:
        """Cloned repositories available for selection as audit targets."""
        repos_dir = ctx.settings.repos_dir
        return {
            "repos_dir": repos_dir,
            "repos": [
                {"name": repo["name"]} for repo in _server.list_cloned_repos(repos_dir)
            ],
        }

    @app.post("/api/local-directories/select")
    async def select_local_directory(
        selection_token: str = Header(
            default="", max_length=128, alias="X-CodeAuditor-Token"
        ),
    ) -> dict:
        """Open a native chooser and issue a short-lived opaque target token."""
        if not _server._tokens_match(selection_token, app.state.terminal_token):
            raise HTTPException(
                status_code=403,
                detail="Local folder selection authorization failed.",
            )
        try:
            selected = await asyncio.to_thread(_server.choose_local_directory)
            if selected is not None:
                selected = validate_local_audit_target(selected)
        except LocalDirectoryPickerUnavailable as exc:
            raise HTTPException(status_code=501, detail=str(exc)) from exc
        except LocalDirectoryPickerError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if selected is None:
            return {"cancelled": True}

        now = time.monotonic()
        selections = app.state.local_directory_selections
        for token, (_path, expires_at) in list(selections.items()):
            if expires_at < now:
                selections.pop(token, None)
        token = secrets.token_urlsafe(32)
        selections[token] = (
            selected,
            now + _LOCAL_DIRECTORY_TOKEN_TTL_SECONDS,
        )
        return {"cancelled": False, "path": selected, "token": token}

    @app.get("/api/wikis")
    def list_wikis() -> dict:
        """Local Wiki knowledge bases available for optional audit context."""
        wikis_dir = ctx.settings.wikis_dir
        return {
            "wikis_dir": wikis_dir,
            "wikis": [
                {"name": wiki["name"]} for wiki in list_local_wikis(wikis_dir)
            ],
        }

    @app.get("/api/history")
    def list_history(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        status: RunStatus | None = None,
        run_kind: RunKind | None = None,
        q: str | None = Query(default=None, max_length=256),
        repository: str | None = Query(
            default=None,
            min_length=1,
            max_length=512,
            pattern=_REPOSITORY_NAME_PATTERN,
        ),
        target_key: str | None = Query(
            default=None, min_length=71, max_length=71, pattern=_DEDUPE_KEY_PATTERN
        ),
    ) -> dict:
        target = (
            _resolve_managed_repository(repository, ctx.settings.repos_dir)
            if repository
            else None
        )
        runs, total = store.list_runs(
            limit=limit,
            offset=offset,
            target=target,
            target_key=target_key,
            status=status,
            run_kind=run_kind,
            query=q,
        )
        return {
            "runs": runs,
            "total": total,
            "limit": limit,
            "offset": offset,
            "filters": {
                "status": status or "",
                "run_kind": run_kind or "",
                "q": q or "",
            },
            "capabilities": {"server_filtering": True},
            "db_path": store.db_path,
        }

    @app.get("/api/history/{run_id}")
    def history_run(run_id: int) -> dict:
        return ctx.get_history_run(run_id)

    @app.get("/api/runs/{run_id}/planner")
    def run_planner_state(run_id: int) -> dict:
        if store.get_run(run_id) is None:
            raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
        return {
            "run_id": run_id,
            "work_items": store.list_work_items(run_id),
            "work_edges": store.list_work_edges(run_id),
            "decisions": store.list_planner_decisions(run_id),
            "observations": store.list_observations(run_id),
            "intent_metrics": store.list_intent_metrics(run_id),
            "metrics_by_model": store.summarize_intent_metrics_by_model(run_id),
            "outbox_actions": store.list_outbox_actions(run_id),
        }

    @app.get("/api/runs/{run_id}/outbox")
    def run_outbox_actions(
        run_id: int,
        status: str | None = Query(default=None),
    ) -> dict:
        if store.get_run(run_id) is None:
            raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
        return {
            "run_id": run_id,
            "actions": store.list_outbox_actions(run_id, status=status),
        }

    @app.post("/api/runs/{run_id}/outbox/{action_id}/decide")
    def decide_run_outbox_action(
        run_id: int,
        action_id: str,
        req: OutboxDecisionRequest,
    ) -> dict:
        if store.get_run(run_id) is None:
            raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
        if store.get_outbox_action(run_id, action_id) is None:
            raise HTTPException(
                status_code=404, detail=f"Outbox action not found: {action_id}"
            )
        try:
            updated = store.decide_outbox_action(
                run_id,
                action_id,
                decision=req.decision,
                reviewer=req.reviewer.strip(),
                note=req.note.strip(),
            )
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        return {"run_id": run_id, "action": updated}

    @app.get("/api/history/{run_id}/sandbox-executions")
    def history_sandbox_executions(
        run_id: int,
        limit: int = Query(100, ge=1, le=500),
        offset: int = Query(0, ge=0),
    ) -> dict:
        run = ctx.get_history_run(run_id)
        records = list_sandbox_executions(run["output_dir"], run_id=run_id)
        return {
            "executions": records[offset : offset + limit],
            "total": len(records),
            "coverage": "recorded-container-launches",
            "limit": limit,
            "offset": offset,
        }

    @app.post("/api/history/{run_id}/resume", status_code=202)
    async def resume_history_run(run_id: int) -> dict:
        # History reads touch SQLite and the filesystem; keep them off the loop.
        await asyncio.to_thread(ctx.get_history_run, run_id)
        settings = ctx.settings
        await ctx.require_sandbox_environment(
            settings.backend, settings.sandbox_mode, settings.sandbox_runtime
        )
        try:
            job = await manager.resume_cancelled(run_id, **ctx.resume_kwargs())
        except JobValidationError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        except JobConflictError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
        return job.status()

    @app.get("/api/target/{target_key:path}")
    def target_merged(target_key: str) -> dict:
        if re.fullmatch(_DEDUPE_KEY_PATTERN, target_key) is None:
            raise HTTPException(status_code=400, detail="Invalid target key.")
        merged = store.get_target_merged(target_key)
        if merged is None:
            raise HTTPException(status_code=404, detail="Target not found.")
        return merged

    @app.get("/api/history/{run_id}/results")
    def history_run_results(run_id: int) -> dict:
        """Artifact file listing for a recorded run (History detail page)."""
        run = ctx.get_history_run(run_id)
        return _server._scan_results(run["output_dir"])

    @app.get("/api/history/{run_id}/agent-log")
    def history_run_agent_log(
        run_id: int,
        download: bool = Query(default=False),
    ):
        """Latest agent log of a run; works for both live and finished runs."""
        return _server._agent_log_response(ctx.get_history_run(run_id)["output_dir"], download)

    @app.get("/api/history/{run_id}/trajectory")
    def history_run_trajectory(run_id: int) -> dict:
        """ATIF v1.7 trajectories of one run: the root document and children.

        The root document references each child by ``trajectory_path``; children
        are returned as a light index (path, step count, agent) so a run with
        hundreds of subagents does not return megabytes of JSON here. The full
        child documents are served by ``/api/history/{run_id}/file``.
        """
        run = ctx.get_history_run(run_id)
        return _server._collect_trajectory_index(run["output_dir"])

    @app.get("/api/history/{run_id}/file")
    def history_run_file(
        run_id: int,
        path: str = Query(min_length=1, max_length=4096),
        download: bool = Query(default=False),
    ):
        return _server._output_file_response(
            ctx.get_history_run(run_id)["output_dir"], path, download
        )

    @app.post("/api/history/import", status_code=201)
    def import_history(request: ImportRequest) -> dict:
        path = _server._resolve_managed_import_path(request.output_dir, ctx.settings.results_dir)
        try:
            if _server._looks_like_output_dir(path):
                run_ids = [store.import_output_dir(path)]
            else:
                run_ids = store.import_results_tree(path)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        runs = [run for run in (store.get_run(i) for i in run_ids) if run is not None]
        return {"imported": len(runs), "runs": runs}
