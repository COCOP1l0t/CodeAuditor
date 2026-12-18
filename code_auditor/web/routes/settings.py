"""Configuration, agent settings, secret-key, dashboard, and sandbox capability routes."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Literal

from fastapi import HTTPException, Query, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from ...config import SandboxRuntime
from .. import server as _server
from ..schemas import AgentSettingsRequest
from ..settings import WebSettingsError, update_agent_settings

if TYPE_CHECKING:
    from ..server import _AppContext

def register_config_and_settings_routes(ctx: _AppContext) -> None:
    app = ctx.app
    store = ctx.store
    manager = ctx.manager

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(_server.STATIC_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=_server.STATIC_DIR), name="static")

    @app.get("/api/config")
    def get_config() -> dict:
        settings = ctx.settings
        return {
            "defaults": {
                "max_parallel": settings.max_parallel,
            },
            "config_path": settings.config_path,
            "repos_dir": settings.repos_dir,
            "wikis_dir": settings.wikis_dir,
            "results_dir": settings.results_dir,
            "max_concurrent_jobs": settings.max_concurrent_jobs,
            "capabilities": {"dashboard_summary": True},
            "terminal_enabled": True,
            "terminal_token": app.state.terminal_token,
        }

    @app.get("/api/settings")
    def get_agent_settings() -> dict:
        return {
            **ctx.settings.public_agent_settings(),
            "secret_key": store.secret_key_info(),
        }

    @app.get("/api/settings/secret-key")
    def download_secret_key() -> Response:
        """Download the managed provider encryption key for offline backup."""
        key_text = store.read_secret_key()
        if key_text is None:
            raise HTTPException(
                status_code=404,
                detail=(
                    "No managed encryption key file is available. The key is "
                    "either provided by CODE_AUDITOR_SECRET_KEY or has not "
                    "been created yet."
                ),
            )
        return Response(
            key_text + "\n",
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": (
                    'attachment; filename="code-auditor-secret-key.key"'
                ),
                "Cache-Control": "no-store",
            },
        )

    @app.post("/api/settings/secret-key/backup-ack")
    def acknowledge_secret_key_backup() -> dict:
        """Record that the operator stored the encryption key file."""
        if not store.acknowledge_secret_key_backup():
            raise HTTPException(
                status_code=404,
                detail="No managed encryption key file is available to acknowledge.",
            )
        return {"secret_key": store.secret_key_info()}

    @app.get("/api/dashboard")
    def get_dashboard() -> dict:
        """Compact operational summary for the Web landing page."""
        settings = ctx.settings
        recent_runs, _total = store.list_runs(limit=6)
        return {
            **store.dashboard_summary(),
            "recent_runs": recent_runs,
            "jobs": ctx.jobs_snapshot(),
            "repositories": {
                "total": len(_server.list_cloned_repos(settings.repos_dir)),
            },
            "runtime": {
                "backend": settings.backend,
                "sandbox_mode": settings.sandbox_mode,
                "sandbox_runtime": settings.sandbox_runtime,
            },
        }

    @app.get("/api/sandbox/capability")
    async def get_sandbox_capability(
        backend: Literal["claude", "codex"] = Query(...),
        runtime: SandboxRuntime = "docker-default",
    ) -> dict:
        runtimes: dict[str, dict] = {}
        for candidate_runtime in ("docker-default", "runc", "runsc"):
            platform_capability = _server.stage56_execution_capability(
                "docker-networked", candidate_runtime
            )
            if platform_capability.available:
                capability = await asyncio.to_thread(
                    _server.inspect_docker_sandbox_environment, backend, candidate_runtime
                )
                runtimes[candidate_runtime] = capability.public()
            else:
                runtimes[candidate_runtime] = platform_capability.public()
        local_worktree = _server.stage56_execution_capability("local-worktree", runtime)
        return {
            "backend": backend,
            "server_environment": True,
            "runtimes": runtimes,
            "docker": runtimes[runtime],
            "local_worktree": local_worktree.public(),
        }

    @app.put("/api/settings")
    async def put_agent_settings(request: AgentSettingsRequest) -> dict:
        current_settings = ctx.settings
        sandbox_mode = request.sandbox_mode or current_settings.sandbox_mode
        runtime = request.sandbox_runtime or current_settings.sandbox_runtime
        await ctx.require_sandbox_environment(request.backend, sandbox_mode, runtime)
        try:
            updated_settings = update_agent_settings(
                current_settings,
                backend=request.backend,
                mode=request.mode,
                base_url=request.base_url,
                model=request.model,
                sandbox_mode=sandbox_mode,
                sandbox_runtime=runtime,
                api_key=request.api_key,
                clear_api_key=request.clear_api_key,
            )
        except (OSError, WebSettingsError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        ctx.settings = updated_settings
        provider = updated_settings.provider()
        # Provider credentials live in the database, never in settings.json.
        secret_key_created = await asyncio.to_thread(
            store.save_provider_settings,
            updated_settings.backend,
            mode=provider.mode,
            base_url=provider.base_url,
            api_key=provider.api_key,
            model=provider.model,
        )
        switched_jobs = manager.hot_switch_agent_settings(
            backend=updated_settings.backend,
            model=provider.model if provider.mode == "custom" else None,
            provider_mode=provider.mode,
            provider_base_url=provider.base_url or None,
            provider_api_key=provider.api_key or None,
        )
        response = updated_settings.public_agent_settings()
        response["active_jobs_updated"] = len(switched_jobs)
        response["secret_key_created"] = bool(secret_key_created)
        response["secret_key"] = store.secret_key_info()
        return response
