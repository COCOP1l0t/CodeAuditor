"""FastAPI application for the CodeAuditor web UI."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
import secrets
import threading
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, WebSocket
from fastapi.responses import (
    FileResponse,
    PlainTextResponse,
    StreamingResponse,
)

from ..config import AgentBackend, SandboxMode, SandboxRuntime
from ..db import DEFAULT_DB_PATH, RUN_KIND_MAINTENANCE, RUN_RUNNING, AuditStore
from ..logger import configure_logging, get_logger
from ..repos import list_cloned_repos as list_cloned_repos
from ..runtime_capabilities import (
    stage56_execution_capability as stage56_execution_capability,
)
from ..sandbox import (
    inspect_docker_sandbox_environment as inspect_docker_sandbox_environment,
)
from ..utils import path_is_within
from ..validation.stage6 import (
    validate_stage6_disclosure as validate_stage6_disclosure,
)
from ..wikis import list_local_wikis
from .history import _run_stage_summary as _run_stage_summary
from .job import (
    JOB_AUDIT,
    JOB_REPRODUCTION,
    AuditJob,
    AuditJobManager,
)
from .local_directories import (
    choose_local_directory as choose_local_directory,
)
from .progress import install_web_log_handler
from .schemas import (
    _DEDUPE_KEY_PATTERN as _DEDUPE_KEY_PATTERN,
    _LOCAL_DIRECTORY_TOKEN_PATTERN as _LOCAL_DIRECTORY_TOKEN_PATTERN,
    _REPOSITORY_NAME_PATTERN as _REPOSITORY_NAME_PATTERN,
    _VULN_ID_PATTERN as _VULN_ID_PATTERN,
    AgentSettingsRequest as AgentSettingsRequest,
    AuditStartRequest as AuditStartRequest,
    CveImportRequest as CveImportRequest,
    CveReferenceRequest as CveReferenceRequest,
    DisclosureIdentityRequest as DisclosureIdentityRequest,
    DisclosurePurgeRequest as DisclosurePurgeRequest,
    DisclosureStatus as DisclosureStatus,
    DisclosureStatusRequest as DisclosureStatusRequest,
    DisclosureUpdateRequest as DisclosureUpdateRequest,
    HistoryDisclosureLinkRequest as HistoryDisclosureLinkRequest,
    ImportRequest as ImportRequest,
    OutboxDecisionRequest as OutboxDecisionRequest,
    ReproductionStartRequest as ReproductionStartRequest,
    RunKind as RunKind,
    RunStatus as RunStatus,
    StrictRequest as StrictRequest,
    _cve_references as _cve_references,
    _validate_http_url as _validate_http_url,
)
from .settings import (
    DEFAULT_SETTINGS_PATH,
    ModelProviderSettings,
    WebSettings,
    load_web_settings,
    persist_web_settings,
)

logger = get_logger("web.server")

STATIC_DIR = Path(__file__).parent / "static"

_AGENT_LOG_PATTERNS = (
    "stage1-security-context/agent.log",
    "stage2-analysis-units/agent.log",
    "stage3-findings/logs/*.log",
    "stage5-pocs/*/agent.log",
    "stage6-disclosures/*/agent.log",
    "reproduction-review/agent.log",
    ".sandbox-executions/*/agent-*.log",
)

_LOCAL_DIRECTORY_TOKEN_TTL_SECONDS = 10 * 60
_TRAJECTORY_FILE_LIMIT = 8 * 1024 * 1024
_INLINE_TEXT_FILE_LIMIT = 8 * 1024 * 1024
_TRAJECTORY_MAX_CHILDREN = 500
_NO_STORE_STATIC_PATHS = frozenset(
    {
        "/api/config",
        "/api/dashboard",
        "/api/settings",
        "/api/sandbox/capability",
    }
)
_NO_STORE_API_PATTERNS = (
    re.compile(r"/api/audit/\d+/processes"),
    re.compile(r"/api/runs/\d+/(planner|outbox)"),
)
_OUTPUT_STAGE_DIRS = ("stage3-findings", "stage4-vulnerabilities", "stage5-pocs")


def _sse(event: dict) -> str:
    payload = {key: value for key, value in event.items() if key != "_eid"}
    event_id = event.get("_eid")
    prefix = f"id: {event_id}\n" if isinstance(event_id, int) else ""
    return f"{prefix}data: {json.dumps(payload, ensure_ascii=False)}\n\n"

def _parse_last_event_id(raw: str | None) -> int | None:
    if not raw:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None

def _sse_stream(bus, last_event_id: str | None = None) -> StreamingResponse:
    """Replay the bus backlog, then stream live events until disconnect.

    ``Last-Event-ID`` lets a reconnecting ``EventSource`` resume after the last
    frame it processed instead of replaying (and duplicating) the whole buffer.
    """
    resume_after = _parse_last_event_id(last_event_id)

    async def stream():
        # Subscribe inside the generator: an async generator that is never
        # started never runs its ``finally``, so subscribing in the endpoint
        # leaked a queue per aborted response. Deduplicate by event id across
        # the replay buffer and live queue so threaded publishes never emit twice.
        backlog = bus.backlog()
        queue = bus.subscribe()
        last_sent_eid = resume_after if resume_after is not None else 0
        try:
            for event in backlog:
                event_id = event.get("_eid")
                if isinstance(event_id, int):
                    if event_id <= last_sent_eid:
                        continue
                    last_sent_eid = event_id
                yield _sse(event)
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=30.0)
                except TimeoutError:
                    yield ": keepalive\n\n"
                    continue
                event_id = event.get("_eid")
                if isinstance(event_id, int):
                    if event_id <= last_sent_eid:
                        continue
                    last_sent_eid = event_id
                yield _sse(event)
        except asyncio.CancelledError:
            pass
        finally:
            bus.unsubscribe(queue)

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )

def _scan_results(output_dir: str) -> dict:
    """List audit artifacts under the output directory (relative paths)."""
    if not output_dir or not str(output_dir).strip():
        return {
            "output_dir": "",
            "vulnerabilities": [],
            "poc_reports": [],
            "disclosures": [],
            "reproduction_review": [],
            "reproduction_result": [],
            "trajectories": [],
            "agent_logs": [],
        }
    base = Path(output_dir)

    def rel(pattern: str) -> list[str]:
        if not base.is_dir():
            return []
        return sorted(
            p.relative_to(base).as_posix()
            for p in base.glob(pattern)
            if p.is_file()
        )

    return {
        "output_dir": output_dir,
        "vulnerabilities": rel("stage4-vulnerabilities/*.json"),
        "poc_reports": rel("stage5-pocs/*/report.md"),
        "disclosures": rel("stage6-disclosures/*/disclosure/*"),
        "reproduction_review": rel("reproduction-review/**/*"),
        "reproduction_result": rel("reproduction-result.json"),
        "trajectories": rel("trajectories/**/*.json"),
        "agent_logs": [
            path.relative_to(base).as_posix()
            for path in _agent_log_paths(output_dir)
        ],
    }

def _agent_log_paths(output_dir: str) -> list[Path]:
    if not output_dir or not str(output_dir).strip():
        return []
    base = Path(output_dir)
    if not base.is_dir():
        return []
    sortable: list[tuple[float, str, Path]] = []
    seen: set[Path] = set()
    for pattern in _AGENT_LOG_PATTERNS:
        for path in base.glob(pattern):
            if path in seen:
                continue
            seen.add(path)
            try:
                if not path.is_file():
                    continue
                mtime = path.stat().st_mtime
            except OSError:
                continue
            sortable.append((mtime, str(path), path))
    sortable.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in sortable]

def _latest_agent_log(output_dir: str) -> tuple[Path, str] | None:
    paths = _agent_log_paths(output_dir)
    if not paths:
        return None
    path = paths[-1]
    return path, path.relative_to(Path(output_dir)).as_posix()

def _agent_log_response(output_dir: str, download: bool):
    """Serve the latest agent log as an inline document or a download."""
    latest = _latest_agent_log(output_dir)
    if latest is None:
        raise HTTPException(status_code=404, detail="No Agent log is available yet.")
    path, relative_path = latest
    if download:
        return FileResponse(
            path,
            media_type="text/plain; charset=utf-8",
            filename=f"{path.parent.name}-{path.name}",
        )
    try:
        size = path.stat().st_size
        if size > _INLINE_TEXT_FILE_LIMIT:
            with path.open("rb") as stream:
                stream.seek(size - _INLINE_TEXT_FILE_LIMIT)
                content = stream.read(_INLINE_TEXT_FILE_LIMIT).decode(
                    "utf-8", errors="replace"
                )
        else:
            content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    return PlainTextResponse(
        content,
        headers={"X-CodeAuditor-Log-Path": relative_path},
    )

def _output_file_response(output_dir: str, rel_path: str, download: bool):
    """Serve one resolved output file inline, or as an attachment."""
    full = _resolve_output_file(output_dir, rel_path)
    if download:
        return FileResponse(
            full,
            media_type="application/octet-stream",
            filename=Path(full).name,
        )
    try:
        full_path = Path(full)
        if full_path.stat().st_size > _INLINE_TEXT_FILE_LIMIT:
            raise HTTPException(
                status_code=413,
                detail="File is too large for inline viewing; download it instead.",
            )
        content = full_path.read_text(encoding="utf-8", errors="replace")
    except OSError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    return PlainTextResponse(content)

def _resolve_output_file(output_dir: str, rel_path: str) -> str:
    if (
        not rel_path
        or len(rel_path) > 4096
        or "\x00" in rel_path
        or os.path.isabs(rel_path)
    ):
        raise HTTPException(status_code=400, detail="Invalid output file path.")
    base = os.path.realpath(output_dir)
    full = os.path.realpath(os.path.join(base, rel_path))
    if not path_is_within(full, base):
        raise HTTPException(
            status_code=400, detail="Path escapes the output directory."
        )
    if not os.path.isfile(full):
        raise HTTPException(status_code=404, detail=f"File not found: {rel_path}")
    return full

def _resolve_managed_repository(repository: str, repos_dir: str) -> str:
    """Resolve an opaque repository name against the managed checkout list."""
    for candidate in list_cloned_repos(repos_dir):
        if candidate["name"] == repository:
            return candidate["path"]
    raise HTTPException(
        status_code=400,
        detail="Selected repository is not present in the managed repository list.",
    )

def _resolve_managed_wiki(wiki: str, wikis_dir: str) -> str:
    """Resolve an opaque Wiki name against the managed local Wiki list."""
    for candidate in list_local_wikis(wikis_dir):
        if candidate["name"] == wiki:
            return candidate["path"]
    raise HTTPException(
        status_code=400,
        detail="Selected Wiki is not present in the managed local Wiki list.",
    )

def _resolve_managed_import_path(path: str, results_dir: str) -> str:
    if "\x00" in path:
        raise HTTPException(status_code=400, detail="Invalid import path.")
    resolved = os.path.realpath(os.path.expanduser(path))
    root = os.path.realpath(results_dir)
    if not path_is_within(resolved, root):
        raise HTTPException(
            status_code=400,
            detail=f"Import path must stay under the managed results directory: {root}",
        )
    if not os.path.isdir(resolved):
        raise HTTPException(status_code=400, detail=f"Directory not found: {resolved}")
    return resolved

def _safe_revision_component(value: object) -> str:
    component = re.sub(r"[^A-Za-z0-9_-]+", "-", str(value or ""))
    return component.strip("-")[:40] or "previous"

def _tokens_match(provided: str, expected: str) -> bool:
    """Constant-time token comparison that tolerates non-ASCII input.

    ``hmac.compare_digest`` raises ``TypeError`` for ``str`` arguments that
    contain non-ASCII characters, so a percent-encoded query token or a
    latin-1-decoded header would turn an authentication failure into an
    unhandled server error. Compare UTF-8 bytes instead and treat any
    comparison failure as a non-match.
    """
    try:
        return hmac.compare_digest(
            provided.encode("utf-8"), expected.encode("utf-8")
        )
    except (AttributeError, UnicodeError):
        return False

def _websocket_origin_allowed(websocket: WebSocket) -> bool:
    """Reject browser WebSockets initiated by a different web origin."""
    origin = websocket.headers.get("origin")
    if not origin:
        return True
    parsed = urlsplit(origin)
    return parsed.scheme in {
        "http",
        "https",
    } and parsed.netloc == websocket.headers.get("host", "")

def _apply_provider_settings(settings: WebSettings, store: AuditStore) -> WebSettings:
    """Load provider settings from SQLite, migrating any legacy settings.json copy.

    The local CLI configuration remains authoritative for the ``local`` mode;
    only an explicitly configured custom provider (endpoint + API key + model)
    is persisted, and that lives in the database rather than settings.json.
    """
    stored = store.get_provider_settings()
    migrated = False
    providers: dict[str, ModelProviderSettings] = {}
    for name in ("claude", "codex"):
        row = stored.get(name)
        if row is None:
            legacy = settings.provider(name)
            if legacy != ModelProviderSettings():
                store.save_provider_settings(
                    name,
                    mode=legacy.mode,
                    base_url=legacy.base_url,
                    api_key=legacy.api_key,
                    model=legacy.model,
                )
                row = {
                    "mode": legacy.mode,
                    "base_url": legacy.base_url,
                    "api_key": legacy.api_key,
                    "model": legacy.model,
                }
                migrated = True
        providers[name] = ModelProviderSettings(
            mode=row["mode"] if row else "local",  # type: ignore[arg-type]
            base_url=row["base_url"] if row else "",
            api_key=row["api_key"] if row else "",
            model=row["model"] if row else "",
        )
    updated = replace(
        settings,
        claude_provider=providers["claude"],
        codex_provider=providers["codex"],
    )
    if migrated:
        try:
            persist_web_settings(updated)
        except OSError as exc:
            logger.warning(
                "Could not rewrite settings.json after provider migration: %s", exc
            )
    return updated

def _json_or_fallback(value: object, fallback: object) -> object:
    if not isinstance(value, str):
        return value if value is not None else fallback
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return fallback

def _collect_trajectory_index(output_dir: str) -> dict:
    """Build the light trajectory index returned by ``/api/history/{run_id}/trajectory``."""
    base = Path(output_dir) / "trajectories"
    if not base.is_dir():
        return {"root": None, "children": [], "blobs": []}

    root: dict | None = None
    root_path = base / "trajectory.json"
    try:
        root_size = root_path.stat().st_size if root_path.is_file() else None
    except OSError:
        root_size = None
    if root_size is not None and root_size <= _TRAJECTORY_FILE_LIMIT:
        try:
            loaded = json.loads(root_path.read_text(encoding="utf-8"))
            root = loaded if isinstance(loaded, dict) else None
        except (OSError, ValueError):
            root = None

    children: list[dict] = []
    for path in sorted(base.rglob("*.json")):
        if path == root_path or not path.is_file():
            continue
        relative = path.relative_to(base).as_posix()
        try:
            size = path.stat().st_size
        except OSError:
            continue
        entry: dict = {
            "path": relative,
            "bytes": size,
            # ``write`` renames ATIF-invalid documents; keep them visible
            # for diagnosis but never let a consumer mistake them for a
            # valid trajectory.
            "valid": not path.name.endswith(".invalid.json"),
        }
        if size <= _TRAJECTORY_FILE_LIMIT:
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                document = None
            if isinstance(document, dict):
                steps = document.get("steps")
                entry["steps"] = len(steps) if isinstance(steps, list) else 0
                agent = document.get("agent")
                if isinstance(agent, dict):
                    entry["agent"] = agent.get("name")
                    entry["model_name"] = agent.get("model_name")
                entry["trajectory_id"] = document.get("trajectory_id")
        children.append(entry)
        if len(children) >= _TRAJECTORY_MAX_CHILDREN:
            break

    # Blobs are content-addressed next to the document that spilled them,
    # so they can live under a child directory as well as at the root.
    blobs: list[dict] = []
    for path in sorted(base.rglob("blobs/*")):
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        blobs.append({"path": path.relative_to(base).as_posix(), "bytes": size})

    return {"root": root, "children": children, "blobs": blobs}

@dataclass
class _AppContext:
    """Shared state and helpers for route registrars attached to one FastAPI app."""

    app: FastAPI
    store: AuditStore
    manager: AuditJobManager
    apply_draft_lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def settings(self) -> WebSettings:
        return self.app.state.web_settings

    @settings.setter
    def settings(self, updated: WebSettings) -> None:
        self.app.state.web_settings = updated

    def resume_kwargs(self) -> dict:
        settings = self.settings
        provider = settings.provider()
        return {
            "repos_dir": settings.repos_dir,
            "results_dir": settings.results_dir,
            "wikis_dir": settings.wikis_dir,
            "backend": settings.backend,
            "provider_mode": provider.mode,
            "provider_base_url": provider.base_url or None,
            "provider_api_key": provider.api_key or None,
            "model": provider.model if provider.mode == "custom" else None,
            "sandbox_mode": settings.sandbox_mode,
            "sandbox_runtime": settings.sandbox_runtime,
        }

    def jobs_snapshot(self) -> list[dict]:
        """Combine Web-owned jobs with externally owned maintenance runs."""
        jobs = [
            {**status, "controllable": True, "source": "web"}
            for status in self.manager.list_jobs()
        ]
        known_run_ids = {
            int(job["run_id"])
            for job in jobs
            if job.get("kind") == JOB_AUDIT and job.get("run_id") is not None
        }
        for run in self.store.list_running_maintenance_runs():
            run_id = int(run["id"])
            if run_id in known_run_ids:
                continue
            jobs.append(
                {
                    "job_key": str(run_id),
                    "kind": RUN_KIND_MAINTENANCE,
                    "state": RUN_RUNNING,
                    "error": str(run.get("error") or ""),
                    "target": str(run.get("target") or ""),
                    "output_dir": str(run.get("output_dir") or ""),
                    "started_at": float(run.get("started_at") or 0),
                    "ended_at": float(run.get("ended_at") or 0),
                    "duration_seconds": float(run.get("duration_seconds") or 0),
                    "active_started_at": float(run.get("active_started_at") or 0),
                    "duration_known": bool(run.get("duration_known", True)),
                    "history_persist_pending": False,
                    "run_id": run_id,
                    "backend": str(run.get("backend") or ""),
                    "model": run.get("model"),
                    "backends_used": _json_or_fallback(run.get("backends_used"), []),
                    "models_used": _json_or_fallback(run.get("models_used"), []),
                    "usage_stats": _json_or_fallback(run.get("usage_stats"), {}),
                    "stages": [],
                    "reproduction_candidate": None,
                    "reproduction_reports": [],
                    "controllable": False,
                    "source": "database",
                }
            )
        return jobs

    async def require_sandbox_environment(
        self,
        backend: AgentBackend,
        sandbox_mode: SandboxMode,
        runtime: SandboxRuntime,
    ) -> None:
        platform_capability = stage56_execution_capability(sandbox_mode, runtime)
        if not platform_capability.available:
            raise HTTPException(status_code=400, detail=platform_capability.reason)
        if sandbox_mode == "local-worktree":
            return
        capability = await asyncio.to_thread(
            inspect_docker_sandbox_environment, backend, runtime
        )
        if not capability.available:
            raise HTTPException(
                status_code=400,
                detail=(
                    "The selected Docker sandbox is unavailable on this server: "
                    f"{capability.reason}"
                ),
            )

    def audit_job_or_404(self, run_id: int) -> AuditJob:
        job = self.manager.get_job(str(run_id))
        if job is None or job.kind != JOB_AUDIT:
            raise HTTPException(
                status_code=404,
                detail=f"No active or recent audit job for run {run_id}.",
            )
        return job

    def reproduction_job_or_404(self, job_key: str) -> AuditJob:
        if re.fullmatch(r"repro-[0-9a-f]{12}", job_key) is None:
            raise HTTPException(status_code=404, detail="Reproduction job not found.")
        job = self.manager.get_job(job_key)
        if job is None or job.kind != JOB_REPRODUCTION:
            raise HTTPException(
                status_code=404,
                detail="No active or recent reproduction job with that id.",
            )
        return job

    def reproduction_record_or_404(self, job_key: str) -> dict:
        if re.fullmatch(r"repro-[0-9a-f]{12}", job_key) is None:
            raise HTTPException(status_code=404, detail="Reproduction job not found.")
        record = self.store.get_reproduction(job_key)
        if record is None:
            raise HTTPException(status_code=404, detail="Reproduction job not found.")
        return record

    def reproduction_output_or_404(self, job_key: str) -> str:
        job = self.manager.get_job(job_key)
        if job is not None and job.kind == JOB_REPRODUCTION and job.config is not None:
            output_dir = job.config.output_dir
        else:
            record = self.reproduction_record_or_404(job_key)
            root = os.path.realpath(str(record.get("output_dir") or ""))
            if not path_is_within(root, self.settings.reproductions_dir):
                raise HTTPException(
                    status_code=404, detail="Reproduction output not found."
                )
            output_dir = os.path.join(root, "output")
        if not os.path.isdir(output_dir):
            raise HTTPException(
                status_code=404, detail="The reproduction has no output yet."
            )
        return output_dir

    def get_history_run(self, run_id: int) -> dict:
        run = self.store.get_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail=f"Run not found: {run_id}")
        run["stages"] = _run_stage_summary(run)
        return run

def create_app(
    db_path: str | None = None,
    *,
    web_settings: WebSettings | None = None,
    config_path: str = DEFAULT_SETTINGS_PATH,
) -> FastAPI:
    settings = web_settings or load_web_settings(config_path)
    store = AuditStore(
        db_path or DEFAULT_DB_PATH,
        managed_results_dir=settings.results_dir,
    )
    settings = _apply_provider_settings(settings, store)
    manager = AuditJobManager(
        store=store, max_concurrent_jobs=settings.max_concurrent_jobs
    )

    async def purge_disclosure_trash() -> None:
        while True:
            await asyncio.sleep(3600)
            try:
                purged = await asyncio.to_thread(store.purge_expired_disclosures)
                if purged:
                    logger.info(
                        "Permanently removed %d expired Disclosure records and "
                        "linked Stage 5/6 artifacts.",
                        purged,
                    )
            except Exception:
                logger.exception("Failed to purge expired Disclosure trash records.")

    async def _resume_interrupted_runs(run_ids: list[int]) -> None:
        auto_resume = os.environ.get(
            "CODE_AUDITOR_AUTO_RESUME_INTERRUPTED", "1"
        ).strip().lower() not in {"0", "false", "no", "off"}
        if not auto_resume:
            return
        resume_kwargs = ctx.resume_kwargs()
        for run_id in run_ids:
            try:
                await manager.resume_cancelled(run_id, **resume_kwargs)
                logger.info("Automatically resumed interrupted audit run #%d.", run_id)
            except Exception:
                logger.exception(
                    "Could not automatically resume interrupted audit run #%d.",
                    run_id,
                )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        interrupted_run_ids = manager.recover_interrupted_runs()
        await _resume_interrupted_runs(interrupted_run_ids)
        purge_task = asyncio.create_task(purge_disclosure_trash())
        try:
            yield
        finally:
            await manager.shutdown()
            purge_task.cancel()
            with suppress(asyncio.CancelledError):
                await purge_task

    app = FastAPI(title="CodeAuditor", lifespan=lifespan)
    app.state.store = store
    app.state.web_settings = settings
    app.state.manager = manager
    app.state.terminal_token = secrets.token_urlsafe(32)
    app.state.local_directory_selections = {}
    app.state.active_terminals = 0
    # One process-wide log handler routes records to the owning job's bus.
    install_web_log_handler(manager.bus_for_job)

    ctx = _AppContext(app=app, store=store, manager=manager)

    @app.middleware("http")
    async def require_web_asset_revalidation(request, call_next):
        """Prevent an old app.js from being paired with a newer index page."""
        response = await call_next(request)
        path = request.url.path
        if path == "/":
            response.headers["Cache-Control"] = "no-store"
        elif path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"
        elif (
            path in _NO_STORE_STATIC_PATHS
            or any(pattern.fullmatch(path) for pattern in _NO_STORE_API_PATTERNS)
            or (path.startswith("/api/") and path.endswith("/sandbox-executions"))
        ):
            response.headers["Cache-Control"] = "no-store"
        return response

    from .routes import (
        register_audit_and_job_routes,
        register_config_and_settings_routes,
        register_cve_and_terminal_routes,
        register_disclosure_routes,
        register_history_and_planner_routes,
        register_reproduction_routes,
    )

    register_config_and_settings_routes(ctx)
    register_audit_and_job_routes(ctx)
    register_reproduction_routes(ctx)
    register_cve_and_terminal_routes(ctx)
    register_history_and_planner_routes(ctx)
    register_disclosure_routes(ctx)

    return app

def _looks_like_output_dir(path: str) -> bool:
    if os.path.basename(path).startswith("audit-output"):
        return True
    return any(os.path.isdir(os.path.join(path, d)) for d in _OUTPUT_STAGE_DIRS)

def run_web_server(host: str, port: int) -> None:
    """Blocking entry point for the CodeAuditor Web application."""
    import uvicorn

    settings = load_web_settings()
    configure_logging(settings.log_level)
    app = create_app(web_settings=settings)

    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)

    logger.info("Web UI available at http://%s:%d", host, port)
    asyncio.run(server.serve())
