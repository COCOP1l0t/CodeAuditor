"""FastAPI application for the CodeAuditor web UI."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import time
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass, replace
from datetime import date
from pathlib import Path
from typing import Literal
from collections.abc import Callable
from urllib.parse import urlsplit

from fastapi import FastAPI, Header, HTTPException, Query, Response, WebSocket
from fastapi.responses import (
    FileResponse,
    PlainTextResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..config import AgentBackend, SandboxMode, SandboxRuntime
from ..runtime_capabilities import stage56_execution_capability
from ..sandbox_records import list_sandbox_executions
from ..db import (
    DEFAULT_DB_PATH,
    DISCLOSURE_TRASH_RETENTION_DAYS,
    RUN_KIND_MAINTENANCE,
    RUN_RUNNING,
    AuditStore,
)
from ..logger import configure_logging, get_logger
from ..repos import RepoError, list_cloned_repos, validate_remote_repo_url
from ..retention import RetentionError, export_retained_artifacts
from ..sandbox import inspect_docker_sandbox_environment
from ..utils import path_is_within
from ..validation.stage6 import validate_stage6_disclosure
from ..wikis import list_local_wikis
from .job import (
    JOB_AUDIT,
    JOB_REPRODUCTION,
    AuditJob,
    AuditJobManager,
    AuditStartParams,
    JobConflictError,
    JobValidationError,
    ReproductionStartParams,
)
from .local_directories import (
    LocalDirectoryPickerError,
    LocalDirectoryPickerUnavailable,
    choose_local_directory,
    validate_local_audit_target,
)
from .progress import install_web_log_handler
from .history import _run_stage_summary
from .settings import (
    DEFAULT_SETTINGS_PATH,
    ModelProviderSettings,
    WebSettings,
    WebSettingsError,
    load_web_settings,
    persist_web_settings,
    update_agent_settings,
)
from .terminal import serve_poc_terminal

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

_REPOSITORY_NAME_PATTERN = r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$"
_LOCAL_DIRECTORY_TOKEN_PATTERN = r"^[A-Za-z0-9_-]{20,128}$"
_LOCAL_DIRECTORY_TOKEN_TTL_SECONDS = 10 * 60
_VULN_ID_PATTERN = r"^[A-Za-z][A-Za-z0-9_-]{0,63}$"
_DEDUPE_KEY_PATTERN = r"^sha256:[0-9a-f]{64}$"
DisclosureStatus = Literal[
    "unreviewed",
    "reported",
    "confirmed",
    "rejected",
    "duplicated",
    "triage",
    "bug",
    "slop",
]
RunStatus = Literal["running", "done", "failed", "cancelled", "imported", "superseded"]
RunKind = Literal["audit", "maintenance"]


class StrictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class AuditStartRequest(StrictRequest):
    repository: str | None = Field(
        default=None, min_length=1, max_length=512, pattern=_REPOSITORY_NAME_PATTERN
    )
    git_url: str | None = Field(default=None, min_length=1, max_length=2048)
    local_directory: str | None = Field(
        default=None,
        min_length=20,
        max_length=128,
        pattern=_LOCAL_DIRECTORY_TOKEN_PATTERN,
    )
    wiki: str | None = Field(
        default=None, min_length=1, max_length=512, pattern=_REPOSITORY_NAME_PATTERN
    )
    max_parallel: int = Field(default=1, ge=1, le=16)
    full_analysis: bool = False

    @field_validator("repository", "wiki")
    @classmethod
    def validate_repository_segments(cls, value: str | None) -> str | None:
        if value is not None and any(
            segment in {".", ".."} for segment in value.split("/")
        ):
            raise ValueError("selection cannot contain dot path segments")
        return value


class ReproductionStartRequest(StrictRequest):
    project: str | None = Field(
        default=None, min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$"
    )
    dedupe_key: str | None = Field(
        default=None, min_length=71, max_length=71, pattern=_DEDUPE_KEY_PATTERN
    )
    run_id: int | None = Field(default=None, ge=1, le=9_223_372_036_854_775_807)
    vuln_id: str | None = Field(
        default=None, min_length=1, max_length=64, pattern=_VULN_ID_PATTERN
    )

    @model_validator(mode="after")
    def validate_identity(self) -> ReproductionStartRequest:
        disclosure = bool(self.project and self.dedupe_key)
        legacy = bool(self.run_id is not None and self.vuln_id)
        has_disclosure_fields = self.project is not None or self.dedupe_key is not None
        has_legacy_fields = self.run_id is not None or self.vuln_id is not None
        if not (
            (disclosure and not has_legacy_fields)
            or (legacy and not has_disclosure_fields)
        ):
            raise ValueError(
                "select exactly one Disclosure identity or one legacy History identity"
            )
        return self


class AgentSettingsRequest(StrictRequest):
    backend: Literal["claude", "codex"]
    mode: Literal["local", "custom"]
    base_url: str = Field(default="", max_length=2048)
    model: str = Field(default="", max_length=256)
    api_key: str | None = Field(default=None, max_length=8192)
    clear_api_key: bool = False
    sandbox_mode: (
        Literal["docker-networked", "docker-isolated", "local-worktree"] | None
    ) = None
    sandbox_runtime: SandboxRuntime | None = None


class OutboxDecisionRequest(StrictRequest):
    decision: Literal["approved", "rejected"]
    reviewer: str = Field(min_length=1, max_length=120, pattern=r".*\S.*")
    note: str = Field(default="", max_length=1000)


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


# Bound inline text responses so multi-hundred-MB logs/files never exhaust RAM.
_TRAJECTORY_FILE_LIMIT = 8 * 1024 * 1024
_INLINE_TEXT_FILE_LIMIT = 8 * 1024 * 1024
_TRAJECTORY_MAX_CHILDREN = 500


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


def _validate_http_url(value: str) -> str:
    if not value:
        return value
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("URL must use http or https")
    return value


class ImportRequest(StrictRequest):
    output_dir: str = Field(min_length=1, max_length=4096)


class HistoryDisclosureLinkRequest(StrictRequest):
    run_id: int = Field(gt=0)
    vuln_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z][A-Za-z0-9_-]*$")


class DisclosureIdentityRequest(StrictRequest):
    project: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$")
    dedupe_key: str = Field(min_length=71, max_length=71, pattern=_DEDUPE_KEY_PATTERN)


class DisclosurePurgeRequest(StrictRequest):
    entries: list[DisclosureIdentityRequest] = Field(min_length=1, max_length=4096)


class DisclosureStatusRequest(DisclosureIdentityRequest):
    status: DisclosureStatus


class DisclosureUpdateRequest(DisclosureIdentityRequest):
    title: str = Field(default="", max_length=512)
    location: str = Field(default="", max_length=4096)
    cwe: str = Field(default="", max_length=512)
    vulnerability_class: str = Field(default="", max_length=1024)
    trigger: str = Field(default="", max_length=8192)
    summary: str = Field(default="", max_length=16384)
    repo_url: str = Field(default="", max_length=2048)
    audited_commit: str = Field(default="", max_length=256)
    audit_finished_date: str = Field(
        default="", max_length=10, pattern=r"^(?:|[0-9]{4}-[0-9]{2}-[0-9]{2})$"
    )
    model_backend: str = Field(default="", max_length=256)
    cve_ids: list[str] | None = Field(default=None, max_length=32)

    @field_validator("repo_url")
    @classmethod
    def validate_repo_url(cls, value: str) -> str:
        return _validate_http_url(value)

    @field_validator("audit_finished_date")
    @classmethod
    def validate_audit_date(cls, value: str) -> str:
        if value:
            date.fromisoformat(value)
        return value

    @field_validator("cve_ids", mode="before")
    @classmethod
    def normalize_cve_ids(cls, values: object) -> object:
        if values is None or not isinstance(values, list):
            return values
        normalized = [
            value.strip().upper() if isinstance(value, str) else value
            for value in values
        ]
        if any(
            not isinstance(value, str)
            or re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", value) is None
            for value in normalized
        ):
            raise ValueError("invalid CVE ID")
        return list(dict.fromkeys(normalized))


class CveReferenceRequest(StrictRequest):
    label: str = Field(min_length=1, max_length=256)
    url: str = Field(min_length=1, max_length=2048)

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return _validate_http_url(value)


class CveImportRequest(StrictRequest):
    cve_id: str = Field(
        min_length=13, max_length=32, pattern=r"^CVE-[0-9]{4}-[0-9]{4,}$"
    )
    dedupe_keys: list[str] = Field(min_length=1, max_length=32)
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    severity: Literal["", "low", "medium", "high", "critical"] = ""
    cve_url: str = Field(default="", max_length=2048)
    project_url: str = Field(default="", max_length=2048)
    reference_label: str = Field(default="", max_length=256)
    reference_url: str = Field(default="", max_length=2048)
    references: list[CveReferenceRequest] = Field(default_factory=list, max_length=32)

    @field_validator("cve_id", mode="before")
    @classmethod
    def normalize_cve_id(cls, value: object) -> object:
        return value.strip().upper() if isinstance(value, str) else value

    @field_validator("dedupe_keys")
    @classmethod
    def validate_dedupe_keys(cls, values: list[str]) -> list[str]:
        if any(re.fullmatch(_DEDUPE_KEY_PATTERN, value) is None for value in values):
            raise ValueError("invalid vulnerability identity")
        return values

    @field_validator("cve_url", "project_url", "reference_url")
    @classmethod
    def validate_http_url(cls, value: str) -> str:
        return _validate_http_url(value)


def _cve_references(request: CveImportRequest) -> list[dict[str, str]]:
    """Normalize the current multi-reference form and legacy single reference."""
    has_legacy_reference = bool(request.reference_label or request.reference_url)
    if request.references and has_legacy_reference:
        raise HTTPException(
            status_code=400,
            detail="Use either references or the legacy reference fields, not both.",
        )
    if bool(request.reference_label) != bool(request.reference_url):
        raise HTTPException(
            status_code=400,
            detail="Reference label and URL must be provided together.",
        )
    if request.references:
        return [reference.model_dump() for reference in request.references]
    return (
        [{"label": request.reference_label, "url": request.reference_url}]
        if request.reference_url
        else []
    )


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


def _register_config_and_settings_routes(ctx: _AppContext) -> None:
    app = ctx.app
    store = ctx.store
    manager = ctx.manager

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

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
                "total": len(list_cloned_repos(settings.repos_dir)),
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
            platform_capability = stage56_execution_capability(
                "docker-networked", candidate_runtime
            )
            if platform_capability.available:
                capability = await asyncio.to_thread(
                    inspect_docker_sandbox_environment, backend, candidate_runtime
                )
                runtimes[candidate_runtime] = capability.public()
            else:
                runtimes[candidate_runtime] = platform_capability.public()
        local_worktree = stage56_execution_capability("local-worktree", runtime)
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


def _register_audit_and_job_routes(ctx: _AppContext) -> None:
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
            _resolve_managed_wiki(request.wiki, settings.wikis_dir)
            if request.wiki
            else None
        )
        if request.repository:
            target = _resolve_managed_repository(request.repository, settings.repos_dir)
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
        return _sse_stream(ctx.audit_job_or_404(run_id).bus, last_event_id)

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
        return _sse_stream(manager.bus, last_event_id)


def _register_reproduction_routes(ctx: _AppContext) -> None:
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
        issues = validate_stage6_disclosure(draft)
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
            f"{stamp}-{_safe_revision_component(record.get('base_commit'))}",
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
        return _sse_stream(ctx.reproduction_job_or_404(job_key).bus, last_event_id)

    @app.get("/api/reproduction/{job_key}/results")
    def reproduction_results(job_key: str) -> dict:
        return _scan_results(ctx.reproduction_output_or_404(job_key))

    @app.get("/api/reproduction/{job_key}/agent-log")
    def reproduction_agent_log(
        job_key: str,
        download: bool = Query(default=False),
    ):
        return _agent_log_response(ctx.reproduction_output_or_404(job_key), download)

    @app.get("/api/reproduction/{job_key}/results/file")
    def reproduction_result_file(
        job_key: str,
        path: str = Query(min_length=1, max_length=4096),
    ) -> PlainTextResponse:
        return _output_file_response(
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


def _register_cve_and_terminal_routes(ctx: _AppContext) -> None:
    app = ctx.app
    store = ctx.store

    @app.get("/api/cves")
    def list_cves(
        project: str | None = Query(
            default=None,
            min_length=1,
            max_length=128,
            pattern=r"^[A-Za-z0-9._-]+$",
        ),
    ) -> dict:
        entries = store.list_cves(project=project)
        all_entries = entries if project is None else store.list_cves()
        return {
            "entries": entries,
            "total": len(entries),
            "projects": sorted({entry["project"] for entry in all_entries}),
        }

    @app.get("/api/cves/candidates")
    def cve_import_candidates() -> dict:
        entries = store.list_cve_import_candidates()
        return {"entries": entries, "total": len(entries)}

    @app.post("/api/cves", status_code=201)
    def import_cve(request: CveImportRequest) -> dict:
        references = _cve_references(request)
        try:
            entry = store.import_cve(
                {
                    "cve_id": request.cve_id,
                    "dedupe_keys": request.dedupe_keys,
                    "cvss_score": request.cvss_score,
                    "severity": request.severity,
                    "cve_url": request.cve_url
                    or f"https://www.cve.org/CVERecord?id={request.cve_id}",
                    "project_url": request.project_url,
                    "references": references,
                }
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        return {"entry": entry}

    @app.put("/api/cves/{cve_id}")
    def update_cve(cve_id: str, request: CveImportRequest) -> dict:
        normalized_id = cve_id.strip().upper()
        if normalized_id != request.cve_id:
            raise HTTPException(status_code=400, detail="CVE ID cannot be changed.")
        references = _cve_references(request)
        try:
            entry = store.update_cve(
                normalized_id,
                {
                    "dedupe_keys": request.dedupe_keys,
                    "cvss_score": request.cvss_score,
                    "severity": request.severity,
                    "cve_url": request.cve_url
                    or f"https://www.cve.org/CVERecord?id={normalized_id}",
                    "project_url": request.project_url,
                    "references": references,
                },
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        if entry is None:
            raise HTTPException(status_code=404, detail="CVE not found.")
        return {"entry": entry}

    async def _serve_terminal(
        websocket: WebSocket,
        token: str,
        resolve_candidate: Callable[[], dict | None],
        *,
        missing_reason: str,
    ) -> None:
        """Authorize and serve one interactive terminal for a resolved target.

        Both terminal routes share the token/origin gate, the session limit,
        the managed-path check, and the active-session accounting; only target
        resolution and the not-found diagnostic differ. The resolver runs only
        after authorization so an unauthenticated caller cannot drive DB work.
        """
        if not _tokens_match(
            token, app.state.terminal_token
        ) or not _websocket_origin_allowed(websocket):
            await websocket.close(code=1008, reason="Terminal authorization failed.")
            return
        if app.state.active_terminals >= 16:
            await websocket.accept()
            await websocket.close(code=1008, reason="Terminal session limit reached.")
            return
        candidate = resolve_candidate()
        results_dir = ctx.settings.results_dir
        if candidate is None or not (
            path_is_within(candidate["output_dir"], results_dir)
            and path_is_within(candidate["poc_dir"], results_dir)
        ):
            await websocket.accept()
            await websocket.close(code=1008, reason=missing_reason)
            return
        app.state.active_terminals += 1
        try:
            await serve_poc_terminal(websocket, candidate)
        finally:
            app.state.active_terminals -= 1

    @app.websocket("/ws/terminal/{run_id}/{vuln_id}")
    async def poc_terminal(
        websocket: WebSocket,
        run_id: int,
        vuln_id: str,
        token: str = Query(default="", max_length=128),
    ) -> None:
        if run_id < 1 or re.fullmatch(_VULN_ID_PATTERN, vuln_id) is None:
            # A malformed request is rejected before target resolution; the
            # token/origin gate still applies.
            if not _tokens_match(
                token, app.state.terminal_token
            ) or not _websocket_origin_allowed(websocket):
                await websocket.close(
                    code=1008, reason="Terminal authorization failed."
                )
                return
            # The token and origin are valid, so complete the handshake before
            # closing to let the browser receive this diagnostic reason.
            await websocket.accept()
            await websocket.close(code=1008, reason="Invalid terminal request.")
            return
        await _serve_terminal(
            websocket,
            token,
            lambda: store.get_poc_terminal_candidate(run_id, vuln_id),
            missing_reason="PoC terminal target not found.",
        )

    @app.websocket("/ws/disclosure-terminal")
    async def disclosure_terminal(
        websocket: WebSocket,
        project: str = Query(
            min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$"
        ),
        dedupe_key: str = Query(
            min_length=71, max_length=71, pattern=_DEDUPE_KEY_PATTERN
        ),
        token: str = Query(default="", max_length=128),
    ) -> None:
        await _serve_terminal(
            websocket,
            token,
            lambda: store.get_disclosed_terminal_candidate(project, dedupe_key),
            missing_reason="Disclosure terminal target not found.",
        )


def _register_history_and_planner_routes(ctx: _AppContext) -> None:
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
                {"name": repo["name"]} for repo in list_cloned_repos(repos_dir)
            ],
        }

    @app.post("/api/local-directories/select")
    async def select_local_directory(
        selection_token: str = Header(
            default="", max_length=128, alias="X-CodeAuditor-Token"
        ),
    ) -> dict:
        """Open a native chooser and issue a short-lived opaque target token."""
        if not _tokens_match(selection_token, app.state.terminal_token):
            raise HTTPException(
                status_code=403,
                detail="Local folder selection authorization failed.",
            )
        try:
            selected = await asyncio.to_thread(choose_local_directory)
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
        return _scan_results(run["output_dir"])

    @app.get("/api/history/{run_id}/agent-log")
    def history_run_agent_log(
        run_id: int,
        download: bool = Query(default=False),
    ):
        """Latest agent log of a run; works for both live and finished runs."""
        return _agent_log_response(ctx.get_history_run(run_id)["output_dir"], download)

    @app.get("/api/history/{run_id}/trajectory")
    def history_run_trajectory(run_id: int) -> dict:
        """ATIF v1.7 trajectories of one run: the root document and children.

        The root document references each child by ``trajectory_path``; children
        are returned as a light index (path, step count, agent) so a run with
        hundreds of subagents does not return megabytes of JSON here. The full
        child documents are served by ``/api/history/{run_id}/file``.
        """
        run = ctx.get_history_run(run_id)
        return _collect_trajectory_index(run["output_dir"])

    @app.get("/api/history/{run_id}/file")
    def history_run_file(
        run_id: int,
        path: str = Query(min_length=1, max_length=4096),
        download: bool = Query(default=False),
    ):
        return _output_file_response(
            ctx.get_history_run(run_id)["output_dir"], path, download
        )

    @app.post("/api/history/import", status_code=201)
    def import_history(request: ImportRequest) -> dict:
        path = _resolve_managed_import_path(request.output_dir, ctx.settings.results_dir)
        try:
            if _looks_like_output_dir(path):
                run_ids = [store.import_output_dir(path)]
            else:
                run_ids = store.import_results_tree(path)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        runs = [run for run in (store.get_run(i) for i in run_ids) if run is not None]
        return {"imported": len(runs), "runs": runs}


def _register_disclosure_routes(ctx: _AppContext) -> None:
    app = ctx.app
    store = ctx.store

    @app.post("/api/disclosures/from-history", status_code=201)
    def create_disclosure_from_history(
        request: HistoryDisclosureLinkRequest,
    ) -> dict:
        try:
            identity = store.register_history_disclosure(
                request.run_id, request.vuln_id
            )
        except ValueError as e:
            raise HTTPException(status_code=409, detail=str(e)) from e
        return {"ok": True, **identity}

    @app.get("/api/disclosures")
    def list_disclosures(
        status: DisclosureStatus | None = None,
        project: str | None = Query(
            default=None,
            min_length=1,
            max_length=128,
            pattern=r"^[A-Za-z0-9._-]+$",
        ),
        q: str | None = Query(default=None, max_length=256),
    ) -> dict:
        entries = store.list_disclosed(status=status, project=project, search=q)
        return {
            "entries": entries,
            "matches": len(entries),
            "query": (q or "").strip(),
            **store.disclosed_summary(),
        }

    @app.get("/api/disclosures/artifact")
    def disclosure_artifact(
        project: str = Query(
            min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._-]+$"
        ),
        dedupe_key: str = Query(
            min_length=71, max_length=71, pattern=_DEDUPE_KEY_PATTERN
        ),
        artifact: int = Query(ge=0, le=32),
    ) -> FileResponse:
        resolved = store.get_disclosed_artifact(project, dedupe_key, artifact)
        if resolved is None:
            raise HTTPException(
                status_code=404, detail="Disclosure artifact not found."
            )
        path = resolved["path"]
        if not path_is_within(path, ctx.settings.results_dir) or not os.path.isfile(
            path
        ):
            raise HTTPException(
                status_code=404, detail="Disclosure artifact not found."
            )
        return FileResponse(path, filename=os.path.basename(path))

    @app.post("/api/disclosures/status")
    def set_disclosure_status(request: DisclosureStatusRequest) -> dict:
        if not store.set_disclosed_status(
            request.project, request.dedupe_key, request.status
        ):
            raise HTTPException(status_code=404, detail="Disclosed bug not found.")
        return {"ok": True, **store.disclosed_summary()}

    @app.get("/api/disclosures/trash")
    def list_disclosure_trash(
        project: str | None = Query(
            default=None,
            min_length=1,
            max_length=128,
            pattern=r"^[A-Za-z0-9._-]+$",
        ),
        q: str | None = Query(default=None, max_length=256),
    ) -> dict:
        entries = store.list_disclosure_trash(project=project, search=q)
        all_entries = (
            store.list_disclosure_trash()
            if project is not None or (q or "").strip()
            else entries
        )
        return {
            "entries": entries,
            "matches": len(entries),
            "total": len(all_entries),
            "projects": sorted({entry["project"] for entry in all_entries}),
            "retention_days": DISCLOSURE_TRASH_RETENTION_DAYS,
        }

    @app.post("/api/disclosures/trash")
    def trash_disclosure(request: DisclosureIdentityRequest) -> dict:
        moved = store.trash_disclosure(request.project, request.dedupe_key)
        if not moved:
            raise HTTPException(status_code=404, detail="Disclosure not found.")
        return {
            "ok": True,
            "retention_days": DISCLOSURE_TRASH_RETENTION_DAYS,
            **store.disclosed_summary(),
        }

    @app.post("/api/disclosures/restore")
    def restore_disclosure(request: DisclosureIdentityRequest) -> dict:
        if not store.restore_disclosure(request.project, request.dedupe_key):
            raise HTTPException(
                status_code=404, detail="Disclosure trash record not found."
            )
        return {"ok": True, **store.disclosed_summary()}

    @app.post("/api/disclosures/trash/purge")
    def purge_all_disclosure_trash() -> dict:
        removed = store.purge_all_trashed_disclosures()
        return {"ok": True, "removed": removed, **store.disclosed_summary()}

    @app.post("/api/disclosures/trash/purge-selected")
    def purge_selected_disclosure_trash(request: DisclosurePurgeRequest) -> dict:
        removed = store.purge_trashed_disclosures(
            (entry.project, entry.dedupe_key) for entry in request.entries
        )
        return {"ok": True, "removed": removed, **store.disclosed_summary()}

    @app.put("/api/disclosures")
    def update_disclosure(request: DisclosureUpdateRequest) -> dict:
        metadata = request.model_dump(exclude={"project", "dedupe_key", "cve_ids"})
        try:
            updated = store.update_disclosed_entry(
                request.project,
                request.dedupe_key,
                metadata,
                cve_ids=request.cve_ids,
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e)) from e
        if not updated:
            raise HTTPException(status_code=404, detail="Disclosed bug not found.")
        entry = next(
            (
                item
                for item in store.list_disclosed(project=request.project)
                if item["dedupe_key"] == request.dedupe_key
            ),
            None,
        )
        return {"entry": entry}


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

    _register_config_and_settings_routes(ctx)
    _register_audit_and_job_routes(ctx)
    _register_reproduction_routes(ctx)
    _register_cve_and_terminal_routes(ctx)
    _register_history_and_planner_routes(ctx)
    _register_disclosure_routes(ctx)

    return app


_OUTPUT_STAGE_DIRS = ("stage3-findings", "stage4-vulnerabilities", "stage5-pocs")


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
