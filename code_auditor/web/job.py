"""Multi-job lifecycle manager for the CodeAuditor web UI.

Multiple audits may run concurrently: each job gets its own ``AuditJob``
state holder and ``EventBus``, and the single process-wide ``WebLogHandler``
routes log records to the owning job via the ``CURRENT_JOB_KEY`` context
variable. Concurrency is bounded by ``max_concurrent_jobs`` and jobs that
share a source checkout (the managed repo mirror) are mutually exclusive —
stage 0 ``git pull`` / resume ``git checkout`` mutate the shared mirror and
the commit-stamped output directory would collide.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shutil
import stat
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from ..checkpoint import CheckpointManager
from ..config import (
    DEFAULT_AGENT_TIMEOUT_SECONDS,
    DEFAULT_SANDBOX_MODE,
    DEFAULT_SANDBOX_RUNTIME,
    AgentBackend,
    AuditConfig,
    ProviderMode,
    SandboxMode,
    SandboxRuntime,
    local_claude_model,
    resolve_wiki_arg,
    sandbox_mode_flags,
    sandbox_mode_from_flags,
)
from ..db import RUN_CANCELLED, RUN_DONE, RUN_FAILED, AuditStore, compute_target_key
from ..logger import get_logger
from ..process_supervisor import ProcessJob
from ..process_tree import (
    CURRENT_AUDIT_PROCESS_MARKER,
    current_audit_subprocess_env,
    snapshot_process_tree,
)
from ..orchestrator import finish_run_trajectory, run_audit, start_run_trajectory
from ..repos import (
    DEFAULT_REPOS_DIR,
    DEFAULT_RESULTS_DIR,
    RepoError,
    capture_repo_identity,
    create_detached_worktree as repos_create_detached_worktree,
    default_audit_output_dir,
    ensure_repo,
    repo_local_path,
    validate_remote_repo_url,
)
from ..reproduction_review import run_reproduction_review
from ..reproduction_status import FAILED_STATUSES, read_reproduction_status
from ..stages.stage5 import run_stage5
from ..utils import path_is_within, summarize_task_errors
from ..wikis import DEFAULT_WIKIS_DIR, list_local_wikis
from .progress import CURRENT_JOB_KEY, EventBus, WebProgressReporter

logger = get_logger("web.job")

STATE_IDLE = "idle"
STATE_RESTORING = "restoring"
STATE_RUNNING = "running"
STATE_DONE = "done"
STATE_FAILED = "failed"
STATE_CANCELLED = "cancelled"
BUSY_STATES = {STATE_RESTORING, STATE_RUNNING}
JOB_AUDIT = "audit"
JOB_REPRODUCTION = "reproduction"

DEFAULT_REPRODUCTIONS_DIR = os.path.join("~", ".code_auditor", "reproductions")
DEFAULT_MAX_CONCURRENT_JOBS = 4
FINISHED_JOB_RETENTION_SECONDS = 300.0
HISTORY_PERSIST_RETRY_SECONDS = 5.0
MIN_HISTORY_WRITE_FREE_BYTES = 64 * 1024 * 1024
RESUME_GIT_TIMEOUT_SECONDS = 60.0
SHUTDOWN_TASK_TIMEOUT_SECONDS = 15.0
INTERRUPTED_AUDIT_ERROR = (
    "Audit interrupted because its Web worker exited before recording a terminal "
    "state. Resume this run from History."
)
_MAX_REFERENCE_FILES = 4096
_COMMIT_HEX_RE = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")


def _resolve_effective_model(
    backend: str, provider_mode: ProviderMode, model: str | None
) -> str | None:
    """Resolve the effective model id for a Web job configuration."""
    if backend == "claude" and provider_mode == "local":
        return local_claude_model() or model
    return model


def _validated_disclosure_repo_url(
    candidate: dict[str, Any], *, missing_message: str
) -> str:
    """Extract and validate a Disclosure's remote repository URL."""
    repo_url = str(candidate.get("repo_url") or "")
    if not repo_url:
        raise JobValidationError(missing_message)
    try:
        # The URL comes from editable Disclosure metadata, so apply the same
        # remote restrictions as a new audit before the server clones from it
        # (blocks internal-address SSRF and local file:// transports).
        validate_remote_repo_url(repo_url)
    except RepoError as exc:
        raise JobValidationError(
            f"The selected Disclosure repository URL is not allowed: {exc}"
        ) from exc
    return repo_url


def _validate_recorded_parallelism(run: dict[str, Any]) -> tuple[int, int]:
    """Validate recorded ``max_parallel`` and ``target_au_count`` values."""
    max_parallel = run.get("max_parallel")
    target_au_count = run.get("target_au_count")
    if (
        not isinstance(max_parallel, int)
        or isinstance(max_parallel, bool)
        or not 1 <= max_parallel <= 16
    ):
        raise JobValidationError("The recorded max_parallel value is invalid.")
    if (
        not isinstance(target_au_count, int)
        or isinstance(target_au_count, bool)
        or (target_au_count != -1 and target_au_count < 1)
    ):
        raise JobValidationError(
            "The recorded target analysis-unit count is invalid."
        )
    return max_parallel, target_au_count


def _known_disclosures_excluding_output(
    store: AuditStore, output_dir: str
) -> tuple[dict[str, Any], ...]:
    """Return disclosure dedupe records not owned by ``output_dir``."""
    current_output = os.path.realpath(output_dir)
    retained: list[dict[str, Any]] = []
    for entry in store.disclosure_dedupe_index():
        belongs_to_current = False
        try:
            links = json.loads(str(entry.get("artifact_links") or "[]"))
        except (TypeError, ValueError):
            links = []
        if isinstance(links, list):
            for link in links:
                if not isinstance(link, dict):
                    continue
                path = link.get("path")
                if isinstance(path, str) and path:
                    try:
                        belongs_to_current = path_is_within(
                            os.path.realpath(path), current_output
                        )
                    except (OSError, ValueError):
                        belongs_to_current = False
                if belongs_to_current:
                    break
        if not belongs_to_current:
            retained.append(entry)
    return tuple(retained)


def _restore_prior_run_accounting(
    config: AuditConfig, run: dict[str, Any], recorded_backend: str
) -> None:
    """Seed backend/model/usage collectors from a resumed run's prior session."""
    try:
        prior_backends = json.loads(str(run.get("backends_used") or "[]"))
    except ValueError:
        prior_backends = []
    if not isinstance(prior_backends, list) or not prior_backends:
        prior_backends = [recorded_backend] if recorded_backend else []
    for prior_backend in prior_backends:
        backend_name = str(prior_backend)
        if (
            backend_name in {"claude", "codex"}
            and backend_name not in config.backends_used
        ):
            config.backends_used.append(backend_name)
    try:
        prior_models = json.loads(str(run.get("models_used") or "[]"))
    except ValueError:
        prior_models = []
    if isinstance(prior_models, list):
        config.models_used.extend(str(m) for m in prior_models)
    try:
        prior_usage = json.loads(str(run.get("usage_stats") or "{}"))
    except ValueError:
        prior_usage = {}
    if isinstance(prior_usage, dict):
        loaded_prior_usage = False
        for key, value in prior_usage.items():
            try:
                config.usage_stats[str(key)] = float(value)
                loaded_prior_usage = True
            except (TypeError, ValueError):
                continue
        if loaded_prior_usage:
            config.usage_stats_preseeded = True


class JobConflictError(Exception):
    """Raised when a job cannot start due to a conflicting or too many jobs."""


class JobValidationError(Exception):
    """Raised when job parameters are invalid."""


@dataclass
class AuditStartParams:
    target: str | None = None
    git_url: str | None = None
    update_repo: bool = True
    output_dir: str | None = None
    wiki: str | None = None
    max_parallel: int = 1
    full_analysis: bool = False
    backend: str = "claude"
    model: str | None = None
    provider_mode: ProviderMode = "local"
    provider_base_url: str | None = None
    provider_api_key: str | None = field(default=None, repr=False)
    target_au_count: int = -1
    log_level: str = "DEBUG"
    repos_dir: str = DEFAULT_REPOS_DIR
    results_dir: str = DEFAULT_RESULTS_DIR
    sandbox_mode: SandboxMode = DEFAULT_SANDBOX_MODE
    sandbox_runtime: SandboxRuntime = DEFAULT_SANDBOX_RUNTIME


@dataclass
class ReproductionStartParams:
    project: str = ""
    dedupe_key: str = ""
    # Legacy operator identity retained for API compatibility. New browser
    # requests always use the Disclosure identity above.
    run_id: int | None = None
    vuln_id: str = ""
    backend: str = "claude"
    model: str | None = None
    provider_mode: ProviderMode = "local"
    provider_base_url: str | None = None
    provider_api_key: str | None = field(default=None, repr=False)
    log_level: str = "DEBUG"
    output_dir: str | None = None
    reproductions_dir: str = DEFAULT_REPRODUCTIONS_DIR
    repos_dir: str = DEFAULT_REPOS_DIR
    wikis_dir: str = DEFAULT_WIKIS_DIR
    sandbox_mode: SandboxMode = DEFAULT_SANDBOX_MODE
    sandbox_runtime: SandboxRuntime = DEFAULT_SANDBOX_RUNTIME


def _safe_path_segment(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-") or "item"


def _recorded_local_wiki(path: str | None, wikis_dir: str) -> str | None:
    """Reuse a recorded Wiki only while it remains locally managed."""
    if not path:
        return None
    resolved = os.path.realpath(path)
    for candidate in list_local_wikis(wikis_dir):
        if candidate["path"] == resolved:
            return resolved
    return None


def _local_branch_points_to(target: str, branch: str, commit: str) -> bool:
    """Return whether a safe local branch already names the recorded commit."""
    if (
        not branch
        or branch == "HEAD"
        or branch.startswith("-")
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,255}", branch) is None
        or ".." in branch
        or "@{" in branch
        or branch.endswith(("/", ".", ".lock"))
    ):
        return False
    try:
        result = subprocess.run(
            [
                "git",
                "-C",
                target,
                "rev-parse",
                "--verify",
                f"refs/heads/{branch}^{{commit}}",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=RESUME_GIT_TIMEOUT_SECONDS,
            env=current_audit_subprocess_env(),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0 and result.stdout.strip() == commit


async def _terminate_resume_git_process(
    proc: asyncio.subprocess.Process, process_job: ProcessJob
) -> None:
    if proc.returncode is not None:
        return
    process_job.terminate()
    await proc.wait()


async def _run_git_command(
    target: str,
    args: tuple[str, ...],
    *,
    timeout_seconds: float,
    env: dict[str, str],
    context: str,
) -> str:
    """Run ``git -C target <args>`` with a bounded timeout and a killed group.

    ``context`` names the caller in diagnostics; the two public wrappers below
    differ only in their environment and message context.
    """
    process_job = ProcessJob()
    try:
        proc = await asyncio.create_subprocess_exec(
            "git",
            "-C",
            target,
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            start_new_session=os.name != "nt",
            creationflags=(
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                if os.name == "nt"
                else 0
            ),
            env=env,
        )
        try:
            process_job.assign_pid(proc.pid)
        except Exception as exc:
            # Fast git commands can exit before Windows Job Object assignment.
            if getattr(exc, "args", ()) and exc.args[0] == 87:
                pass
            else:
                await _terminate_resume_git_process(proc, process_job)
                raise
    except OSError as exc:
        process_job.close()
        raise JobValidationError(f"Cannot run git for {context}: {exc}") from exc
    try:
        output, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
    except TimeoutError as exc:
        await _terminate_resume_git_process(proc, process_job)
        raise JobValidationError(
            f"Timed out for {context} with `git {' '.join(args)}` "
            f"after {timeout_seconds:g} seconds."
        ) from exc
    except asyncio.CancelledError:
        await _terminate_resume_git_process(proc, process_job)
        raise
    finally:
        process_job.close()
    text = (output or b"").decode("utf-8", errors="replace").strip()
    if proc.returncode != 0:
        raise JobValidationError(
            f"git command failed for {context} (`git {' '.join(args)}`): "
            f"{text[-1000:] or 'git failed'}"
        )
    return text


async def _run_resume_git_command(
    target: str,
    *args: str,
    timeout_seconds: float = RESUME_GIT_TIMEOUT_SECONDS,
) -> str:
    return await _run_git_command(
        target,
        args,
        timeout_seconds=timeout_seconds,
        env=current_audit_subprocess_env(),
        context="restoring the cancelled run checkout",
    )


async def _checkout_recorded_revision(
    target: str,
    commit: str,
    branch: str,
) -> None:
    """Checkout the recorded superproject commit and its exact submodules."""
    checkout_args: tuple[str, ...]
    if await asyncio.to_thread(_local_branch_points_to, target, branch, commit):
        checkout_target = branch
        checkout_args = ("checkout", branch)
    else:
        checkout_target = f"detached {commit[:12]}"
        checkout_args = ("checkout", "--detach", commit)
    output = await _run_resume_git_command(target, *checkout_args)
    logger.info(
        "Restored cancelled audit source to %s.%s",
        checkout_target,
        f" git: {output}" if output else "",
    )
    # Update only submodules that were already initialized.  Initializing every
    # QEMU submodule here can download gigabytes, introduces a network
    # dependency, and changes recursive identity output for the same HEAD.
    submodule_output = await _run_resume_git_command(
        target,
        "submodule",
        "update",
        "--checkout",
        "--recursive",
        "--no-fetch",
    )
    logger.info(
        "Restored cancelled audit submodules.%s",
        f" git: {submodule_output}" if submodule_output else "",
    )


async def _create_detached_worktree(repo: str, commit: str, destination: str) -> None:
    """Create an isolated checkout without changing the shared repository."""
    try:
        await repos_create_detached_worktree(repo, commit, destination)
    except RuntimeError as exc:
        raise JobValidationError(str(exc)) from exc


def _canonical_remote(value: str) -> str:
    raw = value.strip()
    if re.match(r"^[^/@:]+@[^/:]+:", raw):
        user_host, path = raw.split(":", 1)
        raw = f"ssh://{user_host}/{path}"
    parsed = urlsplit(raw)
    if parsed.scheme and parsed.hostname:
        port = f":{parsed.port}" if parsed.port else ""
        path = parsed.path.rstrip("/").removesuffix(".git")
        return f"{parsed.hostname.lower()}{port}{path}"
    return os.path.realpath(os.path.expanduser(raw)).removesuffix(".git")


def _is_git_checkout(path: str) -> bool:
    git_entry = os.path.join(path, ".git")
    return os.path.isdir(path) and (
        os.path.isdir(git_entry) or os.path.isfile(git_entry)
    )


def _reproduction_git_env() -> dict[str, str]:
    env = current_audit_subprocess_env()
    # The origin is stored in a mutable local checkout.  Keep a compromised
    # config from invoking an arbitrary remote helper and never wait for an
    # interactive credential prompt in a Web worker.
    env["GIT_ALLOW_PROTOCOL"] = "https:ssh:file"
    env["GIT_PROTOCOL_FROM_USER"] = "0"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def _snapshot_reproduction_reference(
    source: str,
    destination: str,
    *,
    max_file_bytes: int,
    max_total_bytes: int,
) -> str:
    """Copy bounded regular context files away from the active Disclosure."""
    source_entry = Path(source)
    if source_entry.is_symlink():
        raise JobValidationError("The active Disclosure reference cannot be a symlink.")
    source_root = source_entry.resolve()
    destination_root = Path(destination)
    if not source_root.is_dir() or source_root.is_symlink():
        raise JobValidationError(
            "The active Disclosure reference is not a real directory."
        )
    destination_root.mkdir(parents=True, mode=0o700)
    total_bytes = 0
    file_count = 0
    for root, directories, filenames in os.walk(source_root, followlinks=False):
        root_path = Path(root)
        directories[:] = [
            name for name in directories if not (root_path / name).is_symlink()
        ]
        relative_root = root_path.relative_to(source_root)
        copied_root = destination_root / relative_root
        copied_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        for name in filenames:
            source_file = root_path / name
            try:
                path_stat = source_file.lstat()
            except OSError as exc:
                raise JobValidationError(
                    f"Cannot inspect Disclosure reference file {name}: {exc}"
                ) from exc
            if stat.S_ISLNK(path_stat.st_mode) or not stat.S_ISREG(path_stat.st_mode):
                continue
            try:
                source_fd = os.open(
                    source_file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                )
            except OSError as exc:
                raise JobValidationError(
                    f"Cannot snapshot Disclosure reference file {name}: {exc}"
                ) from exc
            try:
                source_stat = os.fstat(source_fd)
                if not stat.S_ISREG(source_stat.st_mode):
                    continue
                file_count += 1
                total_bytes += source_stat.st_size
                if file_count > _MAX_REFERENCE_FILES:
                    raise JobValidationError(
                        "The active Disclosure reference contains too many files."
                    )
                if (
                    source_stat.st_size > max_file_bytes
                    or total_bytes > max_total_bytes
                ):
                    raise JobValidationError(
                        "The active Disclosure reference exceeds retention limits."
                    )
                destination_path = copied_root / name
                with (
                    os.fdopen(source_fd, "rb", closefd=False) as source_stream,
                    destination_path.open("xb") as destination_stream,
                ):
                    shutil.copyfileobj(
                        source_stream, destination_stream, length=1024 * 1024
                    )
                executable = bool(source_stat.st_mode & stat.S_IXUSR)
                os.chmod(destination_path, 0o500 if executable else 0o400)
            finally:
                os.close(source_fd)
    for root, directories, _filenames in os.walk(destination_root, topdown=False):
        for name in directories:
            os.chmod(Path(root, name), 0o500)
    os.chmod(destination_root, 0o500)
    return str(destination_root.resolve())


async def _run_reproduction_git(
    target: str, *args: str, timeout_seconds: float = 300.0
) -> str:
    return await _run_git_command(
        target,
        args,
        timeout_seconds=timeout_seconds,
        env=_reproduction_git_env(),
        context="latest-source reproduction",
    )


async def _resolve_latest_remote_commit(
    target: str, expected_repo_url: str
) -> tuple[str, str, str]:
    """Fetch origin and return its immutable HEAD ref/SHA plus actual URL."""
    actual_url = await _run_reproduction_git(target, "remote", "get-url", "origin")
    if expected_repo_url and _canonical_remote(actual_url) != _canonical_remote(
        expected_repo_url
    ):
        raise JobValidationError(
            "The managed checkout origin does not match the selected Disclosure repository."
        )
    await _run_reproduction_git(target, "fetch", "--prune", "origin")
    remote_head = await _run_reproduction_git(
        target, "ls-remote", "--symref", "origin", "HEAD"
    )
    head_ref = ""
    head_sha = ""
    for line in remote_head.splitlines():
        if line.startswith("ref:") and line.endswith("\tHEAD"):
            head_ref = line[4:].split("\t", 1)[0].strip()
        else:
            sha, separator, name = line.partition("\t")
            if (
                separator
                and name == "HEAD"
                and re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", sha)
            ):
                head_sha = sha.lower()
    if not head_ref or not head_sha:
        raise JobValidationError(
            "Cannot resolve the remote default branch and HEAD commit."
        )
    try:
        await _run_reproduction_git(target, "cat-file", "-e", f"{head_sha}^{{commit}}")
    except JobValidationError:
        await _run_reproduction_git(target, "fetch", "origin", head_ref)
        await _run_reproduction_git(target, "cat-file", "-e", f"{head_sha}^{{commit}}")
    return head_ref, head_sha, actual_url


async def _remove_reproduction_worktree(repo: str, destination: str) -> None:
    if not os.path.lexists(destination):
        return
    try:
        await _run_reproduction_git(
            repo,
            "worktree",
            "remove",
            "--force",
            os.path.realpath(destination),
            timeout_seconds=120,
        )
    except Exception as exc:
        logger.warning(
            "Could not remove reproduction worktree %s: %s", destination, exc
        )


class AuditJob:
    """State and lifecycle for one audit or reproduction job."""

    def __init__(self, manager: AuditJobManager, kind: str) -> None:
        self.manager = manager
        self.store = manager.store
        self.bus = EventBus()
        self.kind = kind
        self.state: str = STATE_IDLE
        self.error: str = ""
        self.config: AuditConfig | None = None
        self.start_params: AuditStartParams | ReproductionStartParams | None = None
        self.reporter: WebProgressReporter = WebProgressReporter(self.bus)
        self.started_at: float = time.time()
        self.active_started_at: float = self.started_at
        self.duration_seconds: float = 0.0
        self.duration_known: bool = True
        self.ended_at: float = 0.0
        self.task: asyncio.Task | None = None
        self.job_key: str = ""
        self.run_id: int | None = None
        self.process_marker: str = uuid4().hex
        # Realpath of the shared source checkout; used for same-repo mutual
        # exclusion across concurrent jobs.
        self.target_path: str = ""
        self.reproduction_candidate: dict | None = None
        self.reproduction_reports: list[str] = []
        self.history_persist_pending: bool = False
        self._pending_run_finish: (
            tuple[
                str,
                str,
                float,
                list[str] | None,
                list[str] | None,
                dict[str, float] | None,
            ]
            | None
        ) = None
        self._next_history_retry_at: float = 0.0
        self._usage_persist_task: asyncio.Task | None = None
        self._usage_persist_dirty = False

    # ── events ────────────────────────────────────────────────────────────

    def _runtime_metadata(self) -> dict[str, Any]:
        """Shared runtime configuration and timing fields for job events and snapshots."""
        cfg = self.config
        return {
            "run_id": self.run_id,
            "backend": cfg.backend if cfg else "",
            "model": cfg.model if cfg else None,
            "provider_mode": cfg.provider_mode if cfg else "",
            "sandbox_runtime": cfg.sandbox_runtime if cfg else None,
            "sandbox_mode": (
                sandbox_mode_from_flags(
                    cfg.sandbox_enabled,
                    cfg.sandbox_network_enabled,
                )
                if cfg
                else ""
            ),
            "backends_used": list(cfg.backends_used) if cfg else [],
            "models_used": list(cfg.models_used) if cfg else [],
            "started_at": self.started_at,
            "duration_seconds": self.duration_seconds,
            "active_started_at": self.active_started_at,
            "duration_known": self.duration_known,
            "history_persist_pending": self.history_persist_pending,
        }

    def publish_job_event(self, **extra: object) -> None:
        """Publish a lifecycle event to the job bus and the global job bus."""
        event = {
            "type": "job",
            "job_key": self.job_key,
            "kind": self.kind,
            "status": self.state,
            "error": self.error,
            **self._runtime_metadata(),
            **extra,
        }
        self.bus.publish(event)
        self.manager.bus.publish(event)

    def _set_config(self, config: AuditConfig) -> None:
        """Attach Web-only runtime observers to the job's active config."""
        self.config = config
        config.sandbox_run_id = self.run_id
        config.sandbox_job_key = self.job_key or None
        config.agent_history_changed = self._agent_history_changed
        config.usage_stats_changed = self._usage_stats_changed

    async def _agent_history_changed(self) -> None:
        """Persist and publish a backend/model when its invocation starts."""
        config = self.config
        if config is None:
            return
        if (
            self.store is not None
            and self.kind == JOB_AUDIT
            and self.run_id is not None
        ):
            try:
                # The SQLite write runs off the event loop so a locked writer
                # cannot stall streaming; publishing stays on the loop.
                updated = await asyncio.to_thread(
                    self.store.update_running_run_agent_history,
                    self.run_id,
                    backends_used=list(config.backends_used),
                    models_used=list(config.models_used),
                )
                if self.state == STATE_RUNNING and not updated:
                    logger.warning(
                        "Run #%d recorded agent usage in memory but its active "
                        "history row was not updated.",
                        self.run_id,
                    )
            except Exception as exc:
                logger.warning(
                    "Failed to update Run #%d live agent usage history: %s",
                    self.run_id,
                    exc,
                )
        self.publish_job_event(agent_history_updated=True)

    def _usage_stats_changed(self) -> None:
        """Schedule an incremental SQLite write without blocking agent calls."""
        if (
            self.store is None
            or self.kind != JOB_AUDIT
            or self.run_id is None
            or self.config is None
        ):
            return
        self._usage_persist_dirty = True
        if self._usage_persist_task is not None and not self._usage_persist_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._usage_persist_task = loop.create_task(self._persist_usage_stats())

    async def _persist_usage_stats(self) -> None:
        try:
            while self._usage_persist_dirty and self.store is not None and self.run_id is not None:
                self._usage_persist_dirty = False
                config = self.config
                if config is None:
                    return
                try:
                    await asyncio.to_thread(
                        self.store.update_running_run_usage,
                        self.run_id,
                        dict(config.usage_stats),
                    )
                except Exception as exc:
                    logger.warning(
                        "Failed to update Run #%d incremental usage: %s",
                        self.run_id,
                        exc,
                    )
        finally:
            self._usage_persist_task = None

    def _stop_duration_clock(self, ended_at: float) -> None:
        """Fold this active session into the job's accumulated duration once."""
        if not self.active_started_at:
            return
        self.duration_seconds += max(0.0, ended_at - self.active_started_at)
        self.active_started_at = 0.0

    # ── state reconciliation ──────────────────────────────────────────────

    def _finalize_interrupted(self, *, publish_event: bool = True) -> None:
        self.state = STATE_CANCELLED
        self.error = self.error or INTERRUPTED_AUDIT_ERROR
        self.ended_at = time.time()
        self._stop_duration_clock(self.ended_at)
        if self.store is not None:
            if self.run_id is not None:
                self.store.cancel_running_run(
                    self.run_id,
                    self.error,
                    ended_at=self.ended_at,
                )
            elif self.kind == JOB_REPRODUCTION and self.job_key:
                self.store.finish_reproduction(
                    self.job_key,
                    state=STATE_CANCELLED,
                    ended_at=self.ended_at,
                    error=self.error,
                )
        if publish_event:
            self.publish_job_event()

    def reconcile(self) -> bool:
        """Release a busy state whose asyncio task has disappeared."""
        if self.state not in BUSY_STATES:
            self._retry_pending_run_finish()
            return False
        if self.task is not None and not self.task.done():
            return False
        self._finalize_interrupted(publish_event=True)
        logger.warning("Released an interrupted %s scheduler task.", self.kind or "job")
        return True

    async def _drain_usage_persist_task(self) -> None:
        task = self._usage_persist_task
        if task is not None and not task.done():
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.wait_for(asyncio.shield(task), timeout=5.0)

    async def shutdown(self) -> None:
        """Persist a resumable terminal state before the Web worker exits."""
        self.reconcile()
        if self.state not in BUSY_STATES or self.task is None:
            await self._drain_usage_persist_task()
            self._retry_pending_run_finish(force=True)
            return
        self.error = INTERRUPTED_AUDIT_ERROR
        task = self.task
        if not task.cancelling():
            task.cancel()
        done, _ = await asyncio.wait({task}, timeout=SHUTDOWN_TASK_TIMEOUT_SECONDS)
        if not done:
            self._finalize_interrupted(publish_event=True)
            logger.error(
                "Audit task did not stop within %.0f seconds; persisted it as cancelled.",
                SHUTDOWN_TASK_TIMEOUT_SECONDS,
            )
            return
        try:
            task.result()
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            logger.warning("Audit task raised while shutting down: %s", exc)
        await self._drain_usage_persist_task()

    def stop(self) -> bool:
        """Cancel the running job. Returns False if it is not running."""
        self.reconcile()
        if self.state not in BUSY_STATES or self.task is None:
            return False
        if self.task.cancelling():
            # A second Stop must not interrupt the task's own cleanup/finally
            # (for example the reproduction worktree removal).
            return False
        self.error = ""
        self.task.cancel()
        return True

    def status(self) -> dict:
        self.reconcile()
        return {
            "job_key": self.job_key,
            "kind": self.kind,
            "state": self.state,
            "error": self.error,
            "target": self.config.target if self.config else "",
            "output_dir": self.config.output_dir if self.config else "",
            "ended_at": self.ended_at,
            **self._runtime_metadata(),
            "usage_stats": dict(self.config.usage_stats) if self.config else {},
            "stages": self.reporter.snapshot(),
            "reproduction_candidate": self.reproduction_candidate,
            "reproduction_reports": self.reproduction_reports,
        }

    def process_tree(self) -> dict:
        """Snapshot processes owned by this Audit Run while it is running."""
        self.reconcile()
        if self.kind != JOB_AUDIT or self.state != STATE_RUNNING:
            raise JobConflictError(
                "The process tree is available only while the audit is running."
            )
        return snapshot_process_tree(self.process_marker)

    # ── config / run-row helpers ────────────────────────────────────────────

    def hot_switch_agent_settings(
        self,
        *,
        backend: AgentBackend,
        model: str | None,
        provider_mode: ProviderMode,
        provider_base_url: str | None,
        provider_api_key: str | None,
    ) -> bool:
        """Apply settings to future agent calls without interrupting in-flight calls."""
        self.reconcile()
        if self.state not in BUSY_STATES:
            return False

        effective_model = _resolve_effective_model(backend, provider_mode, model)
        targets = [
            target for target in (self.config, self.start_params) if target is not None
        ]
        incoming = (
            backend,
            effective_model,
            provider_mode,
            provider_base_url,
            provider_api_key,
        )
        if targets and all(
            (
                target.backend,
                target.model,
                target.provider_mode,
                target.provider_base_url,
                target.provider_api_key,
            )
            == incoming
            for target in targets
        ):
            return False
        previous_backend = (
            self.config.backend
            if self.config is not None
            else self.start_params.backend
            if self.start_params is not None
            else ""
        )
        if self.config is not None:
            self.config.backend = backend
            self.config.model = effective_model
            self.config.provider_mode = provider_mode
            self.config.provider_base_url = provider_base_url
            self.config.provider_api_key = provider_api_key
        if self.start_params is not None:
            self.start_params.backend = backend
            self.start_params.model = effective_model
            self.start_params.provider_mode = provider_mode
            self.start_params.provider_base_url = provider_base_url
            self.start_params.provider_api_key = provider_api_key

        if (
            self.store is not None
            and self.kind == JOB_AUDIT
            and self.run_id is not None
        ):
            try:
                updated = self.store.update_running_run_agent_settings(
                    self.run_id, backend=backend, model=effective_model
                )
                if self.state == STATE_RUNNING and not updated:
                    logger.warning(
                        "Run #%d switched backend in memory but its active history row "
                        "was not updated.",
                        self.run_id,
                    )
            except Exception as exc:
                logger.warning(
                    "Failed to update Run #%d backend history after hot switch: %s",
                    self.run_id,
                    exc,
                )

        message = (
            f"LLM backend switched from {previous_backend or 'uninitialized'} to {backend}. "
            "In-flight agent calls keep their invocation snapshot; subsequent calls use "
            "the new backend."
        )
        logger.info(message)
        self.bus.publish({"type": "log", "message": message})
        self.publish_job_event(backend_switched=True)
        return True

    def _build_config(
        self, params: AuditStartParams, target: str, wiki_path: str | None
    ) -> AuditConfig:
        if not os.path.isdir(target):
            raise JobValidationError(f"Target directory not found: {target}")
        return self._build_audit_config(params, target, wiki_path)

    def _build_preliminary_config(
        self, params: AuditStartParams, target: str, wiki_path: str | None
    ) -> AuditConfig:
        """Build a config for a repo that has not been cloned yet.

        The output_dir uses a date-based stamp because the commit is unknown
        until the clone completes. ``_run`` updates it afterwards.
        """
        return self._build_audit_config(params, target, wiki_path)

    def _build_audit_config(
        self, params: AuditStartParams, target: str, wiki_path: str | None
    ) -> AuditConfig:
        output_dir = os.path.realpath(
            params.output_dir
            or default_audit_output_dir(target, results_dir=params.results_dir)
        )
        sandbox_enabled, sandbox_network_enabled = sandbox_mode_flags(
            params.sandbox_mode
        )
        return AuditConfig(
            target=target,
            output_dir=output_dir,
            wiki_path=wiki_path,
            max_parallel=params.max_parallel,
            resume=True,
            update_repo=params.update_repo,
            log_level=params.log_level,
            backend=params.backend,  # type: ignore[arg-type]
            model=self._resolve_model(params),
            provider_mode=params.provider_mode,
            provider_base_url=params.provider_base_url,
            provider_api_key=params.provider_api_key,
            target_au_count=params.target_au_count,
            full_analysis=params.full_analysis,
            agent_timeout_seconds=DEFAULT_AGENT_TIMEOUT_SECONDS,
            sandbox_enabled=sandbox_enabled,
            sandbox_runtime=params.sandbox_runtime,
            sandbox_network_enabled=sandbox_network_enabled,
            known_disclosures=tuple(
                self.store.disclosure_dedupe_index() if self.store else ()
            ),
        )

    @staticmethod
    def _resolve_model(params: AuditStartParams) -> str | None:
        """Resolve the effective model for config creation.

        For the claude backend, prefer the model resolved from
        ``~/.claude/settings.json`` so the stored ``run.model`` reflects the
        model agents will actually use, not the web settings fallback.
        """
        return _resolve_effective_model(
            params.backend, params.provider_mode, params.model
        )

    def _create_run_row(self, config: AuditConfig) -> None:
        if self.store is None:
            return
        try:
            self.run_id = self.store.create_run(config, started_at=self.started_at)
        except Exception as e:
            logger.warning("Failed to create history database run row: %s", e)

    def _finish_run_history(self, config: AuditConfig | None) -> None:
        """Persist a terminal audit result, retaining it for a later retry on failure."""
        if self.store is None or self.run_id is None:
            return
        self._pending_run_finish = (
            self.state,
            self.error,
            self.ended_at,
            list(config.backends_used) if config else None,
            list(config.models_used) if config else None,
            dict(config.usage_stats) if config else None,
        )
        self._retry_pending_run_finish(force=True)

    def _retry_pending_run_finish(self, *, force: bool = False) -> bool:
        """Retry a terminal history write without losing the in-memory terminal state."""
        pending = self._pending_run_finish
        if pending is None or self.store is None or self.run_id is None:
            return True
        now = time.monotonic()
        if not force and now < self._next_history_retry_at:
            return False
        status, error, ended_at, backends_used, models_used, usage_stats = pending
        was_pending = self.history_persist_pending
        try:
            self.store.finish_run(
                self.run_id,
                status,
                error,
                ended_at,
                backends_used=backends_used,
                models_used=models_used,
                usage_stats=usage_stats,
            )
        except Exception as exc:
            self.history_persist_pending = True
            self._next_history_retry_at = now + HISTORY_PERSIST_RETRY_SECONDS
            logger.warning(
                "Failed to update history database run row; retaining terminal "
                "state for retry: %s",
                exc,
            )
            return False
        self._pending_run_finish = None
        self.history_persist_pending = False
        self._next_history_retry_at = 0.0
        if was_pending:
            logger.info("Recovered terminal history state for Run #%d.", self.run_id)
            self.publish_job_event(history_persist_recovered=True)
        return True

    def _seed_analysis_units(self, config: AuditConfig) -> None:
        """Reuse analysis units from a previous audit of the same repo+commit."""
        if self.store is None:
            return
        try:
            target_key = compute_target_key(capture_repo_identity(config.target))
            seeded = self.store.seed_analysis_units(target_key, config.output_dir)
            if seeded:
                logger.info(
                    "Reused %d analysis units from a previous audit of this commit.",
                    seeded,
                )
        except Exception as e:
            logger.warning("Failed to seed analysis units: %s", e)

    # ── audit pipeline ──────────────────────────────────────────────────────

    async def _run(
        self,
        config: AuditConfig | None,
        params: AuditStartParams,
        wiki_path: str | None,
    ) -> None:
        try:
            if params.git_url:
                target = await ensure_repo(params.git_url, params.repos_dir)
                prev_output_dir = config.output_dir if config else None
                config = self._build_config(params, target, wiki_path)
                self._set_config(config)
                if (
                    self.store is not None
                    and self.run_id is not None
                    and prev_output_dir
                    and config.output_dir != prev_output_dir
                ):
                    self.store.update_run_output_dir(self.run_id, config.output_dir)
            assert config is not None
            config.planner_store = self.store
            config.audit_run_id = self.run_id
            # Repository identity collection invokes several synchronous Git
            # commands.  This task is scheduled before the start endpoint has
            # necessarily flushed its 202 response, so never run that work on
            # the event loop.
            await asyncio.to_thread(self._seed_analysis_units, config)
            logger.info("Starting audit of %s (web UI)", config.target)
            await run_audit(config, reporter=self.reporter)
            self.error = summarize_task_errors(config.task_errors)
            self.state = STATE_FAILED if self.error else STATE_DONE
        except asyncio.CancelledError:
            self.state = STATE_CANCELLED
            logger.info("Audit cancelled.")
        except Exception as e:
            self.state = STATE_FAILED
            self.error = str(e)
            logger.exception("Audit failed: %s", e)
        finally:
            await self._drain_usage_persist_task()
            if self.state in BUSY_STATES:
                self.state = STATE_CANCELLED
                self.error = self.error or INTERRUPTED_AUDIT_ERROR
            self.ended_at = time.time()
            self._stop_duration_clock(self.ended_at)
            self._finish_run_history(config)
            self.publish_job_event()

    async def _restore_and_run_cancelled(
        self,
        *,
        run_id: int,
        target: str,
        recorded_commit: str,
        recorded_target_key: str,
        branch: str,
        config: AuditConfig,
        params: AuditStartParams,
        wiki_path: str | None,
    ) -> None:
        """Restore a pinned checkout, then continue the existing audit."""
        assert self.store is not None
        try:
            logger.info(
                "Restoring Run #%d to commit %s.",
                run_id,
                recorded_commit,
            )
            identity = await asyncio.to_thread(capture_repo_identity, target)
            if identity.get("dirty"):
                # Older runs let PoC agents work inside the shared mirror,
                # which could leave it dirty. Stash the leftovers instead of
                # refusing.
                await _stash_resume_leftovers(target, run_id)
                identity = await asyncio.to_thread(capture_repo_identity, target)
                if identity.get("dirty"):
                    raise JobValidationError(
                        "The source checkout still has uncommitted or untracked "
                        "changes after an automatic `git stash`; clean it before "
                        "continuing."
                    )
            await _checkout_recorded_revision(target, recorded_commit, branch)
            identity = await asyncio.to_thread(capture_repo_identity, target)
            if identity.get("dirty"):
                raise JobValidationError(
                    "The restored source checkout is dirty after checkout/submodule update."
                )
            if identity.get("commit") != recorded_commit:
                raise JobValidationError(
                    "The restored source checkout does not match the cancelled run commit "
                    f"({recorded_commit[:12]})."
                )
            if compute_target_key(identity) != recorded_target_key:
                raise JobValidationError(
                    "The source or submodule identity no longer matches the cancelled run."
                )
            if not self.store.resume_cancelled_run(
                run_id,
                resumed_at=self.active_started_at,
                backend=config.backend,
                model=config.model,
            ):
                raise JobConflictError(
                    "The run is no longer resumable; refresh History and try again."
                )
        except asyncio.CancelledError:
            self.state = STATE_CANCELLED
            logger.info("Cancelled audit restoration stopped.")
            self._finish_restore_attempt()
            return
        except Exception as exc:
            self.state = STATE_FAILED
            self.error = str(exc)
            logger.exception("Cancelled audit restoration failed: %s", exc)
            self._finish_restore_attempt()
            return

        self.state = STATE_RUNNING
        self.publish_job_event(target=target, resumed=True)
        await self._run(config, params, wiki_path)

    def _finish_restore_attempt(self) -> None:
        self.ended_at = time.time()
        self._stop_duration_clock(self.ended_at)
        self.publish_job_event()

    # ── reproduction pipeline ───────────────────────────────────────────────

    async def _run_reproduction(
        self,
        params: ReproductionStartParams,
        candidate: dict,
        reproduction_root: str,
    ) -> None:
        worktree = os.path.join(reproduction_root, "source")
        output_dir = os.path.join(reproduction_root, "output")
        source_repo = str(candidate.get("target") or "")
        outcome = ""
        evidence_level = ""
        result_path = ""
        assessment: dict = {}
        trajectory_config: AuditConfig | None = None
        trajectory_root = None
        try:
            if not _is_git_checkout(source_repo):
                repo_url = _validated_disclosure_repo_url(
                    candidate,
                    missing_message=(
                        "The selected Disclosure has no available Git repository."
                    ),
                )
                source_repo = await ensure_repo(repo_url, params.repos_dir)
                self.target_path = os.path.realpath(source_repo)
            self.reporter.begin_stage(0, "Fetching and pinning remote HEAD")
            target_ref, tested_commit, actual_url = await _resolve_latest_remote_commit(
                source_repo, str(candidate.get("repo_url") or "")
            )
            candidate["target_ref"] = target_ref
            candidate["tested_commit"] = tested_commit
            candidate["repo_url"] = actual_url
            if self.reproduction_candidate is not None:
                self.reproduction_candidate.update(
                    {"target_ref": target_ref, "tested_commit": tested_commit}
                )
            if self.store is not None:
                self.store.set_reproduction_revision(
                    self.job_key,
                    target_ref=target_ref,
                    tested_commit=tested_commit,
                )
            self.reporter.stage_progress(
                0, items_done=1, items_total=1, detail=f"Pinned {tested_commit[:12]}"
            )
            self.reporter.end_stage(0)
            logger.info(
                "Preparing latest-source reproduction of %s/%s at %s.",
                candidate["project"],
                candidate["vuln_id"],
                tested_commit,
            )
            await _create_detached_worktree(source_repo, tested_commit, worktree)
            vuln_dir = Path(output_dir) / "stage4-vulnerabilities"
            vuln_dir.mkdir(parents=True, exist_ok=True)
            vuln_path = vuln_dir / f"{_safe_path_segment(candidate['vuln_id'])}.json"
            raw = json.loads(candidate["raw_json"])
            vuln_path.write_text(
                json.dumps(raw, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            sandbox_enabled, sandbox_network_enabled = sandbox_mode_flags(
                params.sandbox_mode
            )
            config = AuditConfig(
                target=worktree,
                output_dir=output_dir,
                wiki_path=_recorded_local_wiki(
                    candidate.get("wiki_path"), params.wikis_dir
                ),
                max_parallel=1,
                resume=False,
                log_level=params.log_level,
                backend=params.backend,  # type: ignore[arg-type]
                model=_resolve_effective_model(
                    params.backend, params.provider_mode, params.model
                ),
                provider_mode=params.provider_mode,
                provider_base_url=params.provider_base_url,
                provider_api_key=params.provider_api_key,
                agent_timeout_seconds=DEFAULT_AGENT_TIMEOUT_SECONDS,
                poc_source_commit=tested_commit,
                reproduction_reference_dir=str(candidate.get("reference_dir") or "")
                or None,
                sandbox_enabled=sandbox_enabled,
                sandbox_runtime=params.sandbox_runtime,
                sandbox_network_enabled=sandbox_network_enabled,
            )
            trajectory_config = config
            if config.reproduction_reference_dir:
                config.reproduction_reference_dir = await asyncio.to_thread(
                    _snapshot_reproduction_reference,
                    config.reproduction_reference_dir,
                    os.path.join(reproduction_root, "input", "previous-disclosure"),
                    max_file_bytes=config.retain_max_file_bytes,
                    max_total_bytes=config.retain_max_total_bytes,
                )
                candidate["reference_dir"] = config.reproduction_reference_dir
            self._set_config(config)
            trajectory_root = start_run_trajectory(
                config,
                run_kind="reproduction",
                system_message=(
                    "CodeAuditor latest-source reproduction: retest a retained "
                    "PoC against the current remote HEAD, assess the outcome, "
                    "and prepare a bounded Disclosure update."
                ),
                user_message=(
                    f"Retest {candidate['project']}/{candidate['vuln_id']} at "
                    f"pinned commit {tested_commit}."
                ),
            )
            self.reporter.begin_stage(
                5,
                f"Retesting {candidate['project']} {candidate['vuln_id']} at {tested_commit[:12]}",
            )
            checkpoint = CheckpointManager(output_dir, resume=False)
            self.reproduction_reports = await run_stage5(
                [str(vuln_path)], config, checkpoint
            )
            report_candidates = [Path(path) for path in self.reproduction_reports]
            for possible in (
                Path(output_dir, "stage5-pocs", candidate["vuln_id"], "report.md"),
                Path(
                    output_dir, "stage5-pocs", candidate["vuln_id"] + "_fp", "report.md"
                ),
            ):
                if possible.is_file() and possible not in report_candidates:
                    report_candidates.append(possible)
            if not report_candidates:
                raise RuntimeError(
                    f"Stage 5 did not produce a reproduction report for {candidate['vuln_id']}"
                )
            retest_report = report_candidates[0]
            poc_status = read_reproduction_status(str(retest_report)) or "unknown"
            if poc_status == "reproduced":
                outcome = "reproduced"
                evidence_level = "runtime"
            elif poc_status in FAILED_STATUSES:
                outcome = "not-reproduced"
                evidence_level = "negative-runtime"
            else:
                outcome = "inconclusive"
                evidence_level = "unknown"

            result = {
                "schema_version": 1,
                "project": candidate["project"],
                "dedupe_key": candidate["dedupe_key"],
                "vuln_id": candidate["vuln_id"],
                "base_commit": candidate.get("base_commit") or "",
                "target_ref": target_ref,
                "tested_commit": tested_commit,
                "fetched_at": time.time(),
                "poc_status": poc_status,
                "outcome": outcome,
                "evidence_level": evidence_level,
                "report_path": os.path.relpath(retest_report, output_dir),
            }
            result_file = Path(output_dir, "reproduction-result.json")
            result_file.write_text(
                json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
            result_path = str(result_file)
            self.reporter.stage_progress(
                5,
                items_done=1,
                items_total=1,
                detail=f"Outcome: {outcome}",
            )
            self.reporter.end_stage(5)

            self.reporter.begin_stage(
                6, "Analyzing current source and preparing Disclosure update"
            )
            assessment = await run_reproduction_review(
                config,
                candidate=candidate,
                result_path=result_path,
                retest_report_path=str(retest_report),
                finding_path=str(vuln_path),
                outcome=outcome,
            )
            self.reporter.stage_progress(
                6,
                items_done=1,
                items_total=1,
                detail=f"Agent disposition: {assessment.get('disposition') or 'unknown'}",
            )
            self.reporter.end_stage(6)
            self.state = STATE_DONE
        except asyncio.CancelledError as exc:
            for stage_entry in self.reporter.snapshot():
                if stage_entry.get("status") == "running":
                    self.reporter.fail_stage(int(stage_entry["stage"]), exc)
            self.state = STATE_CANCELLED
            logger.info("Reproduction cancelled.")
        except Exception as e:
            for stage_entry in self.reporter.snapshot():
                if stage_entry.get("status") == "running":
                    self.reporter.fail_stage(int(stage_entry["stage"]), e)
            self.state = STATE_FAILED
            self.error = str(e)
            logger.exception("Reproduction failed: %s", e)
        finally:
            if trajectory_config is not None:
                finish_run_trajectory(trajectory_config, trajectory_root)
            if self.state in BUSY_STATES:
                self.state = STATE_CANCELLED
                self.error = self.error or INTERRUPTED_AUDIT_ERROR
            self.ended_at = time.time()
            self._stop_duration_clock(self.ended_at)
            if self.store is not None:
                try:
                    self.store.finish_reproduction(
                        self.job_key,
                        state=self.state,
                        ended_at=self.ended_at,
                        outcome=outcome,
                        disposition=str(assessment.get("disposition") or ""),
                        evidence_level=evidence_level,
                        summary=str(assessment.get("summary") or ""),
                        source_analysis=str(assessment.get("source_analysis") or ""),
                        disclosure_update=str(
                            assessment.get("disclosure_update") or ""
                        ),
                        result_path=result_path,
                        assessment_path=str(assessment.get("assessment_path") or ""),
                        retest_report_path=str(
                            assessment.get("retest_report_path") or ""
                        ),
                        draft_path=str(assessment.get("draft_path") or ""),
                        error=self.error,
                    )
                except Exception:
                    logger.exception(
                        "Failed to persist reproduction result %s.", self.job_key
                    )
            try:
                await _remove_reproduction_worktree(source_repo, worktree)
            finally:
                self.publish_job_event()


async def _stash_resume_leftovers(target: str, run_id: int) -> None:
    """Stash tracked and untracked leftovers before resuming an older run."""
    output = await _run_resume_git_command(
        target,
        "stash",
        "push",
        "--include-untracked",
        "-m",
        f"code-auditor auto-stash before resuming run #{run_id}",
    )
    logger.warning(
        "Auto-stashed leftover changes in %s before resuming run #%d.%s",
        target,
        run_id,
        f" git: {output}" if output else "",
    )


class AuditJobManager:
    """Registry of concurrently running web jobs.

    Jobs are keyed by ``job_key`` (the run id for audits, a generated id for
    reproductions). Starting a job is atomic with respect to other starts:
    validation and registration happen synchronously before the job's
    asyncio task is created, so the conflict checks below cannot interleave
    on the single event loop.
    """

    def __init__(
        self,
        store: AuditStore | None = None,
        *,
        max_concurrent_jobs: int = DEFAULT_MAX_CONCURRENT_JOBS,
    ) -> None:
        self.store = store
        self.max_concurrent_jobs = max(1, max_concurrent_jobs)
        # Global lifecycle bus: every job's "job" events, run-tagged, for the
        # sidebar / History live badges.
        self.bus = EventBus()
        self._jobs: dict[str, AuditJob] = {}

    # ── registry ────────────────────────────────────────────────────────────

    def get_job(self, job_key: str) -> AuditJob | None:
        job = self._jobs.get(job_key)
        if job is not None:
            job.reconcile()
        return job

    def bus_for_job(self, job_key: str) -> EventBus | None:
        """EventBus lookup used by the process-wide web log handler."""
        job = self._jobs.get(job_key)
        return job.bus if job is not None else None

    def list_jobs(self) -> list[dict]:
        self._prune_finished_jobs()
        return [job.status() for job in self._jobs.values()]

    def _active_jobs(self) -> list[AuditJob]:
        active = []
        for job in self._jobs.values():
            job.reconcile()
            if job.state in BUSY_STATES:
                active.append(job)
        return active

    def _prune_finished_jobs(self) -> None:
        now = time.time()
        for key, job in list(self._jobs.items()):
            job.reconcile()
            if (
                job.state not in BUSY_STATES
                and not job.history_persist_pending
                and job.ended_at
                and now - job.ended_at > FINISHED_JOB_RETENTION_SECONDS
            ):
                del self._jobs[key]

    def _check_start_allowed(
        self, target_path: str | None, run_id: int | None = None
    ) -> None:
        active = self._active_jobs()
        if len(active) >= self.max_concurrent_jobs:
            raise JobConflictError(
                f"Concurrent job limit reached ({self.max_concurrent_jobs}); "
                "wait for a running job to finish or stop one."
            )
        for job in active:
            if run_id is not None and job.run_id == run_id:
                raise JobConflictError(f"Run #{run_id} already has a running job.")
            if target_path and job.target_path == target_path:
                raise JobConflictError(
                    "A job is already running for this repository; concurrent "
                    "jobs must target different repositories."
                )

    def _check_history_write_headroom(self) -> None:
        """Fail before creating a running row when SQLite has no safe write margin."""
        if self.store is None:
            return
        db_path = getattr(self.store, "db_path", "")
        if not db_path:
            return
        db_parent = os.path.dirname(db_path) or os.curdir
        try:
            available = shutil.disk_usage(db_parent).free
        except OSError as exc:
            raise JobValidationError(
                f"Cannot verify free space for the history database: {exc}"
            ) from exc
        if available < MIN_HISTORY_WRITE_FREE_BYTES:
            raise JobValidationError(
                "Cannot start or resume an audit: the history database filesystem "
                f"has only {available} free bytes; at least "
                f"{MIN_HISTORY_WRITE_FREE_BYTES} are required to preserve terminal state."
            )

    def _register(self, job: AuditJob) -> AuditJob:
        previous = self._jobs.get(job.job_key)
        if previous is not None and previous is not job:
            # Resume/replacement reuses the run id as its job key. Keep the
            # existing EventBus so an already-open SSE stream continues to
            # receive this job's events instead of blocking on a dead bus.
            job.bus = previous.bus
            job.reporter = WebProgressReporter(job.bus)
        self._jobs[job.job_key] = job
        return job

    @staticmethod
    def _launch(job: AuditJob, coroutine) -> None:
        """Start the job task with the log-routing context variable set."""
        if job.config is not None:
            job.config.sandbox_run_id = job.run_id
            job.config.sandbox_job_key = job.job_key
        job_token = CURRENT_JOB_KEY.set(job.job_key)
        process_token = CURRENT_AUDIT_PROCESS_MARKER.set(job.process_marker)
        try:
            job.task = asyncio.create_task(coroutine)
        finally:
            CURRENT_AUDIT_PROCESS_MARKER.reset(process_token)
            CURRENT_JOB_KEY.reset(job_token)

    # ── lifecycle ───────────────────────────────────────────────────────────

    def recover_interrupted_runs(self) -> list[int]:
        """Recover database rows that no task in this Web worker can own."""
        if self.store is None:
            return []
        if self._active_jobs():
            return []
        run_ids = self.store.cancel_running_runs(INTERRUPTED_AUDIT_ERROR)
        reproduction_keys = self.store.cancel_running_reproductions(
            INTERRUPTED_AUDIT_ERROR
        )
        if run_ids:
            logger.warning(
                "Recovered interrupted audit run(s) as cancelled: %s.",
                ", ".join(f"#{run_id}" for run_id in run_ids),
            )
        if reproduction_keys:
            logger.warning(
                "Recovered interrupted reproduction job(s) as cancelled: %s.",
                ", ".join(reproduction_keys),
            )
        return run_ids

    async def shutdown(self) -> None:
        """Persist resumable terminal states before the Web worker exits."""
        await asyncio.gather(
            *(job.shutdown() for job in list(self._jobs.values())),
            return_exceptions=True,
        )

    def stop(self, job_key: str) -> AuditJob | None:
        """Cancel one job. Returns the job, or None if it was not running."""
        job = self.get_job(job_key)
        if job is None or not job.stop():
            return None
        return job

    async def start(self, params: AuditStartParams) -> AuditJob:
        self._prune_finished_jobs()
        if bool(params.git_url) == bool(params.target):
            raise JobValidationError(
                "Select exactly one existing repository or Git repository URL."
            )
        try:
            wiki_path = resolve_wiki_arg(params.wiki)
        except ValueError as e:
            raise JobValidationError(str(e)) from e

        config: AuditConfig | None = None
        if params.git_url:
            # Pre-compute the target path so the run appears in History
            # immediately, before the clone finishes inside _run().
            target = repo_local_path(params.git_url, params.repos_dir)
            target_path = os.path.realpath(target)
            job = AuditJob(self, JOB_AUDIT)
            if os.path.isdir(target):
                config = job._build_config(params, target_path, wiki_path)
            else:
                config = job._build_preliminary_config(params, target_path, wiki_path)
        else:
            target_path = os.path.realpath(params.target or "")
            job = AuditJob(self, JOB_AUDIT)
            config = job._build_config(params, target_path, wiki_path)

        self._check_start_allowed(target_path)
        self._check_history_write_headroom()
        job.target_path = target_path
        job.start_params = params
        job.state = STATE_RUNNING
        job._create_run_row(config)
        job.job_key = (
            str(job.run_id) if job.run_id is not None else f"audit-{uuid4().hex[:12]}"
        )
        job._set_config(config)
        self._register(job)
        job.publish_job_event(target=params.target or params.git_url)
        self._launch(job, job._run(config, params, wiki_path))
        return job

    def _resume_uncloned_run(
        self,
        *,
        store: AuditStore,
        run_id: int,
        run: dict[str, Any],
        target: str,
        repos_dir: str,
        results_dir: str,
        wikis_dir: str,
        selected_backend: str,
        selected_model: str | None,
        provider_mode: ProviderMode,
        provider_base_url: str | None,
        provider_api_key: str | None,
        sandbox_mode: SandboxMode,
        sandbox_runtime: SandboxRuntime,
    ) -> AuditJob:
        repos_root = os.path.realpath(os.path.expanduser(repos_dir))
        rel = os.path.relpath(target, repos_root)
        # Prefer the URL recorded with the run so an SSH-origin mirror is
        # not silently resumed over HTTPS; fall back to the mirror path.
        git_url = "https://" + rel.replace(os.sep, "/")
        recorded_url = str(run.get("repo_url") or "").strip()
        if recorded_url:
            with contextlib.suppress(RepoError):
                git_url = validate_remote_repo_url(recorded_url)
        max_parallel, target_au_count = _validate_recorded_parallelism(run)
        wiki_path = _recorded_local_wiki(run.get("wiki_path"), wikis_dir)
        clone_params = AuditStartParams(
            git_url=git_url,
            repos_dir=repos_dir,
            results_dir=results_dir,
            max_parallel=max_parallel,
            full_analysis=bool(run.get("full_analysis") or 0),
            backend=selected_backend,
            model=selected_model,
            provider_mode=provider_mode,
            provider_base_url=provider_base_url,
            provider_api_key=provider_api_key,
            target_au_count=target_au_count,
            log_level=str(run.get("log_level") or "INFO"),
            wiki=wiki_path,
            sandbox_mode=sandbox_mode,
            sandbox_runtime=sandbox_runtime,
        )
        self._check_start_allowed(target, run_id=run_id)
        job = AuditJob(self, JOB_AUDIT)
        config = job._build_preliminary_config(clone_params, target, wiki_path)
        job.duration_seconds = max(float(run.get("duration_seconds") or 0), 0.0)
        job.duration_known = bool(run.get("duration_known", True))
        if not store.resume_cancelled_run(
            run_id,
            resumed_at=job.active_started_at,
            backend=config.backend,
            model=config.model,
        ):
            raise JobConflictError(
                "The run is no longer resumable; refresh History and try again."
            )
        job.target_path = target
        job.start_params = clone_params
        job.state = STATE_RUNNING
        job.run_id = run_id
        job.job_key = str(run_id)
        job._set_config(config)
        self._register(job)
        job.publish_job_event(target=git_url, resumed=True)
        self._launch(job, job._run(config, clone_params, wiki_path))
        return job

    async def resume_cancelled(
        self,
        run_id: int,
        *,
        repos_dir: str = DEFAULT_REPOS_DIR,
        results_dir: str = DEFAULT_RESULTS_DIR,
        wikis_dir: str = DEFAULT_WIKIS_DIR,
        backend: AgentBackend | None = None,
        provider_mode: ProviderMode = "local",
        provider_base_url: str | None = None,
        provider_api_key: str | None = None,
        model: str | None = None,
        sandbox_mode: SandboxMode = DEFAULT_SANDBOX_MODE,
        sandbox_runtime: SandboxRuntime = DEFAULT_SANDBOX_RUNTIME,
    ) -> AuditJob:
        """Start restoring a cancelled audit in its original output directory."""
        self._prune_finished_jobs()
        store = self.store
        if store is None:
            raise JobValidationError("The history database is unavailable.")

        run = store.get_run(run_id)
        if run is None:
            raise JobValidationError(f"Run not found: {run_id}")
        run_status = str(run.get("status") or "")
        if run_status not in (RUN_CANCELLED, RUN_FAILED) and not (
            run_status == RUN_DONE and run.get("error")
        ):
            raise JobValidationError(
                "Only cancelled, failed, or partially failed (done with errors) "
                "audit runs can be continued."
            )
        if run.get("dirty"):
            raise JobValidationError(
                "This run was recorded from a dirty checkout and cannot be safely continued."
            )
        self._check_history_write_headroom()

        recorded_backend = str(run.get("backend") or "")
        selected_backend = backend or recorded_backend
        if selected_backend not in {"claude", "codex"}:
            raise JobValidationError(
                f"Unsupported selected backend: {selected_backend or 'empty'}"
            )
        selected_model = _resolve_effective_model(
            selected_backend, provider_mode, model
        )

        target = os.path.realpath(run.get("target") or "")
        output_dir = os.path.realpath(run.get("output_dir") or "")
        if not path_is_within(target, repos_dir):
            raise JobValidationError(
                "The recorded source is outside the managed repository directory."
            )
        if not path_is_within(output_dir, results_dir):
            raise JobValidationError(
                "The recorded output is outside the managed results directory."
            )
        # Clone never completed: target dir absent and no identity was ever recorded.
        # Re-dispatch as a fresh clone reusing the existing run row.
        if (
            not os.path.isdir(target)
            and not run.get("commit")
            and not run.get("target_key")
        ):
            return self._resume_uncloned_run(
                store=store,
                run_id=run_id,
                run=run,
                target=target,
                repos_dir=repos_dir,
                results_dir=results_dir,
                wikis_dir=wikis_dir,
                selected_backend=selected_backend,
                selected_model=selected_model,
                provider_mode=provider_mode,
                provider_base_url=provider_base_url,
                provider_api_key=provider_api_key,
                sandbox_mode=sandbox_mode,
                sandbox_runtime=sandbox_runtime,
            )

        if not os.path.isdir(target):
            raise JobValidationError(f"Source repository not found: {target}")
        if not os.path.isdir(output_dir):
            raise JobValidationError(f"Audit output directory not found: {output_dir}")

        recorded_commit = str(run.get("commit") or "")
        recorded_target_key = str(run.get("target_key") or "")
        if (
            _COMMIT_HEX_RE.fullmatch(recorded_commit) is None
            or not recorded_target_key
        ):
            raise JobValidationError(
                "The cancelled run has no pinned source identity and cannot be safely continued."
            )

        max_parallel, target_au_count = _validate_recorded_parallelism(run)

        wiki_path = _recorded_local_wiki(run.get("wiki_path"), wikis_dir)
        if run.get("wiki_path") and wiki_path is None:
            raise JobValidationError(
                "The recorded Wiki is no longer available under the managed Wiki directory."
            )

        sandbox_enabled, sandbox_network_enabled = sandbox_mode_flags(sandbox_mode)
        config = AuditConfig(
            target=target,
            output_dir=output_dir,
            wiki_path=wiki_path,
            max_parallel=max_parallel,
            resume=True,
            update_repo=False,
            log_level=str(run.get("log_level") or "INFO"),
            backend=selected_backend,  # type: ignore[arg-type]
            # Do not pin the recorded model id: providers rename models, so
            # resolve it fresh from the local Claude config at agent time.
            model=selected_model,
            provider_mode=provider_mode,
            provider_base_url=provider_base_url,
            provider_api_key=provider_api_key,
            target_au_count=target_au_count,
            full_analysis=bool(run.get("full_analysis") or 0),
            agent_timeout_seconds=DEFAULT_AGENT_TIMEOUT_SECONDS,
            sandbox_enabled=sandbox_enabled,
            sandbox_runtime=sandbox_runtime,
            sandbox_network_enabled=sandbox_network_enabled,
            known_disclosures=_known_disclosures_excluding_output(store, output_dir),
        )
        # Carry forward the original session's accounting: finish_run writes
        # these collectors wholesale, so seed them from the run row or the
        # earlier session's backend/model/cost history would be lost.
        _restore_prior_run_accounting(config, run, recorded_backend)
        params = AuditStartParams(
            target=target,
            output_dir=output_dir,
            wiki=wiki_path,
            max_parallel=max_parallel,
            backend=selected_backend,
            model=config.model,
            provider_mode=provider_mode,
            provider_base_url=provider_base_url,
            provider_api_key=provider_api_key,
            target_au_count=target_au_count,
            full_analysis=config.full_analysis,
            log_level=config.log_level,
            repos_dir=repos_dir,
            results_dir=results_dir,
            sandbox_mode=sandbox_mode,
            sandbox_runtime=sandbox_runtime,
        )
        self._check_start_allowed(target, run_id=run_id)
        job = AuditJob(self, JOB_AUDIT)
        job.duration_seconds = max(float(run.get("duration_seconds") or 0), 0.0)
        job.duration_known = bool(run.get("duration_known", True))
        job.target_path = target
        job.start_params = params
        job.state = STATE_RESTORING
        job.run_id = run_id
        job.job_key = str(run_id)
        job._set_config(config)
        self._register(job)
        job.publish_job_event(target=target, resumed=True)
        self._launch(
            job,
            job._restore_and_run_cancelled(
                run_id=run_id,
                target=target,
                recorded_commit=recorded_commit,
                recorded_target_key=recorded_target_key,
                branch=str(run.get("branch") or ""),
                config=config,
                params=params,
                wiki_path=wiki_path,
            ),
        )
        return job

    async def start_reproduction(self, params: ReproductionStartParams) -> AuditJob:
        """Retest one Disclosure against a freshly resolved remote HEAD."""
        self._prune_finished_jobs()
        if self.store is None:
            raise JobValidationError("The history database is unavailable.")
        candidate = None
        if params.project and params.dedupe_key:
            candidate = self.store.get_disclosure_reproduction_candidate(
                params.project, params.dedupe_key
            )
        elif params.run_id is not None and params.vuln_id:
            historical = self.store.get_reproduction_candidate(
                params.run_id, params.vuln_id
            )
            if historical is not None and historical.get("dedupe_key"):
                project = historical.get("project") or historical.get("repo_name") or ""
                candidate = self.store.get_disclosure_reproduction_candidate(
                    project, historical["dedupe_key"]
                )
        if candidate is None:
            raise JobValidationError(
                "The selected Disclosure vulnerability is missing or has no linked finding."
            )
        if not candidate.get("reference_dir"):
            raise JobValidationError(
                "The selected Disclosure has no retained Stage 5/6 reproduction context."
            )
        if not candidate.get("raw_json"):
            raise JobValidationError(
                "The selected Disclosure has no linked Stage 4 finding."
            )

        repo_name = _safe_path_segment(
            candidate.get("project") or candidate.get("repo_name") or "repo"
        )
        vuln_segment = _safe_path_segment(candidate["vuln_id"])
        stamp = time.strftime("%Y%m%d-%H%M%S")
        unique_suffix = str(time.time_ns())[-6:]
        reproduction_root = os.path.realpath(
            os.path.expanduser(
                params.output_dir
                or os.path.join(
                    params.reproductions_dir,
                    repo_name,
                    _safe_path_segment(candidate["dedupe_key"][-12:]),
                    vuln_segment,
                    f"{stamp}-{unique_suffix}",
                )
            )
        )
        if os.path.exists(reproduction_root):
            raise JobValidationError(
                f"Reproduction output already exists: {reproduction_root}"
            )

        target = os.path.realpath(str(candidate.get("target") or ""))
        if not _is_git_checkout(target):
            repo_url = _validated_disclosure_repo_url(
                candidate,
                missing_message=(
                    "The selected Disclosure source checkout is unavailable and has no repository URL."
                ),
            )
            target = os.path.realpath(repo_local_path(repo_url, params.repos_dir))
        self._check_start_allowed(target)
        self._check_history_write_headroom()
        job = AuditJob(self, JOB_REPRODUCTION)
        job.start_params = params
        job.target_path = target
        job.state = STATE_RUNNING
        job.run_id = None
        job.job_key = f"repro-{uuid4().hex[:12]}"
        job.reproduction_candidate = {
            key: candidate.get(key)
            for key in (
                "project",
                "dedupe_key",
                "run_id",
                "vuln_id",
                "title",
                "repo_name",
                "base_commit",
                "audited_commit",
                "severity",
                "cvss_score",
            )
        }
        selected_model = _resolve_effective_model(
            params.backend, params.provider_mode, params.model
        )
        self.store.create_reproduction(
            job_key=job.job_key,
            candidate=candidate,
            output_dir=reproduction_root,
            backend=params.backend,
            model=selected_model,
            sandbox_mode=params.sandbox_mode,
            sandbox_runtime=params.sandbox_runtime,
            started_at=job.started_at,
        )
        self._register(job)
        job.publish_job_event(
            target=target,
            project=candidate["project"],
            dedupe_key=candidate["dedupe_key"],
            source_run_id=candidate["run_id"],
            vuln_id=candidate["vuln_id"],
        )
        self._launch(job, job._run_reproduction(params, candidate, reproduction_root))
        return job

    def hot_switch_agent_settings(
        self,
        *,
        backend: AgentBackend,
        model: str | None,
        provider_mode: ProviderMode,
        provider_base_url: str | None,
        provider_api_key: str | None,
    ) -> list[str]:
        """Apply one provider selection to every active audit/reproduction job."""
        return [
            job.job_key
            for job in self._active_jobs()
            if job.hot_switch_agent_settings(
                backend=backend,
                model=model,
                provider_mode=provider_mode,
                provider_base_url=provider_base_url,
                provider_api_key=provider_api_key,
            )
        ]
