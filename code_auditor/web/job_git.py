"""Git, detached-worktree, and reference-snapshot helpers for :mod:`code_auditor.web.job`."""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

from ..logger import get_logger
from ..process_supervisor import ProcessJob
from ..process_tree import current_audit_subprocess_env
from ..repos import create_detached_worktree as repos_create_detached_worktree
from ..wikis import list_local_wikis

logger = get_logger("web.job")

RESUME_GIT_TIMEOUT_SECONDS = 60.0
_MAX_REFERENCE_FILES = 4096
_COMMIT_HEX_RE = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")


class JobConflictError(Exception):
    """Raised when a job cannot start due to a conflicting or too many jobs."""


class JobValidationError(Exception):
    """Raised when job parameters are invalid."""


def _resolve_resume_git_runner():
    job_mod = sys.modules.get("code_auditor.web.job")
    return getattr(job_mod, "_run_resume_git_command", _run_resume_git_command)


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
    output = await _resolve_resume_git_runner()(target, *checkout_args)
    logger.info(
        "Restored cancelled audit source to %s.%s",
        checkout_target,
        f" git: {output}" if output else "",
    )
    # Update only submodules that were already initialized.  Initializing every
    # QEMU submodule here can download gigabytes, introduces a network
    # dependency, and changes recursive identity output for the same HEAD.
    submodule_output = await _resolve_resume_git_runner()(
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

async def _stash_resume_leftovers(target: str, run_id: int) -> None:
    """Stash tracked and untracked leftovers before resuming an older run."""
    output = await _resolve_resume_git_runner()(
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
