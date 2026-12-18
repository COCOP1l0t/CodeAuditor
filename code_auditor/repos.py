"""Git repository acquisition for audit targets.

A git URL (HTTPS or scp-like SSH) is mirrored into a long-term local
checkout under ``~/.code_auditor/repo/`` (default, see
:data:`DEFAULT_REPOS_DIR`). The mirror path preserves host/owner/repo so
same-named repositories from different origins never collide. Existing
checkouts are reused as-is — stage 0 of the audit pipeline already runs
``git pull`` on the target before auditing.
"""
from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import os
import re
import shutil
import subprocess
import threading
import urllib.parse
from datetime import datetime
from pathlib import Path

from .logger import get_logger
from .process_supervisor import ProcessJob
from .process_tree import current_audit_subprocess_env

logger = get_logger("repos")

DEFAULT_REPOS_DIR = os.path.join("~", ".code_auditor", "repo")
DEFAULT_RESULTS_DIR = os.path.join("~", ".code_auditor", "results")
def _env_positive_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


# Full-history clones of large repositories can exceed 30 minutes on slow
# links. Operators can force a shallow clone with
# CODE_AUDITOR_GIT_CLONE_DEPTH=1, or tune the timeout independently.
CLONE_TIMEOUT_SECONDS = _env_positive_int("CODE_AUDITOR_GIT_CLONE_TIMEOUT_SECONDS", 30 * 60)
CONFIGURED_CLONE_DEPTH = _env_positive_int("CODE_AUDITOR_GIT_CLONE_DEPTH", 0)


def _clone_command(url: str, destination: str, depth: int = 0) -> list[str]:
    command = ["git", "clone"]
    if depth:
        command.extend(["--depth", str(depth), "--single-branch"])
    command.extend(["--", url, destination])
    return command


def _clone_attempt_depths() -> tuple[int, ...]:
    if CONFIGURED_CLONE_DEPTH:
        return (CONFIGURED_CLONE_DEPTH,)
    # Preserve full history by default, but recover automatically from a large
    # repository timing out instead of leaving Stage 0 permanently failed.
    return (0, 1)

_SCP_LIKE_RE = re.compile(r"^[\w.-]+@(?P<host>[\w.-]+):(?P<path>.+)$")
_SAFE_SEGMENT_RE = re.compile(r"^[\w.-]+$")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


class RepoError(Exception):
    """Raised when a repository URL cannot be resolved or cloned."""


def validate_remote_repo_url(url: str) -> str:
    """Validate a web-submitted remote Git URL.

    Web jobs accept only HTTPS and Git-over-SSH URLs. Local paths, file URLs,
    helper protocols, credentials in HTTPS URLs, control characters, and
    loopback/private IP literals are rejected before ``git clone`` is invoked.
    """
    if not isinstance(url, str):
        raise RepoError("Git repository URL must be a string.")
    normalized = url.strip()
    if not normalized or len(normalized) > 2048:
        raise RepoError("Git repository URL must be between 1 and 2048 characters.")
    if any(char.isspace() or ord(char) < 32 for char in normalized):
        raise RepoError("Git repository URL cannot contain whitespace or controls.")

    scp_match = _SCP_LIKE_RE.fullmatch(normalized)
    if scp_match and "://" not in normalized:
        username = normalized.split("@", 1)[0]
        if username != "git":
            raise RepoError("SSH Git URLs must use the 'git' user.")
        host = scp_match.group("host")
    else:
        parsed = urllib.parse.urlparse(normalized)
        if parsed.scheme not in {"https", "ssh"}:
            raise RepoError("Git repository URL must use HTTPS or SSH.")
        if parsed.query or parsed.fragment or parsed.params:
            raise RepoError("Git repository URL cannot contain query or fragment data.")
        if parsed.password:
            raise RepoError("Git repository URL cannot contain a password.")
        if parsed.scheme == "https" and parsed.username:
            raise RepoError("HTTPS Git URLs cannot contain embedded credentials.")
        if parsed.scheme == "ssh" and parsed.username != "git":
            raise RepoError("SSH Git URLs must use the 'git' user.")
        host = parsed.hostname or ""
    _validate_remote_host(host)
    # Reuse the path-segment and traversal checks used to derive clone paths.
    repo_local_path(normalized)
    return normalized


def _validate_remote_host(host: str) -> None:
    lowered = host.rstrip(".").lower()
    if not lowered or lowered == "localhost" or lowered.endswith(".local"):
        raise RepoError("Local repository hosts are not allowed from the web UI.")
    try:
        address = ipaddress.ip_address(lowered)
    except ValueError:
        if _HOSTNAME_RE.fullmatch(lowered) is None:
            raise RepoError(f"Invalid repository host: {host!r}") from None
    else:
        if not address.is_global:
            raise RepoError("Private, loopback, and reserved repository IPs are not allowed.")


def list_cloned_repos(repos_dir: str = DEFAULT_REPOS_DIR) -> list[dict[str, str]]:
    """List existing checkouts under the repos dir.

    Returns ``[{"name": <relative path>, "path": <absolute path>}]`` sorted by
    name, e.g. ``github.com/user/repo``.
    """
    base = os.path.realpath(os.path.expanduser(repos_dir))
    repos: list[dict[str, str]] = []
    if not os.path.isdir(base):
        return repos
    for root, dirs, _files in os.walk(base):
        if ".git" in dirs:
            repos.append({
                "name": os.path.relpath(root, base).replace(os.sep, "/"),
                "path": root,
            })
            dirs[:] = []  # do not descend into a checkout
    repos.sort(key=lambda r: r["name"])
    return repos


def repo_local_path(url: str, repos_dir: str = DEFAULT_REPOS_DIR) -> str:
    """Map a git URL to its local mirror path under ``repos_dir``.

    ``https://github.com/user/repo.git`` → ``{repos_dir}/github.com/user/repo``
    ``git@github.com:user/repo.git``     → ``{repos_dir}/github.com/user/repo``
    """
    url = url.strip()
    if not url:
        raise RepoError("Empty git repository URL.")

    local_path = Path(url).expanduser()
    if local_path.is_absolute():
        host = "local"
        resolved = str(local_path.resolve())
        safe_name = re.sub(
            r"[^A-Za-z0-9._-]+", "_", local_path.name
        ).strip("._-") or "repo"
        digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:12]
        path = f"{safe_name}-{digest}"
    else:
        scp_match = _SCP_LIKE_RE.match(url)
        if scp_match and "://" not in url:
            host = scp_match.group("host")
            path = scp_match.group("path")
        else:
            parsed = urllib.parse.urlparse(url if "://" in url else f"https://{url}")
            host = parsed.hostname or "local"
            path = parsed.path

    path = path.removesuffix(".git").strip("/")
    segments = [s for s in path.split("/") if s]
    if not segments:
        raise RepoError(f"Cannot determine repository name from URL: {url}")
    for segment in [host, *segments]:
        if segment in (".", "..") or not _SAFE_SEGMENT_RE.match(segment):
            raise RepoError(f"Unsafe path segment in repository URL: {segment!r}")
    return os.path.join(os.path.expanduser(repos_dir), host, *segments)


def _clone_env() -> dict[str, str]:
    env = current_audit_subprocess_env()
    # Fail fast instead of prompting for credentials on private/missing repos.
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


_REPO_LOCKS: dict[str, asyncio.Lock] = {}
_REPO_LOCKS_GUARD = threading.Lock()


def _repo_lock(destination: str) -> asyncio.Lock:
    """Return a process-wide lock that serializes clones of one destination."""
    with _REPO_LOCKS_GUARD:
        lock = _REPO_LOCKS.get(destination)
        if lock is None:
            lock = asyncio.Lock()
            _REPO_LOCKS[destination] = lock
        return lock


async def ensure_repo(url: str, repos_dir: str = DEFAULT_REPOS_DIR) -> str:
    """Clone ``url`` into the repos dir if needed; return the local path."""
    dest = repo_local_path(url, repos_dir)
    # Serialize concurrent clones of the same destination. Without this, one
    # caller's failed clone can ``rmtree`` a mirror another caller just
    # finished (or is still writing), leaving a successful caller with a
    # deleted path.
    async with _repo_lock(dest):
        return await _ensure_repo_locked(url, dest)


def _prepare_clone_destination(url: str, dest: str) -> bool:
    """Return True if ``dest`` is already a git checkout, else prepare for clone."""
    if os.path.isdir(os.path.join(dest, ".git")):
        logger.info("Using existing repository checkout: %s", dest)
        return True
    if os.path.exists(dest):
        raise RepoError(f"Path exists but is not a git repository: {dest}")
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    logger.info("Cloning %s into %s ...", url, dest)
    return False


def _prepare_clone_attempt(url: str, dest: str, attempt: int, depth: int) -> None:
    if attempt:
        shutil.rmtree(dest, ignore_errors=True)
        logger.warning(
            "Retrying clone of %s with shallow depth=%d after timeout.",
            url,
            depth,
        )


def _finalize_clone_attempt(
    url: str, dest: str, depth: int, returncode: int, output: str
) -> str:
    if returncode != 0:
        shutil.rmtree(dest, ignore_errors=True)
        raise RepoError(f"git clone failed for {url}: {output[-500:]}")
    logger.info(
        "Clone complete: %s%s",
        dest,
        f" (shallow depth={depth})" if depth else "",
    )
    return dest


async def _ensure_repo_locked(url: str, dest: str) -> str:
    if _prepare_clone_destination(url, dest):
        return dest

    depths = _clone_attempt_depths()
    for attempt, depth in enumerate(depths):
        _prepare_clone_attempt(url, dest, attempt, depth)
        process_job = ProcessJob()
        proc = await asyncio.create_subprocess_exec(
            *_clone_command(url, dest, depth),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=_clone_env(),
            start_new_session=os.name != "nt",
            creationflags=(
                getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                if os.name == "nt"
                else 0
            ),
        )
        process_job.assign_pid(proc.pid)
        timed_out = False
        try:
            out, _ = await asyncio.wait_for(
                proc.communicate(), timeout=CLONE_TIMEOUT_SECONDS
            )
        except (TimeoutError, asyncio.CancelledError) as exc:
            process_job.terminate()
            with contextlib.suppress(Exception):
                await proc.wait()
            shutil.rmtree(dest, ignore_errors=True)
            if isinstance(exc, asyncio.CancelledError):
                raise
            timed_out = True
        finally:
            process_job.close()
        if timed_out:
            if depth == 0 and len(depths) > 1:
                continue
            raise RepoError(
                f"git clone timed out for {url} after {CLONE_TIMEOUT_SECONDS} seconds"
            )
        return _finalize_clone_attempt(
            url,
            dest,
            depth,
            proc.returncode or 0,
            (out or b"").decode("utf-8", errors="replace"),
        )
    raise AssertionError("clone attempts exhausted without a result")


def ensure_repo_sync(url: str, repos_dir: str = DEFAULT_REPOS_DIR) -> str:
    """Synchronous variant of :func:`ensure_repo` for the CLI entry point."""
    dest = repo_local_path(url, repos_dir)
    if _prepare_clone_destination(url, dest):
        return dest

    depths = _clone_attempt_depths()
    for attempt, depth in enumerate(depths):
        _prepare_clone_attempt(url, dest, attempt, depth)
        try:
            result = subprocess.run(
                _clone_command(url, dest, depth),
                capture_output=True,
                text=True,
                env=_clone_env(),
                timeout=CLONE_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            shutil.rmtree(dest, ignore_errors=True)
            if depth == 0 and len(depths) > 1:
                continue
            raise RepoError(
                f"git clone timed out for {url} after {CLONE_TIMEOUT_SECONDS} seconds"
            ) from exc
        return _finalize_clone_attempt(
            url, dest, depth, result.returncode, result.stdout + result.stderr
        )
    raise AssertionError("clone attempts exhausted without a result")


# ── Repository identity ──────────────────────────────────────────────────────


def _git(target: str, *args: str, timeout: int = 15) -> str | None:
    """Run a git command in ``target``; return stdout stripped, or None."""
    try:
        result = subprocess.run(
            ["git", "-C", target, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            env=current_audit_subprocess_env(),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def capture_repo_identity(target: str) -> dict:
    """Capture the identity of the audit target repository.

    The identity — repo name, HEAD commit, and submodule commits — uniquely
    pins the code that was audited. Branch, origin URL, and a dirty flag are
    captured as extra context. All git calls are best-effort: for a non-git
    target the fields are empty.
    """
    identity: dict = {
        "repo_name": "",
        "repo_url": "",
        "branch": "",
        "commit": "",
        "dirty": False,
        "submodules": [],
    }
    if not os.path.isdir(target):
        return identity
    top = _git(target, "rev-parse", "--show-toplevel")
    if not top:
        return identity

    identity["commit"] = _git(target, "rev-parse", "HEAD") or ""
    identity["branch"] = _git(target, "rev-parse", "--abbrev-ref", "HEAD") or ""
    identity["repo_url"] = _git(target, "remote", "get-url", "origin") or ""
    identity["dirty"] = bool(_git(target, "status", "--porcelain"))

    # Read gitlinks from the superproject tree instead of the submodule
    # worktrees.  ``git submodule status --recursive`` changes its output when
    # a previously uninitialized submodule is cloned, which made the same HEAD
    # produce a different target key depending on local checkout state.
    submodules = []
    for line in (_git(target, "ls-tree", "-r", "HEAD") or "").splitlines():
        metadata, separator, path = line.partition("\t")
        parts = metadata.split()
        if separator and len(parts) == 3 and parts[:2] == ["160000", "commit"]:
            submodules.append({"path": path, "commit": parts[2]})
    identity["submodules"] = submodules

    url = identity["repo_url"]
    if url:
        # Handles both https://host/owner/repo.git and git@host:owner/repo.git.
        identity["repo_name"] = url.removesuffix(".git").rstrip("/").split("/")[-1].split(":")[-1]
    else:
        identity["repo_name"] = os.path.basename(top)
    return identity


def default_audit_output_dir(target: str, results_dir: str = DEFAULT_RESULTS_DIR) -> str:
    """Default output directory for audits of ``target``.

    Layout: ``{results_dir}/{repo}/audit-output-{commit12}`` — the same
    repo+commit always maps to the same directory, so resume works naturally
    and repeated audits of one commit merge into a single output tree.
    Non-git targets fall back to the current date.
    """
    # Output naming needs only the repository name and HEAD.  Calling
    # ``capture_repo_identity`` here used to add a full dirty-worktree scan and
    # recursive tree walk to the Web start request, even though neither value
    # affects this path.  Keep the request path proportional to the two values
    # it actually consumes.
    top = _git(target, "rev-parse", "--show-toplevel")
    commit = _git(target, "rev-parse", "HEAD") if top else ""
    url = _git(target, "remote", "get-url", "origin") if top else ""
    project = (
        url.removesuffix(".git").rstrip("/").split("/")[-1].split(":")[-1]
        if url
        else os.path.basename(top or os.path.realpath(target))
    )
    # The origin URL is repository-controlled data. A crafted last segment
    # (for example "..") would otherwise place the output directory one level
    # outside the managed results root, where retention and cleanup never see
    # it. Fall back to the checkout directory name for an unsafe segment.
    if project in {"", ".", ".."} or _SAFE_SEGMENT_RE.fullmatch(project) is None:
        project = os.path.basename(top or os.path.realpath(target))
    if project in {"", ".", ".."} or _SAFE_SEGMENT_RE.fullmatch(project) is None:
        project = "project"
    stamp = (
        commit[:12]
        if commit
        else datetime.now().strftime("%Y%m%d")
    )
    return os.path.join(
        os.path.expanduser(results_dir), project, f"audit-output-{stamp}"
    )


async def create_detached_worktree(repo: str, commit: str, destination: str) -> None:
    """Create an isolated checkout without changing the shared repository."""
    if not os.path.isdir(repo):
        raise RuntimeError(f"Source repository not found: {repo}")
    if os.path.exists(destination):
        raise RuntimeError(f"Worktree already exists: {destination}")
    os.makedirs(os.path.dirname(destination), exist_ok=True)
    proc = await asyncio.create_subprocess_exec(
        "git",
        "-C",
        repo,
        "worktree",
        "add",
        "--detach",
        "--",
        destination,
        commit,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=current_audit_subprocess_env(),
    )
    try:
        output, _ = await proc.communicate()
    except asyncio.CancelledError:
        proc.kill()
        await proc.wait()
        shutil.rmtree(destination, ignore_errors=True)
        raise
    if proc.returncode != 0:
        shutil.rmtree(destination, ignore_errors=True)
        tail = (output or b"").decode("utf-8", errors="replace")[-1000:]
        raise RuntimeError(
            f"Cannot create a worktree for commit {commit[:12]}: {tail}"
        )


async def _worktree_head_commit(destination: str) -> str | None:
    """Return the checked-out commit of a real worktree, or None."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "git", "-C", destination, "rev-parse", "--verify", "HEAD",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env=current_audit_subprocess_env(),
        )
        output, _ = await proc.communicate()
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return (output or b"").decode("utf-8", errors="replace").strip() or None


async def ensure_poc_worktree(target: str, output_dir: str) -> str | None:
    """Create (or reuse) an isolated worktree for the Stage 5/6 PoC agents.

    PoC agents build and patch the audited project; running them inside a
    detached worktree keeps the shared repository mirror clean so later
    resume checks do not fail on a dirty checkout. Returns the worktree
    path, or None when the target is not a git repository (agents then work
    in the source tree directly).
    """
    commit = await _worktree_head_commit(target) or ""
    if not commit:
        return None
    destination = os.path.join(output_dir, ".poc-worktree")
    if os.path.islink(destination):
        # A symlinked path could point outside the managed output tree, where
        # local-worktree PoC agents run with bypassPermissions.
        logger.warning(
            "Ignoring symlinked PoC worktree path: %s", destination
        )
        return None
    if os.path.isdir(destination):
        # Reuse only a real git worktree already at the audited commit; a stale
        # or empty directory would make the PoC agents test another revision or
        # fail confusingly.
        if await _worktree_head_commit(destination) == commit:
            return destination
        logger.warning(
            "Existing PoC worktree at %s is not at commit %s; not reusing it.",
            destination,
            commit[:12],
        )
        return None
    try:
        await create_detached_worktree(target, commit, destination)
    except Exception as exc:
        logger.warning(
            "PoC worktree unavailable (%s); PoC agents will work in the source tree.",
            exc,
        )
        return None
    logger.info("PoC worktree created at %s (commit %s).", destination, commit[:12])
    return destination


async def cleanup_poc_worktree(target: str, output_dir: str, worktree: str | None) -> bool:
    """Remove the disposable Stage 5/6 worktree after a successful audit.

    Retained Stage 5/6 evidence is independent of this checkout. Keeping the
    full worktree leaves dependency installs and build caches in the result
    directory, often many gigabytes per audit.
    """
    if not worktree or os.path.islink(worktree):
        return False
    from .utils import path_is_within

    candidate = os.path.realpath(worktree)
    if os.path.basename(candidate) != ".poc-worktree":
        return False
    if not path_is_within(candidate, output_dir):
        return False
    if not os.path.isdir(candidate):
        return False
    try:
        proc = await asyncio.create_subprocess_exec(
            "git",
            "-C",
            target,
            "worktree",
            "remove",
            "--force",
            "--",
            candidate,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=current_audit_subprocess_env(),
        )
        output, _ = await proc.communicate()
    except OSError as exc:
        logger.warning("Could not invoke git to remove PoC worktree %s: %s", candidate, exc)
        output = b""
        proc = None
    if proc is None or proc.returncode != 0:
        if output:
            logger.warning(
                "git worktree remove failed for %s: %s",
                candidate,
                output.decode("utf-8", errors="replace")[-500:],
            )
        shutil.rmtree(candidate, ignore_errors=True)
    with contextlib.suppress(OSError):
        prune = await asyncio.create_subprocess_exec(
            "git",
            "-C",
            target,
            "worktree",
            "prune",
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            env=current_audit_subprocess_env(),
        )
        await prune.wait()
    removed = not os.path.exists(candidate)
    if removed:
        logger.info("Removed disposable PoC worktree %s.", candidate)
    return removed
