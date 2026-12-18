"""Validation and atomic export for bounded PoC retention manifests."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any
from collections.abc import Iterable
from uuid import uuid4

from .config import DEFAULT_RETAIN_MAX_FILE_BYTES, DEFAULT_RETAIN_MAX_TOTAL_BYTES
from .secure_fs import (
    SecureFSError,
    harden_private_file,
    private_file_is_secure,
    require_regular_file,
    write_private_bytes_atomic,
)

RETAIN_MANIFEST_FILENAME = "retain-manifest.json"
RETAIN_MANIFEST_SCHEMA_VERSION = 2
SUPPORTED_RETAIN_MANIFEST_VERSIONS = frozenset({1, 2})
MAX_RETAIN_MANIFEST_BYTES = 256 * 1024
MAX_RETAIN_FILES = 256
DISPOSABLE_DIRECTORY_NAMES = frozenset(
    {
        ".cache",
        ".dart_tool",
        ".gradle",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        "__pycache__",
        "build",
        "cache",
        "deps",
        "node_modules",
        "qemu-bundle",
        "sandbox",
        "target",
        "toolchain",
        "venv",
    }
)
_PORTABLE_TEXT_ROLES = frozenset({"entrypoint", "script"})
_SCAN_IF_TEXT_ROLES = frozenset({"support"})
_FORBIDDEN_PORTABLE_MARKERS = (
    b"/tmp/code-auditor/",
    b"/.code_auditor/repo/",
    b"/.code_auditor/results/",
    b"/.poc-worktree/",
    b".poc-worktree/",
    b"qemu-worktree",
    b"repro-worktree",
    b"/toolchain/",
)
ALLOWED_RETAIN_ROLES = frozenset(
    {
        "entrypoint",
        "script",
        "support",
        "report",
        "evidence",
        "input",
        "disclosure",
    }
)


class RetentionError(ValueError):
    """Raised when retained artifacts do not satisfy the export contract."""


def secure_generated_manifest_mode(
    artifact_dir: str | os.PathLike[str],
) -> bool:
    """Make an isolated agent's regular manifest owner-only before validation.

    The sandbox root is already owner-only, but agents commonly create text
    files with the process umask (0644).  Tightening a single, known manifest
    is deterministic output finalization; unsafe links and multiply-linked
    files are left untouched so the normal validator still rejects them.
    """
    path = Path(artifact_dir) / RETAIN_MANIFEST_FILENAME
    try:
        require_regular_file(path)
        harden_private_file(path)
        return True
    except (OSError, SecureFSError):
        return False


@dataclass(frozen=True)
class RetainedFile:
    path: str
    role: str
    size: int
    sha256: str = ""


@dataclass(frozen=True)
class RetainManifest:
    entrypoint: str
    files: tuple[RetainedFile, ...]
    total_bytes: int
    schema_version: int = 1
    platform: str = "linux"
    interpreter: str = "sh"
    argv: tuple[str, ...] = ()


def allocated_tree_bytes(root: Path) -> int:
    """Count allocated bytes for regular files without following links."""
    if not root.exists() or root.is_symlink():
        return 0
    total = 0
    seen: set[tuple[int, int]] = set()
    for current, dirs, files in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        dirs[:] = [
            name
            for name in sorted(dirs)
            if not (current_path / name).is_symlink()
        ]
        for name in sorted(files):
            path = current_path / name
            try:
                file_stat = path.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(file_stat.st_mode):
                continue
            inode = (file_stat.st_dev, file_stat.st_ino)
            if inode in seen:
                continue
            seen.add(inode)
            st_blocks = getattr(file_stat, "st_blocks", None)
            total += int(st_blocks) * 512 if st_blocks is not None else int(file_stat.st_size)
    return total


def find_audit_output_dirs(results_root: Path) -> list[Path]:
    """Find managed two-level ``audit-output-*`` directories safely."""
    outputs: list[Path] = []
    for project in sorted(results_root.iterdir(), key=lambda path: path.name):
        if (
            not project.is_dir()
            or project.is_symlink()
            or project.name == "_merged-leftovers"
        ):
            continue
        outputs.extend(
            candidate.resolve()
            for candidate in sorted(project.iterdir(), key=lambda path: path.name)
            if candidate.name.startswith("audit-output-")
            and candidate.is_dir()
            and not candidate.is_symlink()
        )
    return outputs


def _safe_relative_path(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise RetentionError("retained file paths must be non-empty strings")
    if "\\" in value or "\x00" in value:
        raise RetentionError(f"unsupported retained file path: {value!r}")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise RetentionError(f"retained file path must be normalized and relative: {value!r}")
    normalized = path.as_posix()
    if normalized != value:
        raise RetentionError(f"retained file path must be normalized: {value!r}")
    return normalized


def _read_manifest_data(artifact_dir: Path) -> dict[str, Any]:
    manifest_path = artifact_dir / RETAIN_MANIFEST_FILENAME
    try:
        stat_result = require_regular_file(manifest_path)
    except FileNotFoundError as exc:
        raise RetentionError(f"missing {RETAIN_MANIFEST_FILENAME}") from exc
    except SecureFSError as exc:
        raise RetentionError(f"{RETAIN_MANIFEST_FILENAME} is unsafe: {exc}") from exc
    if not private_file_is_secure(manifest_path):
        raise RetentionError(
            f"{RETAIN_MANIFEST_FILENAME} must be private to the current user"
        )
    if stat_result.st_size > MAX_RETAIN_MANIFEST_BYTES:
        raise RetentionError(
            f"{RETAIN_MANIFEST_FILENAME} exceeds {MAX_RETAIN_MANIFEST_BYTES} bytes"
        )
    try:
        value = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RetentionError(f"cannot read {RETAIN_MANIFEST_FILENAME}: {exc}") from exc
    if not isinstance(value, dict):
        raise RetentionError(f"{RETAIN_MANIFEST_FILENAME} must contain a JSON object")
    return value


def _regular_file_stat(root: Path, relative_path: str) -> os.stat_result:
    current = root
    parts = PurePosixPath(relative_path).parts
    for part in parts[:-1]:
        current = current / part
        try:
            current_stat = current.lstat()
        except FileNotFoundError as exc:
            raise RetentionError(f"retained file is missing: {relative_path}") from exc
        if not stat.S_ISDIR(current_stat.st_mode) or stat.S_ISLNK(current_stat.st_mode):
            raise RetentionError(
                f"retained file has a non-directory or symlink parent: {relative_path}"
            )

    path = root.joinpath(*parts)
    try:
        file_stat = path.lstat()
    except FileNotFoundError as exc:
        raise RetentionError(f"retained file is missing: {relative_path}") from exc
    if not stat.S_ISREG(file_stat.st_mode) or stat.S_ISLNK(file_stat.st_mode):
        raise RetentionError(f"retained path is not a regular file: {relative_path}")
    if file_stat.st_nlink != 1:
        raise RetentionError(f"retained path must not be hard-linked: {relative_path}")
    return file_stat


_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


def _validate_portable_text_bytes(
    content: bytes, relative_path: str, role: str
) -> None:
    if role not in _PORTABLE_TEXT_ROLES and role not in _SCAN_IF_TEXT_ROLES:
        return
    if b"\0" in content:
        if role in _PORTABLE_TEXT_ROLES:
            raise RetentionError(f"retained {role} must be a text file: {relative_path}")
        # Binary support payloads are legitimate reproduction inputs. They are
        # still bounded by the manifest size and SHA-256 checks, but path-marker
        # scanning is only meaningful for text.
        return
    try:
        content.decode("utf-8")
    except UnicodeDecodeError as exc:
        if role in _PORTABLE_TEXT_ROLES:
            raise RetentionError(
                f"retained {role} must use UTF-8 encoding: {relative_path}"
            ) from exc
        return
    for marker in _FORBIDDEN_PORTABLE_MARKERS:
        if marker in content:
            raise RetentionError(
                f"retained {role} references disposable CodeAuditor state "
                f"({marker.decode(errors='replace')}): {relative_path}"
            )


def _hash_retained_file(
    root: Path,
    relative_path: str,
    *,
    role: str = "",
    capture_prefix: bool = False,
    max_file_bytes: int | None = None,
) -> tuple[str, int, bytes]:
    """Stream-hash one regular retained file without following symlinks.

    When ``role`` requires text inspection, validates UTF-8 and forbidden path
    markers from the same single read instead of reading the file multiple times.
    """
    path = root.joinpath(*PurePosixPath(relative_path).parts)
    needs_text_check = role in _PORTABLE_TEXT_ROLES or role in _SCAN_IF_TEXT_ROLES
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    if os.name != "nt":
        flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RetentionError(f"cannot read retained file {relative_path}: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RetentionError(f"retained path must be a regular file: {relative_path}")
        if info.st_nlink != 1:
            raise RetentionError(f"retained file must not be hard-linked: {relative_path}")
        if max_file_bytes is not None and info.st_size > max_file_bytes:
            raise RetentionError(
                f"retained file exceeds {max_file_bytes} bytes: {relative_path}"
            )
    except BaseException:
        os.close(fd)
        raise
    try:
        with os.fdopen(fd, "rb") as stream:
            if needs_text_check:
                if max_file_bytes is not None:
                    content = stream.read(max_file_bytes + 1)
                    if len(content) > max_file_bytes:
                        raise RetentionError(
                            f"retained file exceeds {max_file_bytes} bytes: {relative_path}"
                        )
                else:
                    content = stream.read()
                _validate_portable_text_bytes(content, relative_path, role)
                prefix = content[:256] if capture_prefix else b""
                return hashlib.sha256(content).hexdigest(), len(content), prefix
            hasher = hashlib.sha256()
            size = 0
            prefix = b""
            while chunk := stream.read(65536):
                size += len(chunk)
                if max_file_bytes is not None and size > max_file_bytes:
                    raise RetentionError(
                        f"retained file exceeds {max_file_bytes} bytes: {relative_path}"
                    )
                if capture_prefix and len(prefix) < 256:
                    prefix += chunk[: 256 - len(prefix)]
                hasher.update(chunk)
            return hasher.hexdigest(), size, prefix
    except OSError as exc:
        raise RetentionError(f"cannot read retained file {relative_path}: {exc}") from exc


def write_retain_manifest_v2(
    artifact_dir: str | os.PathLike[str],
    *,
    entrypoint: str,
    platform: str,
    interpreter: str,
    files: Iterable[tuple[str, str]],
    argv: Iterable[str] = (),
) -> RetainManifest:
    """Build, validate, and atomically write a canonical private v2 manifest."""
    root = Path(artifact_dir)
    if not root.is_dir() or root.is_symlink():
        raise RetentionError(f"artifact directory is missing or unsafe: {root}")
    entries: list[dict[str, Any]] = []
    seen_casefolded: set[str] = set()
    for raw_path, role in files:
        relative_path = _safe_relative_path(raw_path)
        folded = relative_path.casefold()
        if folded in seen_casefolded:
            raise RetentionError(f"case-insensitive retained path collision: {relative_path}")
        seen_casefolded.add(folded)
        _regular_file_stat(root, relative_path)
        digest, size, _ = _hash_retained_file(root, relative_path)
        entries.append(
            {
                "path": relative_path,
                "role": role,
                "size": size,
                "sha256": digest,
            }
        )
    data = {
        "schema_version": 2,
        "entrypoint": {
            "path": entrypoint,
            "platform": platform,
            "interpreter": interpreter,
            "argv": list(argv),
        },
        "files": entries,
    }
    manifest = validate_retain_manifest_data(root, data)
    payload = (json.dumps(data, sort_keys=True, indent=2) + "\n").encode("utf-8")
    write_private_bytes_atomic(root / RETAIN_MANIFEST_FILENAME, payload)
    return manifest


def load_retain_manifest(
    artifact_dir: str | os.PathLike[str],
    *,
    required_paths: Iterable[str] = (),
    max_file_bytes: int = DEFAULT_RETAIN_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_RETAIN_MAX_TOTAL_BYTES,
) -> RetainManifest:
    """Load and validate one bounded manifest without following symlinks."""
    root = Path(artifact_dir)
    if not root.is_dir() or root.is_symlink():
        raise RetentionError(f"artifact directory is missing or unsafe: {root}")

    data = _read_manifest_data(root)
    return validate_retain_manifest_data(
        root,
        data,
        required_paths=required_paths,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )


def _parse_manifest_entrypoint(
    data: dict[str, Any], schema_version: int
) -> tuple[str, str, str, tuple[str, ...]]:
    if schema_version == 1:
        entrypoint = _safe_relative_path(data.get("entrypoint"))
        platform = "linux"
        interpreter = "sh"
        argv: tuple[str, ...] = ()
    else:
        entrypoint_data = data.get("entrypoint")
        if not isinstance(entrypoint_data, dict):
            raise RetentionError("schema v2 entrypoint must be an object")
        entrypoint = _safe_relative_path(entrypoint_data.get("path"))
        raw_platform = entrypoint_data.get("platform")
        raw_interpreter = entrypoint_data.get("interpreter")
        raw_argv = entrypoint_data.get("argv", [])
        allowed = {
            ("linux", "sh"),
            ("linux", "bash"),
            ("windows", "powershell"),
        }
        if (
            not isinstance(raw_platform, str)
            or not isinstance(raw_interpreter, str)
            or (raw_platform, raw_interpreter) not in allowed
        ):
            raise RetentionError("unsupported entrypoint platform/interpreter")
        platform = raw_platform
        interpreter = raw_interpreter
        if (
            not isinstance(raw_argv, list)
            or len(raw_argv) > 32
            or any(
                not isinstance(arg, str) or "\x00" in arg or len(arg) > 1024
                for arg in raw_argv
            )
        ):
            raise RetentionError("entrypoint argv must be a bounded string array")
        argv = tuple(raw_argv)
    expected_entrypoint = "reproduce.ps1" if platform == "windows" else "reproduce.sh"
    if entrypoint != expected_entrypoint:
        raise RetentionError(f"entrypoint must be {expected_entrypoint}")
    return entrypoint, platform, interpreter, argv


def _validate_manifest_entry(
    root: Path,
    entry: Any,
    index: int,
    *,
    schema_version: int,
    entrypoint: str,
    max_file_bytes: int,
    seen: set[str],
    seen_casefolded: set[str],
) -> tuple[RetainedFile, os.stat_result, bytes]:
    if not isinstance(entry, dict):
        raise RetentionError(f"files[{index}] must be an object")
    relative_path = _safe_relative_path(entry.get("path"))
    role = entry.get("role")
    if role not in ALLOWED_RETAIN_ROLES:
        raise RetentionError(
            f"files[{index}].role must be one of: "
            + ", ".join(sorted(ALLOWED_RETAIN_ROLES))
        )
    if relative_path == RETAIN_MANIFEST_FILENAME:
        raise RetentionError(
            f"{RETAIN_MANIFEST_FILENAME} is retained automatically and must not be listed"
        )
    if relative_path in seen:
        raise RetentionError(f"duplicate retained file path: {relative_path}")
    folded = relative_path.casefold()
    if folded in seen_casefolded:
        raise RetentionError(f"case-insensitive retained path collision: {relative_path}")
    seen.add(relative_path)
    seen_casefolded.add(folded)

    file_stat = _regular_file_stat(root, relative_path)
    if file_stat.st_size > max_file_bytes:
        raise RetentionError(
            f"retained file exceeds {max_file_bytes} bytes: {relative_path}"
        )
    digest, actual_size, prefix = _hash_retained_file(
        root,
        relative_path,
        role=str(role),
        capture_prefix=(relative_path == entrypoint),
        max_file_bytes=max_file_bytes,
    )
    if actual_size != file_stat.st_size:
        raise RetentionError(f"retained file changed during validation: {relative_path}")
    if schema_version == 2:
        declared_size = entry.get("size")
        declared_digest = entry.get("sha256")
        if (
            not isinstance(declared_size, int)
            or isinstance(declared_size, bool)
            or declared_size != actual_size
        ):
            raise RetentionError(f"retained file size mismatch: {relative_path}")
        if (
            not isinstance(declared_digest, str)
            or not _SHA256_HEX_RE.fullmatch(declared_digest)
            or declared_digest != digest
        ):
            raise RetentionError(f"retained file SHA-256 mismatch: {relative_path}")
    return (
        RetainedFile(
            path=relative_path,
            role=str(role),
            size=file_stat.st_size,
            sha256=digest,
        ),
        file_stat,
        prefix,
    )


def validate_retain_manifest_data(
    artifact_dir: str | os.PathLike[str],
    data: dict[str, Any],
    *,
    required_paths: Iterable[str] = (),
    max_file_bytes: int = DEFAULT_RETAIN_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_RETAIN_MAX_TOTAL_BYTES,
) -> RetainManifest:
    """Validate proposed manifest data before it is committed to disk."""
    root = Path(artifact_dir)
    if not root.is_dir() or root.is_symlink():
        raise RetentionError(f"artifact directory is missing or unsafe: {root}")
    if not isinstance(data, dict):
        raise RetentionError(f"{RETAIN_MANIFEST_FILENAME} must contain a JSON object")
    schema_version = data.get("schema_version")
    if (
        not isinstance(schema_version, int)
        or isinstance(schema_version, bool)
        or schema_version not in SUPPORTED_RETAIN_MANIFEST_VERSIONS
    ):
        raise RetentionError(
            "schema_version must be one of: "
            + ", ".join(str(v) for v in sorted(SUPPORTED_RETAIN_MANIFEST_VERSIONS))
        )
    entrypoint, platform, interpreter, argv = _parse_manifest_entrypoint(
        data, schema_version
    )

    entries = data.get("files")
    if not isinstance(entries, list) or not entries:
        raise RetentionError("files must be a non-empty array")
    if len(entries) > MAX_RETAIN_FILES:
        raise RetentionError(f"files must contain at most {MAX_RETAIN_FILES} entries")

    retained: list[RetainedFile] = []
    seen: set[str] = set()
    seen_casefolded: set[str] = set()
    total_bytes = 0
    entrypoint_role = ""
    entrypoint_stat: os.stat_result | None = None
    entrypoint_prefix = b""
    for index, entry in enumerate(entries):
        item, file_stat, prefix = _validate_manifest_entry(
            root,
            entry,
            index,
            schema_version=schema_version,
            entrypoint=entrypoint,
            max_file_bytes=max_file_bytes,
            seen=seen,
            seen_casefolded=seen_casefolded,
        )
        total_bytes += item.size
        if total_bytes > max_total_bytes:
            raise RetentionError(
                f"retained files exceed the {max_total_bytes}-byte total limit"
            )
        if item.path == entrypoint:
            entrypoint_role = item.role
            entrypoint_stat = file_stat
            entrypoint_prefix = prefix
        retained.append(item)

    if entrypoint not in seen or entrypoint_role != "entrypoint" or entrypoint_stat is None:
        raise RetentionError(
            f"{entrypoint} must be listed exactly once with role entrypoint"
        )
    if platform == "linux":
        if not entrypoint_prefix.startswith(b"#!"):
            raise RetentionError(f"{entrypoint} must start with a shebang")
        if os.name != "nt" and not entrypoint_stat.st_mode & stat.S_IXUSR:
            raise RetentionError(f"{entrypoint} must be executable by its owner")

    required = {_safe_relative_path(path) for path in required_paths}
    missing = sorted(required - seen)
    if missing:
        raise RetentionError(
            "manifest does not retain required file(s): " + ", ".join(missing)
        )
    return RetainManifest(
        entrypoint=entrypoint,
        files=tuple(retained),
        total_bytes=total_bytes,
        schema_version=int(schema_version),
        platform=str(platform),
        interpreter=str(interpreter),
        argv=argv,
    )


def _copy_regular_file(source: Path, destination: Path) -> None:
    source_fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        source_stat = os.fstat(source_fd)
        if not stat.S_ISREG(source_stat.st_mode):
            raise RetentionError(f"retained source changed type during export: {source}")
        if source_stat.st_nlink != 1:
            raise RetentionError(f"retained source became hard-linked during export: {source}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination_fd = os.open(
            destination,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            stat.S_IMODE(source_stat.st_mode),
        )
        try:
            with (
                os.fdopen(source_fd, "rb", closefd=False) as source_stream,
                os.fdopen(destination_fd, "wb", closefd=False) as destination_stream,
            ):
                shutil.copyfileobj(source_stream, destination_stream, length=1024 * 1024)
                destination_stream.flush()
                os.fsync(destination_fd)
            if hasattr(os, "fchmod"):
                os.fchmod(destination_fd, stat.S_IMODE(source_stat.st_mode))
        finally:
            os.close(destination_fd)
        if not hasattr(os, "fchmod"):
            os.chmod(destination, stat.S_IMODE(source_stat.st_mode))
    finally:
        os.close(source_fd)


def _ensure_safe_destination_parent(destination: Path) -> None:
    """Create destination parents without traversing a pre-existing symlink."""
    parts = destination.parent.parts
    if not parts:
        return
    current = Path(parts[0])
    for part in parts[1:]:
        current /= part
        try:
            current_stat = current.lstat()
        except FileNotFoundError:
            current.mkdir(mode=0o755)
            current_stat = current.lstat()
        if not stat.S_ISDIR(current_stat.st_mode) or stat.S_ISLNK(
            current_stat.st_mode
        ):
            raise RetentionError(
                f"destination parent must be a real directory: {current}"
            )


def export_retained_artifacts(
    artifact_dir: str | os.PathLike[str],
    destination_dir: str | os.PathLike[str],
    *,
    required_paths: Iterable[str] = (),
    max_file_bytes: int = DEFAULT_RETAIN_MAX_FILE_BYTES,
    max_total_bytes: int = DEFAULT_RETAIN_MAX_TOTAL_BYTES,
) -> RetainManifest:
    """Atomically replace a persistent artifact directory with retained files."""
    source = Path(artifact_dir)
    destination = Path(os.path.abspath(os.fspath(destination_dir)))
    manifest = load_retain_manifest(
        source,
        required_paths=required_paths,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
    )
    _ensure_safe_destination_parent(destination)
    try:
        destination_stat = destination.lstat()
    except FileNotFoundError:
        destination_stat = None
    if destination_stat is not None and (
        not stat.S_ISDIR(destination_stat.st_mode)
        or stat.S_ISLNK(destination_stat.st_mode)
    ):
        raise RetentionError(
            f"destination must be a real directory when it exists: {destination}"
        )

    staging = destination.parent / f".{destination.name}.retain-{uuid4().hex}"
    backup = destination.parent / f".{destination.name}.previous-{uuid4().hex}"
    staging.mkdir(mode=0o700)
    moved_previous = False
    try:
        for retained in manifest.files:
            _copy_regular_file(source / retained.path, staging / retained.path)
        _copy_regular_file(
            source / RETAIN_MANIFEST_FILENAME,
            staging / RETAIN_MANIFEST_FILENAME,
        )
        staged_manifest = staging / RETAIN_MANIFEST_FILENAME
        harden_private_file(staged_manifest)
        if os.path.lexists(destination):
            os.replace(destination, backup)
            moved_previous = True
        try:
            os.replace(staging, destination)
        except BaseException:
            if moved_previous and not os.path.lexists(destination):
                os.replace(backup, destination)
                moved_previous = False
            raise
        if moved_previous:
            moved_previous = False
            shutil.rmtree(backup, ignore_errors=True)
        harden_private_file(destination / RETAIN_MANIFEST_FILENAME)
    finally:
        if os.path.lexists(staging):
            shutil.rmtree(staging, ignore_errors=True)
        if moved_previous and os.path.lexists(backup) and not os.path.lexists(destination):
            with contextlib.suppress(OSError):
                os.replace(backup, destination)
        elif os.path.lexists(backup):
            shutil.rmtree(backup, ignore_errors=True)
    return manifest
