"""Docker CLI command construction and spec loading for :mod:`code_auditor.sandbox`."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from uuid import uuid4

DOCKER_SPEC_ENV = "CODE_AUDITOR_DOCKER_SPEC"
DOCKER_CWD_ENV = "CODE_AUDITOR_DOCKER_CWD"
_SAFE_TASK_RE = re.compile(r"[^a-zA-Z0-9_.-]+")
_FORWARDED_ENV_PREFIXES = (
    "ANTHROPIC_",
    "CLAUDE_",
    "CODEAUDITOR_",
    "CODE_AUDITOR_",
    "OPENAI_",
)
_FORWARDED_ENV_NAMES = frozenset(
    {
        "ALL_PROXY",
        "HTTPS_PROXY",
        "HTTP_PROXY",
        "NO_PROXY",
        "all_proxy",
        "https_proxy",
        "http_proxy",
        "no_proxy",
    }
)


class DockerSandboxError(RuntimeError):
    """Raised when the selected Docker sandbox cannot be prepared."""


def _load_docker_spec(path: str) -> dict[str, Any]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DockerSandboxError(f"cannot load Docker sandbox spec: {exc}") from exc
    if not isinstance(data, dict) or data.get("schema_version") not in {1, 2}:
        raise DockerSandboxError("unsupported Docker sandbox spec")
    if data["schema_version"] == 2 and (
        not data.get("runtime") or not data.get("image_id") or not data.get("execution_dir")
    ):
        raise DockerSandboxError("sandbox runtime and image must be resolved before launch")
    return data

def _docker_mount(source: str, destination: str, *, readonly: bool = False) -> str:
    if any(char in source + destination for char in (",", "\n", "\r")):
        raise DockerSandboxError("Docker mount path contains unsupported characters")
    value = f"type=bind,src={source},dst={destination}"
    return value + (",readonly" if readonly else "")

def _container_name(spec: dict[str, Any], tool: str) -> str:
    marker = os.environ.get("CODE_AUDITOR_AGENT_RUN_ID", uuid4().hex)
    nonce = uuid4().hex[:6]
    return f"code-auditor-{str(spec['scratch_id'])[:10]}-{marker[:10]}-{tool}-{nonce}"

def docker_cli_command(
    tool: str,
    argv: list[str],
    environ: dict[str, str],
    *,
    spec: dict[str, Any] | None = None,
) -> list[str]:
    """Build the Docker CLI command used by an SDK wrapper."""
    spec_path = environ.get(DOCKER_SPEC_ENV, "")
    cwd = Path(environ.get(DOCKER_CWD_ENV, "")).resolve()
    spec = spec if spec is not None else _load_docker_spec(spec_path)
    scratch = Path(str(spec["scratch_root"])).resolve()
    if Path(os.path.commonpath((str(cwd), str(scratch)))) != scratch:
        raise DockerSandboxError(f"Docker wrapper cwd escapes scratch root: {cwd}")
    command = [
        str(spec["docker_bin"]),
        "run",
        "--rm",
        "--interactive",
        "--init",
        "--name",
        _container_name(spec, tool),
        "--label",
        f"code_auditor.scratch_id={spec['scratch_id']}",
        "--label",
        f"code_auditor.agent_run_id={environ.get('CODE_AUDITOR_AGENT_RUN_ID', '')}",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--pids-limit={int(spec['pids_limit'])}",
        f"--memory={spec['memory']}",
        f"--cpus={spec['cpus']}",
        f"--user={int(spec['uid'])}:{int(spec['gid'])}",
        "--workdir",
        str(cwd),
        "--mount",
        _docker_mount(str(scratch), str(scratch)),
        "--tmpfs",
        "/tmp:rw,nosuid,nodev,size=512m,mode=1777",
        "--network",
        "bridge" if spec.get("network_enabled") else "none",
    ]
    if spec.get("runtime"):
        command.extend(("--runtime", str(spec["runtime"])))
    readonly_mounts = spec.get("readonly_mounts", [])
    if not isinstance(readonly_mounts, list):
        raise DockerSandboxError("Docker sandbox readonly_mounts must be a list")
    for value in readonly_mounts:
        mount_path = Path(str(value)).resolve()
        if not mount_path.exists():
            raise DockerSandboxError(
                f"Docker sandbox read-only mount is missing: {mount_path}"
            )
        command.extend(
            (
                "--mount",
                _docker_mount(str(mount_path), str(mount_path), readonly=True),
            )
        )
    runtime_env = {
        "HOME": str(spec["home"]),
        "USER": "code-auditor",
        # Keep tools installed by a PoC inside the disposable scratch tree and
        # make them immediately invokable.  The host PATH is intentionally not
        # forwarded into the container.
        "GOBIN": str(scratch / "home" / "go" / "bin"),
        "PATH": (
            f"{scratch / 'home' / 'go' / 'bin'}:/usr/local/sbin:/usr/local/bin:"
            "/usr/sbin:/usr/bin:/sbin:/bin"
        ),
        "TMPDIR": str(scratch / "tmp"),
        "CODE_AUDITOR_SCRATCH_ROOT": str(scratch),
        "CODE_AUDITOR_ARTIFACT_DIR": str(scratch / "artifacts"),
        "XDG_CACHE_HOME": str(scratch / "cache" / "xdg"),
        "CARGO_HOME": str(scratch / "cache" / "cargo-home"),
        "CARGO_TARGET_DIR": str(scratch / "cache" / "cargo-target"),
        "GOCACHE": str(scratch / "cache" / "go-build"),
        "GOMODCACHE": str(scratch / "cache" / "go-mod"),
        "PIP_CACHE_DIR": str(scratch / "cache" / "pip"),
        "npm_config_cache": str(scratch / "cache" / "npm"),
        "GRADLE_USER_HOME": str(scratch / "cache" / "gradle"),
        "CCACHE_DIR": str(scratch / "cache" / "ccache"),
        "GIT_OPTIONAL_LOCKS": "0",
    }
    for name, value in runtime_env.items():
        command.extend(("--env", f"{name}={value}"))
    for name in sorted(environ):
        if name in runtime_env or name in {DOCKER_SPEC_ENV, DOCKER_CWD_ENV}:
            continue
        if (
            name not in _FORWARDED_ENV_NAMES
            and not name.startswith(_FORWARDED_ENV_PREFIXES)
        ):
            continue
        command.extend(("--env", name))

    if tool == "claude":
        command.extend(
            (
                "--mount",
                _docker_mount(str(spec["claude_cli"]), "/opt/code-auditor/claude", readonly=True),
                str(spec.get("image_id") or spec["image"]),
                "/opt/code-auditor/claude",
                *argv,
            )
        )
    elif tool == "codex":
        command.extend(
            (
                "--mount",
                _docker_mount(str(spec["codex_vendor"]), "/opt/code-auditor/codex", readonly=True),
                str(spec.get("image_id") or spec["image"]),
                "/opt/code-auditor/codex/bin/codex",
                *argv,
            )
        )
    else:
        raise DockerSandboxError(f"unsupported Docker agent tool: {tool}")
    return command
