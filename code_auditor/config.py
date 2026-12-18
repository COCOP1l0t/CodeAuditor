from __future__ import annotations

import json
import os
import tomllib
from dataclasses import dataclass, field
from typing import Any, Literal
from collections.abc import Callable

AgentBackend = Literal["claude", "codex"]
ProviderMode = Literal["local", "custom"]
SandboxMode = Literal["docker-networked", "docker-isolated", "local-worktree"]
SandboxRuntime = Literal["docker-default", "runc", "runsc"]
DEFAULT_SANDBOX_RUNTIME: SandboxRuntime = "docker-default"
SANDBOX_RUNTIMES = ("docker-default", "runc", "runsc")
SANDBOX_MODES: tuple[str, ...] = (
    "docker-networked",
    "docker-isolated",
    "local-worktree",
)

DEFAULT_BACKEND: AgentBackend = "claude"
DEFAULT_CLAUDE_MODEL = "claude-sonnet-4-6"
DEFAULT_CLAUDE_POC_MODEL = "claude-opus-4-6"
DEFAULT_CODEX_MODEL = "gpt-5.4"
DEFAULT_CODEX_POC_MODEL = "gpt-5.5"
DEFAULT_AGENT_TIMEOUT_SECONDS = 20 * 60
DEFAULT_SANDBOX_MODE: SandboxMode = "docker-networked"
DEFAULT_SANDBOX_IMAGE = "code-auditor-sandbox:latest"
DEFAULT_SANDBOX_ROOT = "/tmp/code-auditor"
DEFAULT_SANDBOX_MIN_FREE_BYTES = 8 * 1024 * 1024 * 1024
DEFAULT_RETAIN_MAX_FILE_BYTES = 64 * 1024 * 1024
DEFAULT_RETAIN_MAX_TOTAL_BYTES = 256 * 1024 * 1024


def sandbox_mode_flags(mode: SandboxMode) -> tuple[bool, bool]:
    """Map a Web-facing sandbox mode to the two runtime switches."""
    return mode != "local-worktree", mode == "docker-networked"


def sandbox_mode_from_flags(enabled: bool, network_enabled: bool) -> SandboxMode:
    """Return the Web-facing mode represented by the runtime switches."""
    if not enabled:
        return "local-worktree"
    return "docker-networked" if network_enabled else "docker-isolated"


# Default target analysis-unit count: -1 means "no ceiling — explore as many
# analysis units as genuinely warrant deep analysis".
UNLIMITED_AU_COUNT = -1

DEFAULT_THREAT_MODEL = (
    "Network attacker with full control over protocol messages. "
    "The attacker can send arbitrary bytes, malformed messages, "
    "and exploit any parsing or handling vulnerability."
)


@dataclass
class AuditConfig:
    target: str
    output_dir: str
    wiki_path: str | None = None
    max_parallel: int = 1
    threat_model: str = DEFAULT_THREAT_MODEL
    scope: str = ""
    resume: bool = True
    update_repo: bool = True
    log_level: str = "INFO"
    backend: AgentBackend = DEFAULT_BACKEND
    model: str | None = None
    provider_mode: ProviderMode = "local"
    provider_base_url: str | None = None
    provider_api_key: str | None = field(default=None, repr=False)
    # Derived configs (for example, a Stage 5/6 Docker scratch) keep their own
    # filesystem paths but resolve backend/provider settings from the owning
    # Web job. ``run_agent`` snapshots these fields at invocation time so a
    # settings change affects the next call without mutating an in-flight one.
    agent_settings_source: AuditConfig | None = field(default=None, repr=False)
    target_au_count: int = UNLIMITED_AU_COUNT
    # Stage 5 defaults to Critical/High findings only. Explicitly enabling
    # full analysis reproduces every evaluated severity.
    full_analysis: bool = field(
        default_factory=lambda: os.environ.get(
            "CODE_AUDITOR_FULL_ANALYSIS", ""
        ).strip().lower()
        in {"1", "true", "yes", "on"}
    )
    agent_timeout_seconds: int | None = DEFAULT_AGENT_TIMEOUT_SECONDS
    known_disclosures: tuple[dict[str, Any], ...] = field(
        default_factory=tuple, repr=False
    )
    # Runtime-only collector for per-task agent failures (stage3-6). Entries
    # are summarized into the run record's error field at the end of the audit.
    task_errors: list[str] = field(default_factory=list, repr=False)
    # Isolated worktree for Stage 5/6 PoC agents; set up by the orchestrator.
    poc_worktree: str | None = None
    # Optional immutable source revision for Stage 5/6 recovery work.  Normal
    # audits leave this unset and reproduce against the target's current HEAD;
    # evidence backfills set it so an old finding is never tested against a
    # newer, unrelated checkout.
    poc_source_commit: str | None = None
    # Optional retained Disclosure/PoC directory supplied to a standalone
    # latest-source reproduction.  Stage 5 treats it as read-only context: the
    # new result is always written to this run's own output directory.
    reproduction_reference_dir: str | None = None
    # Stage 5/6 use a disposable Docker workspace by default; Web settings may
    # instead select a detached host worktree. The only writable Docker bind
    # mount is a per-task directory below sandbox_root.
    sandbox_enabled: bool = True
    sandbox_runtime: SandboxRuntime = DEFAULT_SANDBOX_RUNTIME
    # Host-owned identity for per-launch records, including resumed runs.
    sandbox_run_id: int | None = None
    sandbox_job_key: str | None = None
    sandbox_root: str = field(
        default_factory=lambda: os.environ.get(
            "CODE_AUDITOR_SANDBOX_ROOT", DEFAULT_SANDBOX_ROOT
        )
    )
    sandbox_image: str = field(
        default_factory=lambda: os.environ.get(
            "CODE_AUDITOR_SANDBOX_IMAGE", DEFAULT_SANDBOX_IMAGE
        )
    )
    sandbox_docker_bin: str = field(
        default_factory=lambda: os.environ.get("CODE_AUDITOR_DOCKER_BIN", "docker")
    )
    sandbox_network_enabled: bool = True
    sandbox_memory: str = "16g"
    sandbox_cpus: str = "8"
    sandbox_pids_limit: int = 2048
    sandbox_min_free_bytes: int = DEFAULT_SANDBOX_MIN_FREE_BYTES
    retain_max_file_bytes: int = DEFAULT_RETAIN_MAX_FILE_BYTES
    retain_max_total_bytes: int = DEFAULT_RETAIN_MAX_TOTAL_BYTES
    # Agent backends and model ids actually used by invocations, in first-use
    # order. Repeated switches/calls do not add duplicates.
    backends_used: list[str] = field(default_factory=list, repr=False)
    models_used: list[str] = field(default_factory=list, repr=False)
    # Web jobs attach a runtime-only observer so History can publish and
    # persist a newly used backend/model as soon as the invocation starts. It
    # may return an awaitable so the Web job can persist the SQLite update off
    # the event loop.
    agent_history_changed: Callable[[], Any] | None = field(default=None, repr=False)
    # Runtime-only observer for incremental usage persistence. Web jobs use it
    # so a worker crash or resume does not discard token/cost accounting.
    usage_stats_changed: Callable[[], Any] | None = field(default=None, repr=False)
    # Runtime-only accumulator of token/cost usage across agent invocations.
    # Keys: agent_calls, input_tokens, output_tokens,
    # cache_creation_input_tokens, cache_read_input_tokens, cost_usd.
    usage_stats: dict[str, float] = field(default_factory=dict, repr=False)

    # ATIF v1.7 trajectory capture. One trajectory document is written per
    # agent invocation (next to its logical agent log), and a run-level
    # document references them. Disabling this writes nothing. Operators can
    # turn capture off without editing code via CODE_AUDITOR_TRAJECTORY=0.
    trajectory_enabled: bool = field(
        default_factory=lambda: os.environ.get(
            "CODE_AUDITOR_TRAJECTORY", ""
        ).strip().lower()
        not in {"0", "false", "no", "off"}
    )
    trajectory_dirname: str = "trajectories"
    # Inline budget for one tool result; larger payloads are truncated and the
    # full text is spilled to the trajectory's ``blobs/`` directory.
    trajectory_max_result_bytes: int = 64 * 1024
    # Total inline observation budget for one invocation; beyond it, results are
    # spilled to blobs and only a short snippet stays in memory/JSON.
    trajectory_max_total_inline_bytes: int = 8 * 1024 * 1024
    # Strip credential-shaped substrings before anything reaches a trajectory.
    trajectory_redact: bool = True
    # Runtime-only: absolute trajectory directory for this run, and the
    # run-level recorder every invocation registers its child document with.
    trajectory_root_dir: str | None = field(default=None, repr=False)
    trajectory_root: Any = field(default=None, repr=False)
    # Runtime-only planner journal sink (the Web history store) and its run id.
    # CLI runs leave both unset; planner bookkeeping is then best-effort logs.
    planner_store: Any = field(default=None, repr=False)
    audit_run_id: int | None = field(default=None, repr=False)
    # Runtime-only counter for the orchestrator's final Stage 6 progress row.
    stage6_candidate_total: int = field(default=0, repr=False)
    # Set when the caller pre-populates ``usage_stats`` with prior persisted
    # totals (e.g. Web resume), so run-level trajectory finalization does not
    # add ``previous_metrics`` on top a second time.
    usage_stats_preseeded: bool = field(default=False, repr=False)


def local_claude_model(
    settings_path: str | None = None,
    keys: tuple[str, ...] = (
        "ANTHROPIC_MODEL",
        "ANTHROPIC_DEFAULT_SONNET_MODEL",
    ),
) -> str | None:
    """Read the model id from the local Claude config, fresh on every call.

    The Claude Code CLI is configured through ``~/.claude/settings.json``;
    its ``env`` section maps ``ANTHROPIC_MODEL`` (and the per-tier
    ``ANTHROPIC_DEFAULT_*_MODEL`` variants) to the provider's current model
    id. Reading it at each call keeps audits on the configured model even
    when the provider renames ids — a stored copy goes stale.

    ``ANTHROPIC_MODEL`` is the operator's explicit choice and wins. Setups that
    only configure a gateway plus the per-tier variables (a common way to point
    Claude Code at another provider) have no ``ANTHROPIC_MODEL`` at all; falling
    straight through to the built-in default would then send that provider a
    model id it does not serve, so ``ANTHROPIC_DEFAULT_SONNET_MODEL`` — the tier
    the audit stages run on — is used before the built-in default. PoC stages
    pass ``ANTHROPIC_DEFAULT_OPUS_MODEL`` first, which still takes precedence
    for them.
    """
    path = settings_path or os.path.join(
        os.path.expanduser("~"), ".claude", "settings.json"
    )
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    env = data.get("env")
    if isinstance(env, dict):
        for key in keys:
            value = env.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    if "ANTHROPIC_MODEL" in keys:
        top_level = data.get("model")
        if isinstance(top_level, str) and top_level.strip():
            return top_level.strip()
    return None


def local_codex_model(config_path: str | None = None) -> str | None:
    """Read the active model from the local Codex CLI configuration."""
    path = config_path or os.path.join(os.path.expanduser("~"), ".codex", "config.toml")
    try:
        with open(path, "rb") as stream:
            data = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    profile_name = data.get("profile")
    profiles = data.get("profiles")
    if isinstance(profile_name, str) and isinstance(profiles, dict):
        profile = profiles.get(profile_name)
        if isinstance(profile, dict):
            model = profile.get("model")
            if isinstance(model, str) and model.strip():
                return model.strip()
    model = data.get("model")
    if isinstance(model, str) and model.strip():
        return model.strip()
    return None


def _default_model(backend: AgentBackend) -> str:
    return DEFAULT_CODEX_MODEL if backend == "codex" else DEFAULT_CLAUDE_MODEL


def _default_poc_model(backend: AgentBackend) -> str:
    return DEFAULT_CODEX_POC_MODEL if backend == "codex" else DEFAULT_CLAUDE_POC_MODEL


def resolve_agent_model(config: AuditConfig, model: str | None = None) -> str:
    """Resolve the effective model id for one agent invocation.

    The local CLI configuration is authoritative for the ``local`` provider
    mode: CodeAuditor must never override the model the operator configured in
    ``~/.claude/settings.json`` or ``~/.codex/config.toml`` with a stored
    value. ``config.model`` is only consulted for an explicitly configured
    ``custom`` provider, which supplies its own endpoint and model.
    """
    if model:
        return model
    if config.provider_mode == "custom":
        return config.model or _default_model(config.backend)
    if config.backend == "claude":
        return local_claude_model() or DEFAULT_CLAUDE_MODEL
    return local_codex_model() or DEFAULT_CODEX_MODEL


def select_poc_model(config: AuditConfig) -> str:
    if config.provider_mode == "custom":
        return config.model or _default_poc_model(config.backend)
    if config.backend == "claude":
        return (
            local_claude_model(
                keys=("ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_MODEL")
            )
            or DEFAULT_CLAUDE_POC_MODEL
        )
    if config.backend == "codex":
        return local_codex_model() or DEFAULT_CODEX_POC_MODEL
    raise ValueError(f"Unsupported agent backend: {config.backend}")


def resolve_wiki_arg(path: str | None) -> str | None:
    """Resolve a Web-selected Wiki path to an absolute path, or None.

    Raises ValueError if the path does not exist or is not a directory.
    """
    if not path:
        return None
    resolved = os.path.realpath(path)
    if not os.path.exists(resolved):
        raise ValueError(f"Wiki directory not found: {resolved}")
    if not os.path.isdir(resolved):
        raise ValueError(f"Wiki path is not a directory: {resolved}")
    return resolved


@dataclass
class AnalysisUnit:
    id: str
    au_file_path: str


@dataclass
class ValidationIssue:
    description: str
    expected: str
    fix: str
