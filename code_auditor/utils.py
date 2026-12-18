from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import os
import re
from collections.abc import Callable, Coroutine, Sequence
from pathlib import Path
from typing import Any

from .config import ValidationIssue


def extract_json_object(text: str) -> str | None:
    """Extract the first valid JSON object from optional prose/fences."""
    stripped = text.strip()
    if stripped.startswith("```json"):
        stripped = stripped.removeprefix("```json").removesuffix("```").strip()
    elif stripped.startswith("```"):
        stripped = stripped.removeprefix("```").removesuffix("```").strip()

    try:
        parsed = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        pass
    else:
        # Only a JSON object satisfies this function's contract; a bare array,
        # number, or string must fall through to the object search.
        if isinstance(parsed, dict):
            return stripped

    start = stripped.find("{")
    if start == -1:
        return None

    candidate_start = start
    while candidate_start != -1:
        depth = 0
        in_string = False
        escaped = False
        for index in range(candidate_start, len(stripped)):
            char = stripped[index]
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    candidate = stripped[candidate_start : index + 1]
                    try:
                        json.loads(candidate)
                        return candidate
                    except (json.JSONDecodeError, ValueError):
                        break
        candidate_start = stripped.find("{", candidate_start + 1)
    return None


def render_json_report(report: dict[str, Any]) -> str:
    """Render deterministic, human-readable JSON for maintenance commands."""
    return json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


async def run_parallel_limited[T, R](
    items: list[T],
    concurrency: int,
    worker: Callable[[T, int], Coroutine[Any, Any, R]],
    on_complete: Callable[[int, T, str, R | None], Any] | None = None,
) -> list[tuple[str, R | None, Exception | None]]:
    """Run worker on each item with bounded concurrency.

    ``on_complete`` receives ``(index, item, status, value)`` only after a task
    has actually settled into ``fulfilled`` or ``rejected``. Cancelled tasks do
    not report completion, so callers cannot mistake cancellation for success.
    The returned list uses the same ``(status, value, error)`` triples as before.
    """
    if not items:
        return []

    sem = asyncio.Semaphore(max(1, concurrency))
    results: list[tuple[str, R | None, Exception | None]] = [("pending", None, None)] * len(items)

    async def run_one(index: int, item: T) -> None:
        async with sem:
            settled = False
            status = "pending"
            value: R | None = None
            error: Exception | None = None
            try:
                value = await worker(item, index)
                status = "fulfilled"
                settled = True
            except asyncio.CancelledError:
                # A cancelled stage must not publish a successful/failed task
                # completion. The stage lifecycle reporter handles cancellation.
                raise
            except Exception as exc:
                status = "rejected"
                error = exc
                settled = True
            finally:
                if settled:
                    results[index] = (status, value, error)
                if settled and on_complete is not None:
                    completed = on_complete(index, item, status, value)
                    if inspect.isawaitable(completed):
                        await completed

    await asyncio.gather(*(run_one(i, item) for i, item in enumerate(items)))
    return results


def collect_parallel_results[T, R](
    results: Sequence[tuple[str, R | None, BaseException | None]],
    items: Sequence[T],
    *,
    stage: str,
    config: Any,
    logger: Any,
    item_id: Callable[[T], str],
    item_log: Callable[[T], str] | None = None,
) -> list[R]:
    """Collect successful task values and record rejected parallel tasks."""
    collected: list[R] = []
    log_id = item_log or item_id
    stage_label = f"Stage {stage.removeprefix('stage')}"
    for index, (status, value, error) in enumerate(results):
        if index >= len(items):
            continue
        item = items[index]
        if status == "rejected":
            logger.error("%s: %s failed: %s", stage_label, log_id(item), error)
            record_task_error(config, stage, item_id(item), error)
            continue
        if value:
            collected.append(value)
    return collected


def callable_accepts_kwarg(callable_object: object, name: str) -> bool:
    """Return whether ``callable_object`` accepts keyword argument ``name``."""
    if not callable(callable_object):
        return False
    try:
        parameters = inspect.signature(callable_object).parameters.values()
    except (TypeError, ValueError):
        return False
    for parameter in parameters:
        if parameter.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if parameter.name == name and parameter.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def natural_sort_key(s: str) -> list[int | str]:
    """Sort key for natural ordering of strings containing numbers.

    Ensures e.g. 'AU-2' sorts before 'AU-10' instead of after 'AU-1'.
    """
    return [int(c) if c.isdigit() else c for c in re.split(r"(\d+)", s)]


def path_is_within(path: str | os.PathLike[str], root: str | os.PathLike[str]) -> bool:
    """Return whether ``path`` is ``root`` or a descendant of it.

    Both sides are realpath'd, so symlink aliases and ``..`` segments cannot
    escape the root. This is the single containment primitive shared by the
    managed-path checks in the Web server, job manager, database, and cleanup
    tooling; a false result on an unresolvable path is the safe default.
    """
    try:
        resolved = os.path.realpath(os.fspath(path))
        resolved_root = os.path.realpath(os.fspath(root))
    except (OSError, ValueError, TypeError):
        return False
    return resolved == resolved_root or resolved.startswith(resolved_root + os.sep)


def list_json_files(dir_path: str) -> list[str]:
    return list_matching_files(dir_path, re.compile(r"\.json$"))


def list_matching_files(dir_path: str, pattern: re.Pattern[str]) -> list[str]:
    p = Path(dir_path)
    if not p.is_dir():
        return []
    return sorted((str(f) for f in p.iterdir() if f.is_file() and pattern.search(f.name)), key=natural_sort_key)


# Timestamped SDK/CLI log lines (e.g. "2026-08-08T13:48:08.035Z [DEBUG] ...")
# that leak into exception messages via captured stderr.
_SDK_LOG_LINE_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T[\d:.]+(?:Z|[+-]\d{2}:?\d{2})?\s+"
    r"\[(?:TRACE|DEBUG|INFO|WARNING|ERROR)\]"
)


def sanitize_task_error_text(text: str, max_chars: int = 200) -> str:
    """Strip SDK debug-log noise from an agent error and bound its length."""
    lines = [line.strip() for line in text.splitlines()]
    kept = [
        line for line in lines if line and not _SDK_LOG_LINE_PATTERN.match(line)
    ]
    cleaned = " ".join(" ".join(kept).split()) or " ".join(text.split())
    if len(cleaned) <= max_chars:
        return cleaned
    return cleaned[: max_chars - 1] + "…"


def record_task_error(config: Any, stage: str, task_id: str, error: BaseException | None) -> None:
    """Record one failed parallel sub-task for end-of-run summarization."""
    text = sanitize_task_error_text(str(error)) if error else "unknown error"
    config.task_errors.append(f"{stage}:{task_id}: {text}")


def is_nonfatal_sandbox_cleanup_error(error: BaseException | str) -> bool:
    """Recognize Docker's asynchronous teardown race after a task wrote output.

    ``docker rm`` can report "removal ... already in progress" while the
    container is still shutting down. That is not a PoC failure by itself; the
    caller must still verify the expected report exists before treating the
    task as successful.
    """
    message = str(error).casefold()
    return (
        "already in progress" in message
        and (
            "cannot remove sandbox container" in message
            or "sandbox container cleanup could not be verified" in message
        )
    )


# Token-usage key variants emitted by the Claude SDK (snake_case) and the
# Codex app-server protocol (camelCase).
_USAGE_KEY_ALIASES = {
    "input_tokens": ("input_tokens", "inputTokens"),
    "output_tokens": ("output_tokens", "outputTokens"),
    "total_tokens": ("total_tokens", "totalTokens"),
    "cache_creation_input_tokens": (
        "cache_creation_input_tokens",
        "cacheCreationInputTokens",
        "cache_write_input_tokens",
    ),
    "cache_read_input_tokens": (
        "cache_read_input_tokens",
        "cacheReadInputTokens",
        "cachedInputTokens",
        "cached_input_tokens",
    ),
}


def _usage_number(value: Any) -> float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def record_agent_usage(
    config: Any,
    usage: Any,
    cost_usd: float | None = None,
) -> None:
    """Accumulate one agent invocation's token/cost usage into the run."""
    stats = config.usage_stats
    stats["agent_calls"] = stats.get("agent_calls", 0) + 1
    if isinstance(usage, dict):
        canonical_values: dict[str, float] = {}
        for canonical, aliases in _USAGE_KEY_ALIASES.items():
            for alias in aliases:
                number = _usage_number(usage.get(alias))
                if number:
                    stats[canonical] = stats.get(canonical, 0) + number
                    canonical_values[canonical] = number
                    break
        # Codex reports inputTokens as the complete prompt count with cached
        # tokens as a subset. Claude reports input_tokens excluding cache
        # reads/writes. Store one canonical prompt total so trajectory totals
        # and the Web history do not add cache twice for Codex.
        prompt = _usage_number(usage.get("prompt_tokens"))
        if prompt is None:
            total = canonical_values.get("total_tokens")
            output = canonical_values.get("output_tokens")
            if total is not None and output is not None:
                prompt = max(0.0, total - output)
            else:
                prompt = (
                    canonical_values.get("input_tokens", 0.0)
                    + canonical_values.get("cache_read_input_tokens", 0.0)
                    + canonical_values.get("cache_creation_input_tokens", 0.0)
                )
        if prompt:
            stats["prompt_tokens"] = stats.get("prompt_tokens", 0) + prompt
    number = _usage_number(cost_usd)
    if number is not None:
        stats["cost_usd"] = stats.get("cost_usd", 0.0) + number
    notify = getattr(config, "usage_stats_changed", None)
    if callable(notify):
        # Usage persistence is observational and must never fail an agent.
        with contextlib.suppress(Exception):
            notify()


def summarize_task_errors(task_errors: list[str], max_chars: int = 1000) -> str:
    """Build the run-record error summary from collected task failures."""
    if not task_errors:
        return ""
    ids = [":".join(entry.split(":", 2)[:2]) for entry in task_errors]
    summary = f"{len(task_errors)} agent task(s) failed: " + ", ".join(ids)
    summary += f". First error: {task_errors[0]}"
    if len(summary) > max_chars:
        summary = summary[: max_chars - 1] + "…"
    return summary


def format_validation_issues(issues: list[ValidationIssue]) -> str:
    if not issues:
        return "PASS: All checks passed."
    lines = [f"FAIL: {len(issues)} issue(s) found", ""]
    for i, issue in enumerate(issues, 1):
        lines.append(f"[Issue {i}] {issue.description}")
        lines.append(f"  Expected: {issue.expected}")
        lines.append(f"  Fix: {issue.fix}")
        lines.append("")
    return "\n".join(lines).rstrip()
