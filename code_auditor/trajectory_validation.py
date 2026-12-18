"""ATIF v1.7 document validation for :mod:`code_auditor.trajectory`."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any, TypeGuard

SCHEMA_VERSION = "ATIF-v1.7"
SUPPORTED_PREFIX = "ATIF-v1."

_STEP_SOURCES = frozenset({"system", "user", "agent"})
_AGENT_ONLY_FIELDS = (
    "model_name",
    "reasoning_effort",
    "reasoning_content",
    "tool_calls",
    "metrics",
)
_STEP_FIELDS = frozenset(
    {
        "step_id",
        "timestamp",
        "source",
        "model_name",
        "reasoning_effort",
        "message",
        "reasoning_content",
        "tool_calls",
        "observation",
        "metrics",
        "extra",
        "llm_call_count",
        "is_copied_context",
    }
)
_TOOL_CALL_FIELDS = frozenset({"tool_call_id", "function_name", "arguments", "extra"})
_RESULT_FIELDS = frozenset(
    {"source_call_id", "content", "subagent_trajectory_ref", "extra"}
)
_REF_FIELDS = frozenset({"trajectory_id", "trajectory_path", "session_id", "extra"})
_METRICS_FIELDS = frozenset(
    {
        "prompt_tokens",
        "completion_tokens",
        "cached_tokens",
        "cost_usd",
        "prompt_token_ids",
        "completion_token_ids",
        "logprobs",
        "perplexity",
        "reward",
        "extra",
    }
)
_FINAL_METRICS_FIELDS = frozenset(
    {
        "total_prompt_tokens",
        "total_completion_tokens",
        "total_cached_tokens",
        "total_cost_usd",
        "total_steps",
        "extra",
    }
)
_ROOT_FIELDS = frozenset(
    {
        "schema_version",
        "session_id",
        "trajectory_id",
        "agent",
        "steps",
        "notes",
        "final_metrics",
        "continued_trajectory_ref",
        "extra",
        "subagent_trajectories",
    }
)
_AGENT_FIELDS = frozenset({"name", "version", "model_name", "tool_definitions", "extra"})


def _unknown_fields(
    mapping: Mapping[str, Any], allowed: frozenset[str], prefix: str
) -> list[str]:
    unknown = sorted(set(mapping) - allowed)
    return [f"{prefix} has unknown fields: {unknown}"] if unknown else []

def _is_number(value: Any) -> TypeGuard[int | float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool)

def _is_strict_int(value: Any) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)

def _validate_agent_section(agent: Any, problems: list[str]) -> None:
    if not isinstance(agent, dict):
        problems.append("agent must be an object")
        return
    for key in ("name", "version"):
        value = agent.get(key)
        if not isinstance(value, str) or not value:
            problems.append(f"agent.{key} must be a non-empty string")
    model_name = agent.get("model_name")
    if model_name is not None and not isinstance(model_name, str):
        problems.append("agent.model_name must be a string when present")
    problems.extend(_unknown_fields(agent, _AGENT_FIELDS, "agent"))
    tool_definitions = agent.get("tool_definitions")
    if tool_definitions is not None and not isinstance(tool_definitions, list):
        problems.append("agent.tool_definitions must be an array when present")
    if agent.get("extra") is not None and not isinstance(agent.get("extra"), dict):
        problems.append("agent.extra must be an object when present")

def _validate_tool_calls(
    tool_calls: Any, prefix: str, problems: list[str]
) -> set[str]:
    call_ids: set[str] = set()
    if tool_calls is None:
        return call_ids
    if not isinstance(tool_calls, list):
        problems.append(f"{prefix}.tool_calls must be an array")
        return call_ids
    for call_index, call in enumerate(tool_calls):
        call_prefix = f"{prefix}.tool_calls[{call_index}]"
        if not isinstance(call, dict):
            problems.append(f"{call_prefix} must be an object")
            continue
        call_id = call.get("tool_call_id")
        if not isinstance(call_id, str) or not call_id:
            problems.append(f"{call_prefix}.tool_call_id must be a non-empty string")
        elif call_id in call_ids:
            problems.append(f"{call_prefix}.tool_call_id must be unique in the step")
        else:
            call_ids.add(call_id)
        if not isinstance(call.get("function_name"), str) or not call.get("function_name"):
            problems.append(f"{call_prefix}.function_name must be a non-empty string")
        if not isinstance(call.get("arguments"), dict):
            problems.append(f"{call_prefix}.arguments must be a JSON object")
        problems.extend(_unknown_fields(call, _TOOL_CALL_FIELDS, call_prefix))
    return call_ids

def _validate_observation(
    observation: Any,
    index: int,
    prefix: str,
    call_ids: set[str],
    problems: list[str],
) -> None:
    if observation is None:
        return
    if not isinstance(observation, dict):
        problems.append(f"{prefix}.observation must be an object")
        return
    results = observation.get("results")
    if not isinstance(results, list):
        problems.append(f"{prefix}.observation.results must be an array")
        return
    for result_index, result in enumerate(results):
        result_prefix = f"{prefix}.observation.results[{result_index}]"
        if not isinstance(result, dict):
            problems.append(f"{result_prefix} must be an object")
            continue
        source_call_id = result.get("source_call_id")
        if source_call_id is not None:
            if not isinstance(source_call_id, str):
                problems.append(f"{result_prefix}.source_call_id must be a string")
            elif source_call_id not in call_ids:
                problems.append(
                    f"{result_prefix}.source_call_id does not match a "
                    f"tool_call in step {index}"
                )
        content = result.get("content")
        if content is not None and not isinstance(content, (str, list)):
            problems.append(
                f"{result_prefix}.content must be a string or ContentPart array"
            )
        problems.extend(_unknown_fields(result, _RESULT_FIELDS, result_prefix))
        refs = result.get("subagent_trajectory_ref")
        if refs is None:
            continue
        if not isinstance(refs, list):
            problems.append(f"{result_prefix}.subagent_trajectory_ref must be an array")
            continue
        for ref_index, ref in enumerate(refs):
            ref_prefix = f"{result_prefix}.subagent_trajectory_ref[{ref_index}]"
            if not isinstance(ref, dict):
                problems.append(f"{ref_prefix} must be an object")
                continue
            if not ref.get("trajectory_id") and not ref.get("trajectory_path"):
                problems.append(
                    f"{ref_prefix} must set trajectory_id or trajectory_path"
                )
            problems.extend(_unknown_fields(ref, _REF_FIELDS, ref_prefix))
            for key in ("trajectory_id", "trajectory_path", "session_id"):
                value = ref.get(key)
                if value is not None and not isinstance(value, str):
                    problems.append(
                        f"{ref_prefix}.{key} must be a string when present"
                    )

def _validate_metrics_object(
    metrics: Any,
    *,
    allowed_fields: frozenset[str],
    int_fields: tuple[str, ...],
    cost_field: str,
    prefix: str,
    problems: list[str],
) -> None:
    if metrics is None:
        return
    if not isinstance(metrics, dict):
        problems.append(f"{prefix} must be an object")
        return
    problems.extend(_unknown_fields(metrics, allowed_fields, prefix))
    for key in int_fields:
        value = metrics.get(key)
        if value is not None and not _is_strict_int(value):
            problems.append(f"{prefix}.{key} must be an integer")
    cost = metrics.get(cost_field)
    if cost is not None and not _is_number(cost):
        problems.append(f"{prefix}.{cost_field} must be a number")
    if metrics.get("extra") is not None and not isinstance(metrics.get("extra"), dict):
        problems.append(f"{prefix}.extra must be an object")

def _validate_step(step: Any, index: int, problems: list[str]) -> None:
    prefix = f"steps[{index - 1}]"
    if not isinstance(step, dict):
        problems.append(f"{prefix} must be an object")
        return
    step_id = step.get("step_id")
    if not _is_strict_int(step_id) or step_id != index:
        problems.append(f"{prefix}.step_id must be {index} (sequential from 1)")
    problems.extend(_unknown_fields(step, _STEP_FIELDS, prefix))
    source = step.get("source")
    if source not in _STEP_SOURCES:
        problems.append(f"{prefix}.source must be one of {sorted(_STEP_SOURCES)}")
    message = step.get("message")
    if not isinstance(message, (str, list)):
        problems.append(f"{prefix}.message must be a string or ContentPart array")
    timestamp = step.get("timestamp")
    if timestamp is not None:
        if not isinstance(timestamp, str):
            problems.append(f"{prefix}.timestamp must be an ISO 8601 string")
        else:
            try:
                datetime.fromisoformat(timestamp)
            except ValueError:
                problems.append(f"{prefix}.timestamp is not ISO 8601")

    if source != "agent":
        problems.extend(
            f"{prefix}.{field_name} is only valid on source='agent' steps"
            for field_name in _AGENT_ONLY_FIELDS
            if step.get(field_name) is not None
        )

    reasoning_effort = step.get("reasoning_effort")
    if reasoning_effort is not None and (
        isinstance(reasoning_effort, bool)
        or not isinstance(reasoning_effort, (str, int, float))
    ):
        problems.append(f"{prefix}.reasoning_effort must be a string or number")
    if step.get("is_copied_context") is not None and not isinstance(
        step.get("is_copied_context"), bool
    ):
        problems.append(f"{prefix}.is_copied_context must be a boolean")
    llm_call_count = step.get("llm_call_count")
    if llm_call_count is not None and not _is_strict_int(llm_call_count):
        problems.append(f"{prefix}.llm_call_count must be an integer")
    elif _is_strict_int(llm_call_count) and llm_call_count < 0:
        problems.append(f"{prefix}.llm_call_count must not be negative")
    if _is_strict_int(llm_call_count) and llm_call_count == 0 and source == "agent":
        if step.get("metrics") is not None:
            problems.append(
                f"{prefix}.metrics must be absent when llm_call_count is 0"
            )
        if step.get("reasoning_content") is not None:
            problems.append(
                f"{prefix}.reasoning_content must be absent when llm_call_count is 0"
            )

    call_ids = _validate_tool_calls(step.get("tool_calls"), prefix, problems)
    _validate_observation(step.get("observation"), index, prefix, call_ids, problems)
    _validate_metrics_object(
        step.get("metrics"),
        allowed_fields=_METRICS_FIELDS,
        int_fields=("prompt_tokens", "completion_tokens", "cached_tokens"),
        cost_field="cost_usd",
        prefix=f"{prefix}.metrics",
        problems=problems,
    )

def validate_trajectory(document: Any) -> list[str]:
    """Return ATIF v1.7 violations; an empty list means the document is valid.

    This is the runtime guard used before publishing a trajectory. It mirrors
    the constraints encoded by Harbor's Pydantic models (and the PyPI ``atif``
    package) without adding a runtime dependency on either.
    """
    problems: list[str] = []
    if not isinstance(document, dict):
        return ["trajectory must be a JSON object"]

    if document.get("schema_version") != SCHEMA_VERSION:
        problems.append(f"schema_version must be {SCHEMA_VERSION!r}")

    _validate_agent_section(document.get("agent"), problems)

    for key in ("session_id", "trajectory_id", "notes", "continued_trajectory_ref"):
        value = document.get(key)
        if value is not None and not isinstance(value, str):
            problems.append(f"{key} must be a string when present")
    if document.get("extra") is not None and not isinstance(document.get("extra"), dict):
        problems.append("extra must be an object when present")
    embedded = document.get("subagent_trajectories")
    if embedded is not None and not isinstance(embedded, list):
        problems.append("subagent_trajectories must be an array when present")

    unknown = sorted(set(document) - _ROOT_FIELDS)
    if unknown:
        problems.append(f"unknown root fields: {unknown}")

    steps = document.get("steps")
    if not isinstance(steps, list):
        problems.append("steps must be an array")
        steps = []
    if not steps:
        problems.append("steps must not be empty")

    for index, step in enumerate(steps, start=1):
        _validate_step(step, index, problems)

    _validate_metrics_object(
        document.get("final_metrics"),
        allowed_fields=_FINAL_METRICS_FIELDS,
        int_fields=(
            "total_prompt_tokens",
            "total_completion_tokens",
            "total_cached_tokens",
            "total_steps",
        ),
        cost_field="total_cost_usd",
        prefix="final_metrics",
        problems=problems,
    )

    if isinstance(embedded, list):
        for sub_index, sub in enumerate(embedded):
            if not isinstance(sub, dict) or not isinstance(sub.get("trajectory_id"), str):
                problems.append(
                    f"subagent_trajectories[{sub_index}] must set trajectory_id when embedded"
                )

    return problems
