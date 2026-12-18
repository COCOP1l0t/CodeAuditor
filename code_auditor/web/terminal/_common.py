"""Shared WebSocket protocol, environment, and bridge helpers for PoC terminals."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import os
from collections.abc import Callable
from typing import Any

from fastapi import WebSocket
from starlette.websockets import WebSocketDisconnect

DEFAULT_TERMINAL_COLS = 100
DEFAULT_TERMINAL_ROWS = 30
TERMINAL_OUTPUT_QUEUE_SIZE = 128


def clamp_dimensions(cols: Any, rows: Any) -> tuple[int, int] | None:
    """Return clamped ``(cols, rows)`` or ``None`` for invalid input."""
    if (
        not isinstance(cols, int)
        or isinstance(cols, bool)
        or not isinstance(rows, int)
        or isinstance(rows, bool)
    ):
        return None
    return min(max(cols, 20), 400), min(max(rows, 5), 200)


def build_terminal_env(candidate: dict[str, Any]) -> dict[str, str]:
    """Build subprocess environment variables for a PoC terminal session."""
    env = os.environ.copy()
    env.update(
        {
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "CODE_AUDITOR_RUN_ID": str(candidate["run_id"]),
            "CODE_AUDITOR_VULN_ID": candidate["vuln_id"],
        }
    )
    return env


def ready_payload(candidate: dict[str, Any]) -> dict[str, Any]:
    """Build the initial ``ready`` handshake frame sent after shell spawn."""
    return {
        "type": "ready",
        "run_id": candidate["run_id"],
        "vuln_id": candidate["vuln_id"],
        "title": candidate.get("title") or "",
        "cwd": candidate["poc_dir"],
    }


async def receive_terminal_input(
    websocket: WebSocket,
    *,
    on_bytes: Callable[[bytes], Any],
    on_text: Callable[[str], Any],
    on_resize: Callable[[int, int], Any],
) -> None:
    """Decode browser terminal frames and dispatch input/resize callbacks."""
    while True:
        message = await websocket.receive()
        if message["type"] == "websocket.disconnect":
            return
        raw_bytes = message.get("bytes")
        if raw_bytes is not None:
            result = on_bytes(raw_bytes)
            if inspect.isawaitable(result):
                await result
            continue
        text = message.get("text")
        if text is None:
            continue
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        msg_type = payload.get("type")
        if msg_type == "input" and isinstance(payload.get("data"), str):
            result = on_text(payload["data"])
            if inspect.isawaitable(result):
                await result
        elif msg_type == "resize":
            sized = clamp_dimensions(payload.get("cols"), payload.get("rows"))
            if sized is not None:
                result = on_resize(sized[0], sized[1])
                if inspect.isawaitable(result):
                    await result


async def await_bridge_tasks(
    primary_tasks: set[asyncio.Task[None]],
    all_tasks: set[asyncio.Task[None]],
) -> None:
    """Wait until any primary bridge task finishes, then cancel the remaining tasks."""
    done, _ = await asyncio.wait(
        primary_tasks, return_when=asyncio.FIRST_COMPLETED
    )
    remaining = all_tasks - done
    for task in remaining:
        task.cancel()
    if remaining:
        await asyncio.gather(*remaining, return_exceptions=True)
    for task in done:
        with contextlib.suppress(WebSocketDisconnect):
            task.result()
