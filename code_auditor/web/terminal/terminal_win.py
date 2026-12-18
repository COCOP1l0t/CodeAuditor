"""ConPTY-to-WebSocket bridge for server-owned PoC working directories (Windows)."""
from __future__ import annotations

import asyncio
import contextlib
import os
import shutil

from fastapi import WebSocket
from starlette.websockets import WebSocketDisconnect
from winpty import PtyProcess

from ...logger import get_logger
from ...process_supervisor import ProcessJob
from ._common import (
    DEFAULT_TERMINAL_COLS,
    DEFAULT_TERMINAL_ROWS,
    TERMINAL_OUTPUT_QUEUE_SIZE,
    await_bridge_tasks,
    build_terminal_env,
    ready_payload,
    receive_terminal_input,
)

logger = get_logger("web.terminal")


def _terminal_shell() -> str:
    # cmd.exe accepts the CR/LF command stream emitted by the xterm client
    # without PowerShell's interactive line editor repainting partial input.
    return os.environ.get("COMSPEC") or shutil.which("cmd.exe") or "cmd.exe"


async def serve_poc_terminal(websocket: WebSocket, candidate: dict) -> None:
    """Run an interactive shell rooted at one validated Stage 5 PoC directory."""
    await websocket.accept()
    env = build_terminal_env(candidate)
    cols, rows = DEFAULT_TERMINAL_COLS, DEFAULT_TERMINAL_ROWS

    output: asyncio.Queue[bytes | None] = asyncio.Queue(
        maxsize=TERMINAL_OUTPUT_QUEUE_SIZE
    )
    bridge_tasks: set[asyncio.Task[None]] = set()
    proc: PtyProcess | None = None
    process_job: ProcessJob | None = None

    async def read_loop() -> None:
        """Poll the ConPTY on worker threads; bounded queue applies backpressure.

        The queue cap mirrors the POSIX bridge: a paste or scrollback flood
        must never block the event loop or stall concurrent SSE streams.
        """
        assert proc is not None
        while True:
            try:
                data = await asyncio.to_thread(proc.read, 65536)
            except (EOFError, OSError):
                data = ""
            if data:
                await output.put(data.encode("utf-8", "replace"))
                continue
            if proc.isalive():
                await asyncio.sleep(0.01)
                continue
            await output.put(None)
            return

    async def send_output() -> None:
        while True:
            data = await output.get()
            if data is None:
                return
            await websocket.send_bytes(data)

    async def write_input(text: str) -> None:
        assert proc is not None
        with contextlib.suppress(EOFError, OSError):
            await asyncio.to_thread(proc.write, text)

    async def resize_pty(new_cols: int, new_rows: int) -> None:
        assert proc is not None
        with contextlib.suppress(EOFError, OSError):
            await asyncio.to_thread(proc.setwinsize, new_rows, new_cols)

    async def receive_input() -> None:
        await receive_terminal_input(
            websocket,
            on_bytes=lambda raw: write_input(raw.decode("utf-8", "replace")),
            on_text=write_input,
            on_resize=resize_pty,
        )

    try:
        proc = PtyProcess.spawn(
            _terminal_shell(),
            cwd=candidate["poc_dir"],
            env=env,
            dimensions=(rows, cols),
        )
        process_job = ProcessJob()
        try:
            process_job.assign_pid(proc.pid)
        except Exception:
            process_job.close()
            process_job = None
            proc.close(force=True)
            raise
        await websocket.send_json(ready_payload(candidate))
        reader = asyncio.create_task(read_loop())
        sender = asyncio.create_task(send_output())
        receiver = asyncio.create_task(receive_input())
        bridge_tasks.update({reader, sender, receiver})
        # Wait only on sender/receiver so EOF from reader lets sender flush
        # remaining buffered bytes before tearing down the session.
        await await_bridge_tasks({sender, receiver}, bridge_tasks)
    except WebSocketDisconnect:
        pass
    except Exception:
        logger.exception("Windows PoC terminal session failed.")
        with contextlib.suppress(Exception):
            await websocket.send_json(
                {"type": "error", "detail": "Terminal session failed."}
            )
    finally:
        # Closing ConPTY first unblocks a read running in a worker thread before
        # the asyncio bridge tasks are cancelled and awaited.
        if proc is not None:
            with contextlib.suppress(Exception):
                proc.close(force=True)
        for task in list(bridge_tasks):
            if not task.done():
                task.cancel()
        if bridge_tasks:
            await asyncio.gather(*bridge_tasks, return_exceptions=True)
        if process_job is not None:
            with contextlib.suppress(Exception):
                process_job.terminate()
            process_job.close()
        if proc is not None and proc.isalive():
            # PtyProcess.terminate escalates through its own signal logic;
            # give it a moment before forcing closure.
            with contextlib.suppress(Exception):
                await asyncio.to_thread(proc.terminate, force=True)
        with contextlib.suppress(Exception):
            if proc is not None:
                proc.close()
        with contextlib.suppress(Exception):
            await websocket.close()
