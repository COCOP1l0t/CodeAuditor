"""PTY-to-WebSocket bridge for server-owned PoC working directories (POSIX)."""
from __future__ import annotations

import asyncio
import contextlib
import errno
import fcntl
import os
import pty
import signal
import struct
import termios
from collections import deque
from typing import Any

from fastapi import WebSocket
from starlette.websockets import WebSocketDisconnect

from ...logger import get_logger
from ._common import (
    DEFAULT_TERMINAL_COLS,
    DEFAULT_TERMINAL_ROWS,
    TERMINAL_OUTPUT_QUEUE_SIZE,
    await_bridge_tasks,
    build_terminal_env,
    clamp_dimensions,
    ready_payload,
    receive_terminal_input,
)

logger = get_logger("web.terminal")
_MAX_PENDING_WRITE_BYTES = 1024 * 1024


def _terminal_shell() -> str:
    configured = os.environ.get("SHELL") or ""
    if os.path.isabs(configured) and os.access(configured, os.X_OK):
        return configured
    return "/bin/bash" if os.access("/bin/bash", os.X_OK) else "/bin/sh"


def _resize(fd: int, cols: Any, rows: Any) -> None:
    sized = clamp_dimensions(cols, rows)
    if sized is None:
        return
    clamped_cols, clamped_rows = sized
    with contextlib.suppress(OSError):
        fcntl.ioctl(
            fd,
            termios.TIOCSWINSZ,
            struct.pack("HHHH", clamped_rows, clamped_cols, 0, 0),
        )


async def serve_poc_terminal(websocket: WebSocket, candidate: dict) -> None:
    """Run an interactive shell rooted at one validated Stage 5 PoC directory."""
    await websocket.accept()
    master_fd = -1
    slave_fd = -1
    process = None
    loop = asyncio.get_running_loop()
    output: asyncio.Queue[bytes | None] = asyncio.Queue(
        maxsize=TERMINAL_OUTPUT_QUEUE_SIZE
    )
    reader_state = {"active": False, "paused": False, "eof": False}
    pending_writes: deque[bytes] = deque()
    pending_write_bytes = 0
    writer_active = False
    bridge_tasks: set[asyncio.Task[None]] = set()

    def remove_reader() -> None:
        if reader_state["active"] and master_fd >= 0:
            with contextlib.suppress(OSError, ValueError):
                loop.remove_reader(master_fd)
            reader_state["active"] = False

    def remove_writer() -> None:
        nonlocal writer_active
        if writer_active and master_fd >= 0:
            with contextlib.suppress(OSError, ValueError):
                loop.remove_writer(master_fd)
        writer_active = False

    def flush_writes() -> None:
        """Drain queued client input without blocking the event loop."""
        nonlocal pending_write_bytes
        while pending_writes:
            chunk = pending_writes[0]
            try:
                written = os.write(master_fd, chunk)
            except BlockingIOError:
                return
            except OSError:
                pending_writes.clear()
                pending_write_bytes = 0
                remove_writer()
                return
            if written < len(chunk):
                pending_writes[0] = chunk[written:]
                pending_write_bytes = max(0, pending_write_bytes - written)
                return
            pending_writes.popleft()
            pending_write_bytes = max(0, pending_write_bytes - len(chunk))
        remove_writer()

    def queue_write(data: bytes) -> None:
        nonlocal pending_write_bytes, writer_active
        if not data or master_fd < 0:
            return
        if pending_write_bytes + len(data) > _MAX_PENDING_WRITE_BYTES:
            return
        pending_writes.append(data)
        pending_write_bytes += len(data)
        if not writer_active:
            loop.add_writer(master_fd, flush_writes)
            writer_active = True

    def read_master() -> None:
        if output.full():
            reader_state["paused"] = True
            remove_reader()
            return
        try:
            data = os.read(master_fd, 65536)
        except BlockingIOError:
            return
        except OSError as exc:
            if exc.errno not in {errno.EAGAIN, errno.EIO, errno.EBADF}:
                with contextlib.suppress(asyncio.QueueFull):
                    output.put_nowait(
                        f"\r\n[terminal read error: {exc}]\r\n".encode()
                    )
            data = b""
        if not data:
            reader_state["eof"] = True
            remove_reader()
            with contextlib.suppress(asyncio.QueueFull):
                output.put_nowait(None)
            return
        output.put_nowait(data)

    def add_reader() -> None:
        if not reader_state["active"] and not reader_state["eof"] and master_fd >= 0:
            loop.add_reader(master_fd, read_master)
            reader_state["active"] = True
            reader_state["paused"] = False

    async def send_output() -> None:
        while True:
            if reader_state["eof"] and output.empty():
                return
            data = await output.get()
            if (
                reader_state["paused"]
                and not reader_state["eof"]
                and output.qsize() < TERMINAL_OUTPUT_QUEUE_SIZE // 2
            ):
                add_reader()
            if data is None:
                return
            await websocket.send_bytes(data)

    async def receive_input() -> None:
        await receive_terminal_input(
            websocket,
            on_bytes=queue_write,
            on_text=lambda text: queue_write(text.encode("utf-8")),
            on_resize=lambda cols, rows: _resize(master_fd, cols, rows),
        )

    try:
        master_fd, slave_fd = pty.openpty()
        # The PTY master must never block the event loop: a paste larger than the
        # tty buffer would otherwise stall every SSE stream and concurrent audit.
        os.set_blocking(master_fd, False)
        _resize(master_fd, DEFAULT_TERMINAL_COLS, DEFAULT_TERMINAL_ROWS)
        shell = _terminal_shell()
        env = build_terminal_env(candidate)
        process = await asyncio.create_subprocess_exec(
            shell,
            "-i",
            cwd=candidate["poc_dir"],
            env=env,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            start_new_session=True,
        )
        os.close(slave_fd)
        slave_fd = -1
        await websocket.send_json(ready_payload(candidate))
        add_reader()
        sender = asyncio.create_task(send_output())
        receiver = asyncio.create_task(receive_input())
        bridge_tasks.update({sender, receiver})
        await await_bridge_tasks({sender, receiver}, bridge_tasks)
    except WebSocketDisconnect:
        pass
    except Exception:
        logger.exception("POSIX PoC terminal session failed.")
        with contextlib.suppress(Exception):
            await websocket.send_json(
                {"type": "error", "detail": "Terminal session failed."}
            )
    finally:
        # Cancellation can land here with the bridge tasks still pending; stop
        # them before the PTY descriptors are closed or the shell is signalled,
        # otherwise a late read/write can hit a reused file descriptor.
        for task in list(bridge_tasks):
            if not task.done():
                task.cancel()
        if bridge_tasks:
            await asyncio.gather(*bridge_tasks, return_exceptions=True)
        remove_reader()
        remove_writer()
        pending_writes.clear()
        if slave_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(slave_fd)
        if master_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(master_fd)
        if process is not None and process.returncode is None:
            with contextlib.suppress(OSError):
                os.killpg(process.pid, signal.SIGHUP)
            try:
                await asyncio.wait_for(process.wait(), timeout=1.0)
            except TimeoutError:
                with contextlib.suppress(OSError):
                    os.killpg(process.pid, signal.SIGKILL)
                await process.wait()
        with contextlib.suppress(Exception):
            await websocket.close()
