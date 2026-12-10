"""Bounded, cooperative synchronous work off the MCP event loop.

A cancelled caller is not a completed worker. Admission is released only by the
underlying concurrent future, never by the asyncio waiter.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import math
import threading
import time
from typing import Callable


class WorkerError(Exception):
    """A public error code, deliberately without underlying exception text."""

    _CODES = frozenset(
        {
            "overloaded",
            "timeout",
            "cancelled",
            "unavailable",
            "shutdown_timeout",
            "forbidden",
            "invalid_arguments",
            "unknown_tool",
            "response_too_large",
            "configuration_changed",
            "configuration_unavailable",
            "configuration_too_large",
            "invalid_radio_configuration",
            "invalid_fabric_configuration",
            "too_many_radios",
            "duplicate_radio_endpoint",
            "invalid_connection_reference",
            "credential_endpoint_mismatch",
            "pending_radio_configuration",
            "activity_unavailable",
        }
    )

    def __init__(self, code: str = "unavailable"):
        self.code = code if code in self._CODES else "unavailable"
        super().__init__(self.code)


class WorkerLane:
    """Finite workers and finite queued admission, with cooperative deadlines."""

    def __init__(
        self,
        max_workers: int,
        max_pending: int,
        timeout: float,
        name: str = "mcp",
        stop_requested: Callable[[], bool] = lambda: False,
    ):
        if (
            type(max_workers) is not int
            or max_workers < 1
            or type(max_pending) is not int
            or max_pending < 0
            or isinstance(timeout, bool)
            or not math.isfinite(timeout)
            or timeout <= 0
        ):
            raise ValueError("invalid worker limits")
        self.timeout = float(timeout)
        self.max_workers = max_workers
        self.max_pending = max_pending
        self._stop_requested = stop_requested
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix=name
        )
        self._lock = threading.Lock()
        self._jobs: dict[concurrent.futures.Future, threading.Event] = {}
        self._accepting = True
        self._close_task = None

    @property
    def active_count(self) -> int:
        with self._lock:
            return sum(future.running() for future in self._jobs)

    @property
    def pending_count(self) -> int:
        with self._lock:
            return sum(not future.running() and not future.done() for future in self._jobs)

    def stop_admission(self) -> None:
        with self._lock:
            self._accepting = False
            for cancel_event in self._jobs.values():
                cancel_event.set()

    def _finished(self, future) -> None:
        with self._lock:
            self._jobs.pop(future, None)

    async def run(self, operation):
        cancel_event = threading.Event()
        deadline = time.monotonic() + self.timeout

        def invoke():
            if cancel_event.is_set() or self._stop_requested():
                raise WorkerError("cancelled")
            if time.monotonic() >= deadline:
                raise WorkerError("timeout")
            try:
                return operation(cancel_event, deadline)
            except WorkerError:
                raise
            except Exception:
                raise WorkerError("unavailable") from None

        with self._lock:
            if not self._accepting or self._stop_requested():
                raise WorkerError("unavailable")
            if len(self._jobs) >= self.max_workers + self.max_pending:
                raise WorkerError("overloaded")
            future = self._executor.submit(invoke)
            self._jobs[future] = cancel_event
        # Outside the lock: add_done_callback can execute synchronously.
        future.add_done_callback(self._finished)
        waiter = asyncio.wrap_future(future)
        # Consume late errors even when the HTTP caller has gone away.
        waiter.add_done_callback(lambda done: None if done.cancelled() else done.exception())
        try:
            return await asyncio.wait_for(asyncio.shield(waiter), self.timeout)
        except asyncio.CancelledError:
            cancel_event.set()
            raise
        except asyncio.TimeoutError:
            cancel_event.set()
            raise WorkerError("timeout") from None

    async def _close(self) -> None:
        self.stop_admission()
        deadline = time.monotonic() + self.timeout + 0.25
        while True:
            with self._lock:
                remaining = bool(self._jobs)
            if not remaining:
                # All operations have really exited; joining idle workers is bounded.
                self._executor.shutdown(wait=True)
                return
            if time.monotonic() >= deadline:
                self._executor.shutdown(wait=False)
                raise WorkerError("shutdown_timeout")
            await asyncio.sleep(0.005)

    async def close(self) -> None:
        if self._close_task is None:
            self._close_task = asyncio.create_task(self._close())
        await asyncio.shield(self._close_task)
