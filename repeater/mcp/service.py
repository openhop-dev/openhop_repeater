"""Owned embedded Uvicorn lifecycle, with no signal or global-loop takeover."""

import asyncio
import contextlib
import socket
import threading
import time

import uvicorn

from repeater.config import resolve_storage_dir
from .runtime import MCPRuntime
from .buffer import ActivityBuffer
from .server import MCPApplication
from .store import StoreError
from .tokens import MCPTokenStore
from .workers import WorkerError, WorkerLane
from .network import resolve_settings


class EmbeddedServer(uvicorn.Server):
    @contextlib.contextmanager
    def capture_signals(self):
        yield


class MCPService:
    def __init__(self, daemon, settings):
        self.daemon, self.settings = daemon, settings
        self.listener = self.store = self.server = self.task = self.runtime = self.application = (
            None
        )
        self._health = {"state": "starting", "reason": "starting"}
        self._stop_task = None
        self._resource_thread = None
        self._resource_close_failed = False
        self._accepting = True
        self.activity_buffer = None
        limits = settings.limits
        rpc_capacity = limits.max_concurrent_calls + limits.max_pending_calls
        # Every admitted RPC may wait for one token decision. A full lane is a
        # retryable 503 at the edge, and must not be reachable below RPC capacity.
        self.auth_lane = WorkerLane(
            limits.max_concurrent_auth_requests,
            rpc_capacity,
            limits.auth_request_timeout_seconds,
            name="mcp-auth",
            stop_requested=lambda: bool(daemon._stop_requested),
        )
        # History is recorded before Host/peer/capacity admission, and a control
        # waits here for its durable barrier. It has its own workers and finite
        # queue: request noise or slow storage can fill this lane, never auth.
        self.activity_lane = WorkerLane(
            limits.max_concurrent_auth_requests,
            2 * rpc_capacity,
            limits.auth_request_timeout_seconds,
            name="mcp-activity",
            stop_requested=lambda: bool(daemon._stop_requested),
        )

    def health(self):
        return dict(self._health)

    def _check_startup(self, cancel=None, deadline=None):
        if (
            not self._accepting
            or self.daemon._stop_requested
            or (cancel is not None and cancel.is_set())
        ):
            raise WorkerError("cancelled")
        if deadline is not None and time.monotonic() >= deadline:
            raise WorkerError("timeout")

    async def start(self):
        failure_reason = "bind_failed"
        try:
            self._check_startup()

            def bind(cancel, deadline):
                self._check_startup(cancel, deadline)
                self.settings = resolve_settings(self.settings)
                self._check_startup(cancel, deadline)
                family = socket.AF_INET6 if ":" in self.settings.host else socket.AF_INET
                listener = socket.socket(family, socket.SOCK_STREAM)
                # Publish ownership before any blocking setup or cancellable
                # waiter can discard this worker's eventual return value.
                self.listener = listener
                try:
                    self._check_startup(cancel, deadline)
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    listener.bind((self.settings.host, self.settings.port))
                    self._check_startup(cancel, deadline)
                    listener.listen(64)
                    listener.setblocking(False)
                    self._check_startup(cancel, deadline)
                except BaseException:
                    listener.close()
                    raise

            await self.auth_lane.run(bind)
            self._check_startup()
            failure_reason = "startup_failed"
            # Resolve the operator's storage root once. It may live behind a link
            # (for example off an SD card); only the MCP leaves below must not.
            directory = (
                resolve_storage_dir(
                    self.daemon.config, config_path=getattr(self.daemon, "config_path", None)
                ).resolve()
                / "mcp"
            )

            def credential():
                config = self.daemon.config
                try:
                    value = config["repeater"]["security"]["admin_password"]
                    return value if type(value) is str and value else None
                except (KeyError, TypeError):
                    return None

            def initialize(cancel, deadline):
                self._check_startup(cancel, deadline)
                store = None
                try:
                    try:
                        store = MCPTokenStore(
                            directory, credential, max_tokens=self.settings.limits.max_agent_tokens
                        )
                    except StoreError:
                        return
                    self.store = store
                    self._check_startup(cancel, deadline)
                    self.activity_buffer = ActivityBuffer(directory / "activity")
                    self.activity_buffer.start()
                    self._check_startup(cancel, deadline)
                finally:
                    if (
                        cancel.is_set()
                        or not self._accepting
                        or self.daemon._stop_requested
                        or time.monotonic() >= deadline
                    ):
                        # Even if the bounded lane close has already timed out,
                        # this last startup worker still owns eventual cleanup.
                        try:
                            if store is not None:
                                store.close()
                        finally:
                            if self.listener is not None:
                                self.listener.close()

            await self.auth_lane.run(initialize)
            self._check_startup()
            if self.store is None:
                self._health = {"state": "failed", "reason": "auth_state_unavailable"}
                return
            self.runtime = MCPRuntime(self.daemon, self.settings)
            self.application = MCPApplication(
                self.daemon,
                self.settings,
                self.store,
                self.auth_lane,
                self.runtime,
                activity_buffer=self.activity_buffer,
                activity_lane=self.activity_lane,
            )
            self.server = EmbeddedServer(
                uvicorn.Config(
                    self.application.app,
                    host=self.settings.host,
                    port=self.settings.port,
                    log_level="critical",
                    log_config=None,
                    access_log=False,
                    proxy_headers=False,
                    timeout_graceful_shutdown=1,
                    timeout_keep_alive=2,
                )
            )

            async def serve():
                was_running = False
                try:
                    self._check_startup()
                    await self.server.serve(sockets=[self.listener])
                except (SystemExit, Exception):
                    was_running = self._health["state"] == "running"
                    if self._accepting and not self.daemon._stop_requested:
                        self._health = {"state": "failed", "reason": "listener_failed"}
                finally:
                    was_running = was_running or self._health["state"] == "running"
                    if was_running and self._stop_task is None:
                        if self._health["state"] == "running":
                            self._health = {"state": "failed", "reason": "listener_stopped"}
                        self.stop_admission()
                        self._stop_task = asyncio.create_task(self._close())

            self._check_startup()
            self.task = asyncio.create_task(serve(), name="openhop-mcp-listener")

            async def ready():
                while True:
                    self._check_startup()
                    if self.task.done():
                        raise WorkerError("unavailable")
                    if self.server.started:
                        return
                    await asyncio.sleep(0.01)

            await asyncio.wait_for(ready(), 3)
            self._check_startup()
            if not self.task.done():
                self._health = {"state": "running", "reason": "ready"}
        except asyncio.CancelledError:
            self._health = {"state": "failed", "reason": "startup_cancelled"}
            await self.stop()
            raise
        except Exception:
            if not self._accepting or self.daemon._stop_requested:
                await self.stop()
            else:
                self._health = {"state": "failed", "reason": failure_reason}

    def stop_admission(self):
        self._accepting = False
        if self._health["state"] not in ("failed", "disabled", "stopped"):
            self._health = {"state": "stopping", "reason": "stopping"}
        if self.runtime is not None:
            self.runtime.stop_admission()
        if self.activity_buffer is not None:
            self.activity_buffer.stop_admission()
        self.auth_lane.stop_admission()
        self.activity_lane.stop_admission()

    def _reclaim_resources(self):
        """Own late reclamation even if shutdown or its event loop has ended."""
        lanes = [self.auth_lane, self.activity_lane]
        if self.runtime is not None:
            lanes.append(self.runtime.lane)
        try:
            # Final token admission uses the store on the tool lane too. A
            # timed-out waiter does not mean that either lane's worker exited.
            while any(lane.active_count or lane.pending_count for lane in lanes):
                time.sleep(0.005)
            try:
                if self.listener is not None:
                    self.listener.close()
            finally:
                try:
                    if self.activity_buffer is not None:
                        self.activity_buffer.shutdown(timeout=2)
                        self.activity_buffer.wait_closed()
                finally:
                    if self.store is not None:
                        self.store.close()
        except Exception:
            self._resource_close_failed = True
            self._health = {"state": "failed", "reason": "resource_close_failed"}

    async def _finish_resources(self):
        if self._resource_thread is None:
            # One retained owner per service, never one detached task per call.
            # It must not depend on the stopped event loop to release the store.
            self._resource_thread = threading.Thread(
                target=self._reclaim_resources, name="mcp-resource-close", daemon=True
            )
            self._resource_thread.start()
        deadline = time.monotonic() + 0.25
        while self._resource_thread.is_alive():
            if time.monotonic() >= deadline:
                raise WorkerError("shutdown_timeout")
            await asyncio.sleep(0.005)
        if self._resource_close_failed:
            raise WorkerError("unavailable")

    async def _close(self):
        self.stop_admission()
        if self.server is not None:
            self.server.should_exit = True
        if self.task is not None and self.task is not asyncio.current_task():
            try:
                await asyncio.wait_for(asyncio.shield(self.task), 3)
            except asyncio.CancelledError:
                # A cancelled listener is finished, not a cancellation of this
                # cleanup task. Preserve genuine cleanup cancellation otherwise.
                if not self.task.cancelled():
                    raise
            except asyncio.TimeoutError:
                self.task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await self.task
        try:
            if self.runtime is not None:
                await self.runtime.close()
        finally:
            try:
                await self.auth_lane.close()
            finally:
                try:
                    await self.activity_lane.close()
                finally:
                    # Every lane can still own store locks after bounded draining.
                    # Reclaim off-loop only after their real completion, retaining
                    # the cleanup owner when this bounded await also expires.
                    await self._finish_resources()
        if self._health["state"] not in ("failed", "disabled"):
            self._health = {"state": "stopped", "reason": "stopped"}

    async def stop(self):
        if self._stop_task is None:
            self._stop_task = asyncio.create_task(self._close())
        await asyncio.shield(self._stop_task)
