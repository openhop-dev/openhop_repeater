"""Socket-free MCP startup ownership regressions using real workers/store locks."""

import asyncio
import contextlib
import fcntl
import os
import threading
import time
from types import SimpleNamespace

import pytest

from repeater.mcp.config import parse_settings
from repeater.mcp.service import MCPService
from repeater.mcp.tokens import MCPTokenStore
from repeater.mcp.workers import WorkerError
import repeater.mcp.service as service_module


def harness(monkeypatch, tmp_path, *, stop_at=None, ready=True):
    config = {
        "http": {"enabled": False},
        "storage": {"storage_dir": str(tmp_path)},
        "mcp": {
            "enabled": True,
            "host": "127.0.0.1",
            "port": 48123,
            "public_url": "http://127.0.0.1:48123/mcp",
            "limits": {"auth_request_timeout_seconds": 1},
        },
    }
    daemon = SimpleNamespace(config=config, _stop_requested=False)
    state = SimpleNamespace(
        daemon=daemon,
        events=[],
        listeners=[],
        stores=[],
        servers=[],
        release=threading.Event(),
        entered=threading.Event(),
        block=None,
        ready=asyncio.Event(),
        serving=asyncio.Event(),
        serve_exit=asyncio.Event(),
        serve_error=None,
    )
    if ready:
        state.ready.set()

    def gate(stage):
        if state.block == stage:
            state.entered.set()
            if not state.release.wait(3):
                raise RuntimeError("synthetic gate did not release")

    class Listener:
        def __init__(self, *args):
            self.fd = os.open(tmp_path / "synthetic-listener", os.O_CREAT | os.O_RDWR, 0o600)
            self.closed = False
            state.listeners.append(self)
            gate("socket")

        def setsockopt(self, *args):
            pass

        def bind(self, *args):
            gate("bind")
            state.events.append("bound")
            if stop_at == "bind":
                daemon._stop_requested = True

        def listen(self, *args):
            state.events.append("listen")

        def setblocking(self, *args):
            gate("bind_tail")

        def close(self):
            if not self.closed:
                os.close(self.fd)
                self.closed = True
                state.events.append("listener_closed")

    def store_factory(*args, **kwargs):
        gate("store")
        store = MCPTokenStore(*args, **kwargs)
        state.stores.append(store)
        if stop_at == "store":
            daemon._stop_requested = True
        return store

    class Runtime:
        def __init__(self, *args):
            self.lane = SimpleNamespace(active_count=0, pending_count=0)
            state.events.append("runtime_created")

        def stop_admission(self):
            pass

        async def close(self):
            state.events.append("runtime_closed")

    class Server:
        def __init__(self, *args):
            self.started = False
            self.should_exit = False
            state.servers.append(self)

        async def serve(self, **kwargs):
            state.serving.set()
            while not state.ready.is_set() and not self.should_exit:
                await asyncio.sleep(0.001)
            if not self.should_exit:
                self.started = True
                state.events.append("server_started")
            while not self.should_exit and not state.serve_exit.is_set():
                await asyncio.sleep(0.001)
            if state.serve_error is not None:
                raise state.serve_error

    socket = service_module.socket
    monkeypatch.setattr(
        service_module,
        "socket",
        SimpleNamespace(
            AF_INET=socket.AF_INET,
            AF_INET6=socket.AF_INET6,
            SOL_SOCKET=socket.SOL_SOCKET,
            SO_REUSEADDR=socket.SO_REUSEADDR,
            SOCK_STREAM=socket.SOCK_STREAM,
            socket=Listener,
        ),
    )
    monkeypatch.setattr(service_module, "MCPTokenStore", store_factory, raising=False)
    monkeypatch.setattr(service_module, "MCPRuntime", Runtime)
    monkeypatch.setattr(
        service_module,
        "MCPApplication",
        lambda *args, **kwargs: SimpleNamespace(
            app=None, activity_buffer=kwargs["activity_buffer"]
        ),
    )
    monkeypatch.setattr(service_module, "EmbeddedServer", Server)
    state.service = MCPService(daemon, parse_settings(config))
    return state


@pytest.mark.asyncio
@pytest.mark.parametrize("stop_at", [None, "store"])
async def test_token_profile_constructs_and_owns_only_agent_state(monkeypatch, tmp_path, stop_at):
    state = harness(monkeypatch, tmp_path, stop_at=stop_at)
    try:
        await state.service.start()
        assert len(state.stores) == 1
        assert isinstance(state.service.store, MCPTokenStore)
        assert not (tmp_path / "mcp" / "oauth.sqlite3").exists()
        if stop_at is None:
            assert state.service.health()["state"] == "running"
        else:
            assert "runtime_created" not in state.events
            assert state.service.activity_buffer is None, (
                "cancelled startup must not start new history ownership"
            )
        await state.service.stop()
        assert_released(state)
    finally:
        await cleanup(state)


async def cleanup(state):
    state.release.set()
    # Last-resort fixture cleanup must not hide the ownership assertions above.
    with contextlib.suppress(Exception, asyncio.CancelledError):
        await state.service.stop()
    with contextlib.suppress(Exception, asyncio.CancelledError):
        await state.service.auth_lane.close()
    with contextlib.suppress(Exception, asyncio.CancelledError):
        await state.service.activity_lane.close()
    for listener in state.listeners:
        listener.close()
    for store in state.stores:
        store.close()


def assert_released(state):
    assert all(listener.closed for listener in state.listeners)
    assert all(store._closed for store in state.stores)
    for lane in (state.service.auth_lane, state.service.activity_lane):
        assert lane.active_count == 0 and lane.pending_count == 0
    assert state.service.task is None or state.service.task.done()
    if state.service.activity_buffer is not None:
        assert state.service.activity_buffer.wait_closed(0)
        assert (
            state.service.application is None
            or state.service.application.activity_buffer is state.service.activity_buffer
        )
    assert not any(
        thread.name.startswith(("mcp-auth", "mcp-activity")) for thread in threading.enumerate()
    )
    for store in state.stores:
        fd = os.open(store.directory / store.LOCK_NAME, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)


@pytest.mark.asyncio
@pytest.mark.parametrize("stage", ["bind", "store"])
async def test_stop_during_creation_never_advances_startup(monkeypatch, tmp_path, stage):
    state = harness(monkeypatch, tmp_path, stop_at=stage)
    try:
        await state.service.start()
        assert "runtime_created" not in state.events
        assert not state.servers
        if stage == "bind":
            assert "listen" not in state.events
        assert state.service.health()["state"] != "running"
        await state.service.stop()
        assert_released(state)
    finally:
        await cleanup(state)


@pytest.mark.asyncio
async def test_stop_during_readiness_cannot_publish_running(monkeypatch, tmp_path):
    state = harness(monkeypatch, tmp_path, ready=False)
    task = asyncio.create_task(state.service.start())
    try:
        await asyncio.wait_for(state.serving.wait(), 0.5)
        state.daemon._stop_requested = True
        state.ready.set()
        await asyncio.wait_for(task, 0.5)
        assert state.service.health()["state"] != "running"
        await state.service.stop()
        assert_released(state)
    finally:
        await cleanup(state)
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
@pytest.mark.parametrize("stage", ["socket", "bind", "bind_tail", "store"])
@pytest.mark.parametrize("abandon", ["cancel", "timeout", "stop"])
async def test_abandoned_startup_releases_late_owned_resources(
    monkeypatch, tmp_path, stage, abandon
):
    state = harness(monkeypatch, tmp_path)
    state.block = stage
    task = asyncio.create_task(state.service.start())
    stopping = None
    try:
        for _ in range(500):
            if state.entered.is_set():
                break
            await asyncio.sleep(0.001)
        assert state.entered.is_set(), "startup worker must reach the gated creation boundary"
        if abandon == "timeout":
            await asyncio.sleep(1.05)
        elif abandon == "cancel":
            task.cancel()
            await asyncio.sleep(0.01)
        else:
            stopping = asyncio.create_task(state.service.stop())
            await asyncio.sleep(0.01)
            assert state.service.health() == {"state": "stopping", "reason": "stopping"}
        state.release.set()
        if abandon == "cancel":
            with pytest.raises(asyncio.CancelledError):
                await task
            assert state.service.health() == {"state": "failed", "reason": "startup_cancelled"}
        else:
            await asyncio.wait_for(task, 0.5)
        await state.service.stop()
        if stopping is not None:
            await stopping
        assert state.service.health()["state"] != "running"
        assert "runtime_created" not in state.events
        if stage == "socket":
            assert "bound" not in state.events
        assert_released(state)
    finally:
        state.release.set()
        await cleanup(state)
        await asyncio.gather(task, return_exceptions=True)
        if stopping is not None:
            await asyncio.gather(stopping, return_exceptions=True)


@pytest.mark.asyncio
async def test_initializer_finishing_after_shutdown_bound_releases_all_startup_ownership(
    monkeypatch, tmp_path
):
    state = harness(monkeypatch, tmp_path)
    state.block = "store"
    try:
        await state.service.start()
        assert state.entered.is_set()
        with pytest.raises(WorkerError) as error:
            await state.service.stop()
        assert error.value.code == "shutdown_timeout"
        state.release.set()
        # Generous for slow CI runners: a late thread would also fail the tests after this one.
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if (
                state.stores
                and state.stores[0]._closed
                and not any(thread.name.startswith("mcp-auth") for thread in threading.enumerate())
            ):
                break
            await asyncio.sleep(0.001)
        assert state.stores, "the late initializer must actually finish, not merely be cancelled"
        assert_released(state)
    finally:
        await cleanup(state)


@pytest.mark.asyncio
@pytest.mark.parametrize("stopped", ["daemon", "service"])
async def test_already_stopped_service_allocates_no_startup_resources(
    monkeypatch, tmp_path, stopped
):
    state = harness(monkeypatch, tmp_path)
    if stopped == "daemon":
        state.daemon._stop_requested = True
    else:
        state.service.stop_admission()
    try:
        await state.service.start()
        await state.service.stop()
        assert not state.listeners and not state.stores and not state.servers
        assert_released(state)
    finally:
        await cleanup(state)


@pytest.mark.asyncio
async def test_unexpected_listener_cancellation_still_releases_owned_resources(
    monkeypatch, tmp_path
):
    state = harness(monkeypatch, tmp_path)
    try:
        await state.service.start()
        assert state.service.health()["state"] == "running"
        state.service.task.cancel()
        await asyncio.gather(state.service.task, return_exceptions=True)
        await state.service.stop()
        assert state.service.health() == {"state": "failed", "reason": "listener_stopped"}
        assert_released(state)
    finally:
        await cleanup(state)


@pytest.mark.asyncio
async def test_cancel_during_readiness_preserves_cancellation_and_cleans(monkeypatch, tmp_path):
    state = harness(monkeypatch, tmp_path, ready=False)
    task = asyncio.create_task(state.service.start())
    try:
        await asyncio.wait_for(state.serving.wait(), 0.5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert state.service.health() == {"state": "failed", "reason": "startup_cancelled"}
        assert_released(state)
    finally:
        await cleanup(state)
        await asyncio.gather(task, return_exceptions=True)


@pytest.mark.asyncio
async def test_stop_is_idempotent_and_preserves_failure_reason(monkeypatch, tmp_path):
    state = harness(monkeypatch, tmp_path)
    state.service._health = {"state": "failed", "reason": "auth_state_unavailable"}
    try:
        state.service.stop_admission()
        await asyncio.gather(state.service.stop(), state.service.stop())
        await state.service.stop()
        assert state.service.health() == {"state": "failed", "reason": "auth_state_unavailable"}
        assert_released(state)
    finally:
        await cleanup(state)


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [RuntimeError("listener exploded"), SystemExit(1)])
async def test_unexpected_listener_exception_after_running_reclaims_resources(
    monkeypatch, tmp_path, error
):
    state = harness(monkeypatch, tmp_path)
    try:
        await state.service.start()
        assert state.service.health() == {"state": "running", "reason": "ready"}
        state.serve_error = error
        state.serve_exit.set()
        await asyncio.wait_for(state.service.task, 2)
        assert state.service._stop_task is not None
        await asyncio.wait_for(asyncio.shield(state.service._stop_task), 2)
        assert state.service.health() == {"state": "failed", "reason": "listener_failed"}
        assert "runtime_closed" in state.events
        assert_released(state)
        await state.service.stop()
        assert state.service.health() == {"state": "failed", "reason": "listener_failed"}
    finally:
        await cleanup(state)


@pytest.mark.asyncio
async def test_unexpected_listener_clean_exit_after_running_reclaims_resources(
    monkeypatch, tmp_path
):
    state = harness(monkeypatch, tmp_path)
    try:
        await state.service.start()
        assert state.service.health() == {"state": "running", "reason": "ready"}
        state.serve_exit.set()
        await asyncio.wait_for(state.service.task, 2)
        assert state.service._stop_task is not None
        await asyncio.wait_for(asyncio.shield(state.service._stop_task), 2)
        assert state.service.health() == {"state": "failed", "reason": "listener_stopped"}
        assert "runtime_closed" in state.events
        assert_released(state)
    finally:
        await cleanup(state)
