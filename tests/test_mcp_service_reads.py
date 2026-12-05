"""Read-only monitoring contract; no daemon, transport or hardware is started."""

import asyncio
import importlib
import importlib.util
import threading
import time
from types import SimpleNamespace

from repeater.engine import RepeaterHandler
from repeater.airtime import AirtimeBudgets

import pytest


def worker_api():
    spec = importlib.util.find_spec("repeater.mcp")
    assert spec is not None, "bounded monitoring worker package is absent"
    assert importlib.util.find_spec("repeater.mcp.workers") is not None, (
        "bounded worker lane absent"
    )
    module = importlib.import_module("repeater.mcp.workers")
    return module.WorkerLane, module.WorkerError


@pytest.mark.asyncio
async def test_cancellation_holds_real_worker_admission_until_finished():
    WorkerLane, WorkerError = worker_api()
    entered, release, cancelled = threading.Event(), threading.Event(), threading.Event()
    lane = WorkerLane(1, 0, 0.15, name="mcp-test-held")

    def blocked(cancel_event, deadline):
        entered.set()
        while not release.wait(0.005):
            if cancel_event.is_set():
                cancelled.set()
        return 1

    task = asyncio.create_task(lane.run(blocked))
    try:
        for _ in range(200):
            if entered.is_set():
                break
            await asyncio.sleep(0.002)
        assert entered.is_set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        for _ in range(4):
            with pytest.raises(WorkerError) as error:
                await lane.run(lambda cancel_event, deadline: 2)
            assert error.value.code == "overloaded"
        assert await asyncio.wait_for(asyncio.sleep(0.01, result="responsive"), 0.1) == "responsive"
        assert cancelled.wait(0.05)
    finally:
        release.set()
        await lane.close()
    assert not any(t.name.startswith("mcp-test-held") for t in threading.enumerate())


def test_status_owner_only_reads_fixed_cached_scalars():
    handler = RepeaterHandler.__new__(RepeaterHandler)
    handler.config = {"repeater": {"mode": "invalid", "identity_key": "private", "latitude": 99}}
    handler.start_time = time.time() - 10
    handler._start_monotonic = time.monotonic() - 10
    handler.rx_count, handler.forwarded_count, handler.dropped_count = 7, 3, 4
    handler.airtime_budgets = AirtimeBudgets({})
    handler.airtime_budgets.default.record_tx(12.5)
    handler.airtime_budgets.default.record_rx(22.5)

    def fail(*args, **kwargs):
        raise AssertionError("broad/hardware read")

    handler.get_stats = handler.get_crc_error_count = handler.get_noise_floor = fail
    handler.airtime_budgets.node_stats = fail
    getter = getattr(handler, "get_monitoring_status", None)
    assert callable(getter), "narrow cached status seam absent"
    result = getter()
    assert result["mode"] == "forward"
    assert result["rx_count"] == 7 and result["forwarded_count"] == 3
    assert result["airtime"]["total_airtime_ms"] == 12.5
    assert result["airtime"]["total_rx_airtime_ms"] == 22.5
    assert 9 <= result["uptime_seconds"] <= 11
    assert "config" not in result and "latitude" not in result


def runtime_api():
    assert importlib.util.find_spec("repeater.mcp.runtime") is not None, "monitoring facade absent"
    module = importlib.import_module("repeater.mcp.runtime")
    return module.MCPRuntime, module.RuntimeReadError


def monitoring_settings(**limits):
    defaults = dict(
        max_concurrent_calls=1,
        max_pending_calls=1,
        request_timeout_seconds=1,
        max_rows=50,
        max_history_hours=168,
        max_response_bytes=65536,
    )
    defaults.update(limits)
    return SimpleNamespace(
        limits=SimpleNamespace(**defaults),
        permissions=SimpleNamespace(monitoring=True),
        public_url="",
    )


def synthetic_daemon():
    handler = RepeaterHandler.__new__(RepeaterHandler)
    handler.config = {
        "repeater": {
            "mode": "monitor",
            "node_name": "Synthetic node",
            "identity_key": "do-not-export",
            "latitude": 99,
        }
    }
    handler.start_time = time.time() - 60
    handler._start_monotonic = time.monotonic() - 60
    handler.rx_count, handler.forwarded_count, handler.dropped_count = 7, 3, 4
    handler.airtime_budgets = AirtimeBudgets({})
    handler.storage = None
    return SimpleNamespace(
        repeater_handler=handler,
        config=handler.config,
        radio_status="degraded",
        radio_error="do-not-export",
        _stop_requested=False,
        local_identity=SimpleNamespace(get_public_key=lambda: bytes.fromhex("ab" * 32)),
    )


@pytest.mark.asyncio
async def test_runtime_status_envelope_uses_narrow_owner_and_safe_fields():
    MCPRuntime, _ = runtime_api()
    daemon = synthetic_daemon()
    daemon.repeater_handler.get_stats = lambda: (_ for _ in ()).throw(AssertionError("broad read"))
    runtime = MCPRuntime(daemon, monitoring_settings())
    try:
        result = await runtime.call("get_repeater_status", {})
    finally:
        await runtime.close()
    assert result["source"] == {"public_key": "ab" * 32, "name": "Synthetic node"}
    assert result["availability"] == "available" and result["data_source"] == "runtime-cache"
    assert result["observed_at"] is None
    assert result["generated_at"].endswith("Z")
    assert result["data"]["mode"] == "monitor" and result["data"]["rx_count"] == 7
    assert result["data"]["radio_state"] == "degraded"
    assert "do-not-export" not in str(result) and "latitude" not in str(result)
    assert "version" in result["data"]


@pytest.mark.asyncio
async def test_authorization_deadline_is_enforced_before_domain_access():
    MCPRuntime, RuntimeReadError = runtime_api()
    daemon = synthetic_daemon()
    accessed = []
    daemon.repeater_handler.get_monitoring_status = lambda: accessed.append(True) or {}
    runtime = MCPRuntime(daemon, monitoring_settings(request_timeout_seconds=0.05))

    async def stalled_authorize():
        await asyncio.sleep(10)

    try:
        with pytest.raises(RuntimeReadError) as error:
            await asyncio.wait_for(runtime.call("get_repeater_status", {}, stalled_authorize), 0.3)
        assert error.value.code == "timeout"
        assert not accessed
    finally:
        await runtime.close()


@pytest.mark.asyncio
async def test_queued_authorization_is_rechecked_before_any_domain_read():
    MCPRuntime, RuntimeReadError = runtime_api()
    daemon = synthetic_daemon()
    accessed = []
    daemon.repeater_handler.get_monitoring_status = lambda: accessed.append(True) or {}
    runtime = MCPRuntime(daemon, monitoring_settings())
    entered, release = threading.Event(), threading.Event()
    allowed = True
    checks = []

    async def authorize():
        checks.append(allowed)
        return allowed

    def occupy(cancel_event, deadline):
        entered.set()
        release.wait(0.5)

    occupied = asyncio.create_task(runtime.lane.run(occupy))
    try:
        for _ in range(100):
            if entered.is_set():
                break
            await asyncio.sleep(0.002)
        assert entered.is_set()
        pending = asyncio.create_task(runtime.call("get_repeater_status", {}, authorize))
        for _ in range(100):
            if runtime.lane.pending_count:
                break
            await asyncio.sleep(0.002)
        assert runtime.lane.pending_count == 1
        allowed = False
        release.set()
        await occupied
        with pytest.raises(RuntimeReadError) as error:
            await pending
        assert error.value.code == "forbidden"
        assert checks == [True, False] and not accessed
    finally:
        release.set()
        await runtime.close()


@pytest.mark.asyncio
async def test_timeout_of_queued_caller_retains_pending_admission_until_real_exit():
    WorkerLane, WorkerError = worker_api()
    lane = WorkerLane(1, 1, 0.05, name="mcp-pending-held")
    entered, release = threading.Event(), threading.Event()
    executed = []

    def occupy(cancel_event, deadline):
        entered.set()
        release.wait(0.5)

    first = asyncio.create_task(lane.run(occupy))
    try:
        while not entered.is_set():
            await asyncio.sleep(0.002)
        queued = asyncio.create_task(lane.run(lambda cancel_event, deadline: executed.append(True)))
        for task in (first, queued):
            with pytest.raises(WorkerError) as error:
                await task
            assert error.value.code == "timeout"
        assert lane.active_count == 1 and lane.pending_count == 1
        for _ in range(3):
            with pytest.raises(WorkerError) as error:
                await lane.run(lambda cancel_event, deadline: None)
            assert error.value.code == "overloaded"
    finally:
        release.set()
        await lane.close()
    assert not executed
    with pytest.raises(WorkerError) as error:
        await lane.run(lambda cancel_event, deadline: None)
    assert error.value.code == "unavailable"


@pytest.mark.asyncio
async def test_shutdown_signals_cooperative_workers_and_joins_owned_threads():
    WorkerLane, _ = worker_api()
    lane = WorkerLane(2, 1, 0.2, name="mcp-cooperative-stop")
    started = [threading.Event(), threading.Event()]
    stopped = [threading.Event(), threading.Event()]

    def cooperate(index):
        def operation(cancel_event, deadline):
            started[index].set()
            cancel_event.wait(1)
            stopped[index].set()

        return operation

    tasks = [asyncio.create_task(lane.run(cooperate(i))) for i in range(2)]
    try:
        for _ in range(100):
            if all(event.is_set() for event in started):
                break
            await asyncio.sleep(0.002)
        assert all(event.is_set() for event in started)
        await asyncio.wait_for(lane.close(), 0.4)
        await asyncio.gather(*tasks)
        assert all(event.is_set() for event in stopped)
        assert not any(t.name.startswith("mcp-cooperative-stop") for t in threading.enumerate())
    finally:
        await lane.close()


@pytest.mark.asyncio
async def test_runtime_stop_admission_does_not_start_new_authorization_work():
    MCPRuntime, RuntimeReadError = runtime_api()
    runtime = MCPRuntime(synthetic_daemon(), monitoring_settings())
    checked = []

    async def authorize():
        checked.append(True)
        return True

    runtime.stop_admission()
    try:
        with pytest.raises(RuntimeReadError) as error:
            await runtime.call("get_repeater_status", {}, authorize)
        assert error.value.code == "unavailable" and not checked
    finally:
        await runtime.close()


@pytest.mark.asyncio
async def test_status_with_long_unicode_public_name_still_reserves_transport_headroom():
    import json

    MCPRuntime, _ = runtime_api()
    daemon = synthetic_daemon()
    daemon.config["repeater"]["node_name"] = "📻" * 128
    runtime = MCPRuntime(daemon, monitoring_settings(max_response_bytes=3072))
    try:
        result = await runtime.call("get_repeater_status", {})
    finally:
        await runtime.close()
    assert len(json.dumps(result).encode()) < 1024
    assert result["source"]["public_key"] == "ab" * 32
    assert result["data"]["mode"] == "monitor" and result["truncated"]


@pytest.mark.asyncio
async def test_stop_during_queued_authorization_prevents_domain_read():
    MCPRuntime, RuntimeReadError = runtime_api()
    daemon = synthetic_daemon()
    accessed = []
    daemon.repeater_handler.get_monitoring_status = lambda: accessed.append(True) or {}
    runtime = MCPRuntime(daemon, monitoring_settings())
    checking, release = asyncio.Event(), asyncio.Event()
    checks = []

    async def authorize():
        checks.append(True)
        if len(checks) == 2:
            checking.set()
            await release.wait()
        return True

    task = asyncio.create_task(runtime.call("get_repeater_status", {}, authorize))
    try:
        await asyncio.wait_for(checking.wait(), 0.3)
        runtime.stop_admission()
        release.set()
        with pytest.raises(RuntimeReadError):
            await task
        assert not accessed
    finally:
        release.set()
        await runtime.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("requested", [1001, 2000])
async def test_row_limit_above_configured_release_ceiling_is_rejected_before_read(requested):
    MCPRuntime, RuntimeReadError = runtime_api()
    daemon = synthetic_daemon()
    selected = []

    def readings(*, names, limit):
        selected.append(limit)
        return {"readings": [], "selection_complete": True}

    daemon.sensor_manager = SimpleNamespace(get_monitoring_readings=readings)
    runtime = MCPRuntime(daemon, monitoring_settings(max_rows=200))
    try:
        with pytest.raises(RuntimeReadError) as error:
            await runtime.call("get_sensor_readings", {"limit": requested})
        assert error.value.code == "invalid_arguments"
    finally:
        await runtime.close()
    assert selected == []
