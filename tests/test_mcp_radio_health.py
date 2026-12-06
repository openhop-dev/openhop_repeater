"""Loaded driver caches and accepted sampler observations; no hardware access."""

import json
import os
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from repeater.mcp.diagnostics import snapshot


START = 1_700_000_000.125
END = 1_700_000_060.625


def single_daemon(endpoint, **handler_fields):
    return SimpleNamespace(
        dispatcher=SimpleNamespace(radio=SimpleNamespace(_radio=endpoint)),
        repeater_handler=SimpleNamespace(storage=None, **handler_fields),
        radio_stack_meta={"radio_ids": ["loaded"], "default_radio": "loaded"},
        # Neither boot labels nor desired settings identify the loaded driver.
        config={"radio_type": "pending-private-marker", "radios": [{"id": "pending"}]},
    )


def read(daemon):
    return snapshot(
        daemon,
        start_timestamp=START,
        end_timestamp=END,
        cancel_event=threading.Event(),
        deadline=time.monotonic() + 3,
    )


def runtime(daemon):
    return read(daemon)["radios"][0]["runtime"]


def test_loaded_tcp_identity_never_turns_socket_token_or_begin_into_auth_readiness():
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio

    endpoint = object.__new__(TCPLoRaRadio)
    endpoint.__dict__.update(
        _initialized=True,
        _sock=object(),
        token="private-marker",
        _rf_reconnecting=False,
    )
    daemon = single_daemon(endpoint)
    result = runtime(daemon)
    assert result["driver"] == {
        "radio_type": "modem_tcp",
        "implementation": "TCPLoRaRadio",
        "basis": "loaded-driver-type",
    }
    assert result["initialized"] is True
    connection = result["connection"]
    assert connection["connected"] is None
    assert connection["transport_open"] is None
    assert connection["transport_basis"] == "tcp-socket-present-unverified"
    assert connection["auth_ready"] is None
    assert connection["auth_state"] == "unknown"
    assert connection["reason_code"] == "readiness_unknown"
    assert connection["reason_basis"] == "tcp-auth-not-cached"
    assert connection["changed_at"] is None
    assert connection["age_seconds"] is None
    assert result["observed_at"] is None
    assert "private-marker" not in json.dumps(result, allow_nan=False)


def test_usb_disconnect_and_recovery_use_accepted_event_not_persistent_initialized_flag():
    from openhop_core.hardware.usb_radio import USBLoRaRadio

    endpoint = object.__new__(USBLoRaRadio)
    accepted = threading.Event()
    accepted.set()
    endpoint.__dict__.update(
        _initialized=True,
        _connected_event=accepted,
        _serial=SimpleNamespace(is_open=True),
        _rf_reconnecting=False,
    )
    daemon = single_daemon(endpoint)
    first = runtime(daemon)["connection"]
    assert first["connected"] is True
    assert first["auth_state"] == "not_applicable"
    assert first["reason_code"] == "readiness_unknown"
    accepted.clear()
    disconnected = runtime(daemon)
    assert disconnected["initialized"] is True
    assert disconnected["connection"]["connected"] is False
    assert disconnected["connection"]["reason_code"] == "disconnected"
    assert disconnected["connection"]["reason_basis"] == "connected-event-cache"
    endpoint._rf_reconnecting = True
    recovering = runtime(daemon)["connection"]
    assert recovering["reconnecting"] is True
    assert recovering["reason_code"] == "reconnecting"
    assert recovering["reason_basis"] == "rf-reconnecting-cache"
    endpoint._rf_reconnecting = False
    accepted.set()
    recovered = runtime(daemon)["connection"]
    assert recovered["connected"] is True
    assert recovered["reconnecting"] is False
    assert recovered["reason_code"] == "readiness_unknown"
    for connection in (first, disconnected["connection"], recovering, recovered):
        assert connection["changed_at"] is None
        assert connection["age_seconds"] is None
    # Reads must not invent a transition observation or mutate driver state.
    assert runtime(daemon)["connection"] == recovered


@pytest.mark.parametrize("legacy", [False, True], ids=["kiss-modem", "legacy-kiss"])
def test_kiss_connection_and_configuration_are_distinct_cached_evidence(legacy):
    from openhop_core.hardware.kiss_modem_wrapper import KissModemWrapper
    from openhop_core.hardware.kiss_serial_wrapper import KissSerialWrapper

    cls = KissSerialWrapper if legacy else KissModemWrapper
    endpoint = object.__new__(cls)
    reconnecting = threading.Event()
    endpoint.__dict__.update(
        is_connected=True,
        is_configured=False,
        serial_conn=SimpleNamespace(is_open=True),
        _degraded=False,
        _degraded_reason="/private-marker: raw exception must never escape",
        _reconnecting_event=reconnecting,
        _shutting_down=False,
    )
    if legacy:
        endpoint.kiss_mode_active = False
    daemon = single_daemon(endpoint)
    initial = runtime(daemon)
    assert initial["driver"]["radio_type"] == "kiss"
    assert initial["driver"]["implementation"] == cls.__name__
    assert initial["connection"]["connected"] is True
    assert initial["connection"]["configured"] is False
    assert initial["connection"]["auth_state"] == "not_applicable"
    assert initial["connection"]["reason_code"] == "initialization_incomplete"
    assert initial["connection"]["reason_basis"] == "configured-cache"
    endpoint.is_configured = True
    if legacy:
        pending_mode = runtime(daemon)["connection"]
        assert pending_mode["kiss_mode_active"] is False
        assert pending_mode["reason_code"] == "initialization_incomplete"
        assert pending_mode["reason_basis"] == "kiss-mode-cache"
        endpoint.kiss_mode_active = True
    assert runtime(daemon)["connection"]["reason_code"] == "readiness_unknown"
    endpoint._degraded = True
    degraded = runtime(daemon)["connection"]
    assert degraded["reason_code"] == "link_degraded"
    assert degraded["reason_basis"] == "degraded-cache"
    reconnecting.set()
    recovering = runtime(daemon)["connection"]
    assert recovering["reconnecting"] is True
    assert recovering["reason_code"] == "reconnecting"
    assert recovering["reason_basis"] == "reconnecting-event-cache"
    endpoint._shutting_down = True
    assert runtime(daemon)["connection"]["reason_code"] == "shutting_down"
    endpoint._shutting_down = False
    endpoint._degraded = False
    reconnecting.clear()
    endpoint.serial_conn.is_open = False
    closed = runtime(daemon)["connection"]
    assert closed["transport_open"] is False
    assert closed["reason_code"] == "transport_closed"
    assert closed["reason_basis"] == "serial-instance-cache"
    assert "private-marker" not in json.dumps(read(daemon), allow_nan=False)


@pytest.mark.parametrize("ch341", [False, True], ids=["native-spi", "ch341-spi"])
def test_sx1262_spi_handle_is_not_chip_or_link_readiness(ch341):
    from openhop_core.hardware.sx1262_wrapper import SX1262Radio

    transport_class = type(
        "CH341SPITransport" if ch341 else "SPIDevTransport",
        (),
        {
            "__module__": "openhop_core.hardware.transports."
            + ("ch341_spi_transport" if ch341 else "spidev_transport")
        },
    )
    transport = transport_class()
    transport._is_open = True
    endpoint = object.__new__(SX1262Radio)
    endpoint.__dict__.update(_initialized=False, _shutting_down=False, _spi_transport=transport)
    daemon = single_daemon(endpoint)
    initial = runtime(daemon)
    assert initial["driver"]["radio_type"] == ("sx1262_ch341" if ch341 else "sx1262")
    assert initial["connection"]["transport_open"] is True
    assert initial["connection"]["transport_basis"] == "spi-handle-cache"
    assert initial["connection"]["auth_state"] == "not_applicable"
    assert initial["connection"]["reason_code"] == "initialization_incomplete"
    assert initial["connection"]["reason_basis"] == "initialized-cache"
    endpoint._initialized = True
    assert runtime(daemon)["connection"]["reason_code"] == "readiness_unknown"
    assert runtime(daemon)["connection"]["connected"] is None
    transport._is_open = False
    assert runtime(daemon)["connection"]["reason_code"] == "transport_closed"
    endpoint._shutting_down = True
    assert runtime(daemon)["connection"]["reason_code"] == "shutting_down"


def test_unknown_null_and_boot_only_endpoints_keep_health_unknown_and_identifiers_private():
    from repeater.config import NullRadio

    cls = type("private-marker", (), {"__module__": "private-marker"})
    custom = cls()
    custom.__dict__.update(
        _initialized=True, _rf_reconnecting=True, _degraded_reason="private-marker"
    )
    result = runtime(single_daemon(custom))
    assert result["driver"] == {
        "radio_type": None,
        "implementation": None,
        "basis": "unknown-driver",
    }
    assert result["connection"]["auth_state"] == "unknown"
    assert result["connection"]["reason_code"] == "readiness_unknown"
    assert result["connection"]["reconnecting"] is None
    null = runtime(single_daemon(NullRadio()))
    assert null["driver"]["radio_type"] == "none"
    assert null["connection"]["auth_state"] == "unknown"
    assert null["connection"]["reason_code"] == "cache_unavailable"
    assert null["connection"]["reason_basis"] == "null-radio"
    daemon = single_daemon(None)
    daemon.dispatcher = None
    boot = runtime(daemon)
    assert boot["driver"]["radio_type"] is None
    assert boot["connection"]["reason_code"] == "cache_unavailable"
    assert boot["connection"]["reason_basis"] == "boot-metadata-only"
    assert "private-marker" not in json.dumps([result, null, boot], allow_nan=False)


class SamplePort:
    """The sampler's only I/O boundary: a deterministic in-memory radio."""

    frequency = 915_000_000
    bandwidth = 125_000
    spreading_factor = 7
    coding_rate = 5
    preamble_length = 17
    tx_power = 14

    def __init__(self, *samples):
        self.samples = list(samples)
        self.reads = 0

    def set_rx_callback(self, callback):
        self.callback = callback

    def get_noise_floor(self):
        self.reads += 1
        sample = self.samples.pop(0)
        if isinstance(sample, Exception):
            raise sample
        return sample


class SampleStorage:
    def __init__(self):
        self.records = []

    def record_noise_floor(self, value, radio_id, *, publish):
        self.records.append((value, radio_id, publish))

    def close(self):
        pass


class Clock:
    wall = START
    monotonic_now = 100.0

    def time(self):
        return self.wall

    def monotonic(self):
        return self.monotonic_now


def sampler(monkeypatch, *ports):
    from openhop_core.rf_fabric import FabricRadio
    import repeater.engine as engine
    import repeater.mcp.diagnostics as diagnostics

    radio = (
        ports[0]
        if len(ports) == 1
        else FabricRadio(radios=[(port, f"radio-{index}") for index, port in enumerate(ports)])
    )
    clock = Clock()
    store = SampleStorage()
    monkeypatch.setattr(engine, "time", clock)
    monkeypatch.setattr(diagnostics, "time", clock)
    monkeypatch.setattr(engine, "StorageCollector", lambda *args, **kwargs: store)
    monkeypatch.setattr(engine.RepeaterHandler, "_start_background_tasks", lambda self: None)
    dispatcher = SimpleNamespace(radio=radio, local_identity=None)
    handler = engine.RepeaterHandler(
        {"radio": {"frequency": 915_000_000, "bandwidth": 125_000}}, dispatcher, 0xAB
    )
    daemon = SimpleNamespace(
        dispatcher=dispatcher,
        repeater_handler=handler,
        radio_stack_meta={"radio_ids": ["loaded"] if len(ports) == 1 else []},
    )
    return handler, daemon, clock


@pytest.mark.asyncio
async def test_success_then_failure_retains_matching_sample_value_and_producer_time(monkeypatch):
    port = SamplePort(-118.25, RuntimeError("private-marker"))
    handler, daemon, clock = sampler(monkeypatch, port)
    await handler._record_noise_floor_async()
    clock.monotonic_now = 107.5
    first = runtime(daemon)["noise_floor"]
    assert first == {
        "dbm": -118.25,
        "observed_at": "2023-11-14T22:13:20.125000Z",
        "age_seconds": 7.5,
        "basis": "accepted-sampler-cache",
    }
    observation = handler._cached_noise_floor_observations[None]
    assert observation == {"dbm": -118.25, "observed_at": START, "observed_monotonic": 100.0}
    handler.last_noise_measurement = START + 1000
    port._last_sample_check = START + 2000
    clock.wall = START + 50
    clock.monotonic_now = 120.25
    await handler._record_noise_floor_async()
    assert handler._cached_noise_floor_observations[None] is observation
    assert handler._cached_noise_floor == -118.25
    assert runtime(daemon)["noise_floor"] == {**first, "age_seconds": 20.25}
    assert runtime(daemon)["noise_floor"] == {**first, "age_seconds": 20.25}
    assert handler.storage.records == [(-118.25, None, True)]
    assert port.reads == 2
    assert "private-marker" not in json.dumps(read(daemon), allow_nan=False)


@pytest.mark.parametrize(
    "invalid",
    [None, float("nan"), float("inf"), float("-inf"), True, "private-marker", object(), 10**1000],
    ids=["missing", "nan", "infinite", "negative-infinite", "bool", "text", "object", "huge-int"],
)
@pytest.mark.asyncio
async def test_invalid_samples_never_create_or_refresh_an_observation(monkeypatch, invalid):
    port = SamplePort(invalid, -118.5, invalid)
    handler, daemon, clock = sampler(monkeypatch, port)
    await handler._record_noise_floor_async()
    assert handler._cached_noise_floor_observations == {}
    assert handler._cached_noise_floor is None
    assert runtime(daemon)["noise_floor"]["dbm"] is None
    assert runtime(daemon)["noise_floor"]["observed_at"] is None
    assert handler.storage.records == []
    clock.wall = START + 1.5
    clock.monotonic_now = 101.5
    await handler._record_noise_floor_async()
    observation = handler._cached_noise_floor_observations[None]
    clock.wall = START + 40
    clock.monotonic_now = 140.0
    await handler._record_noise_floor_async()
    assert handler._cached_noise_floor_observations[None] is observation
    assert handler._cached_noise_floor == -118.5
    assert runtime(daemon)["noise_floor"] == {
        "dbm": -118.5,
        "observed_at": "2023-11-14T22:13:21.625000Z",
        "age_seconds": 38.5,
        "basis": "accepted-sampler-cache",
    }
    assert handler.storage.records == [(-118.5, None, True)]


@pytest.mark.asyncio
async def test_per_radio_samples_keep_independent_clocks_and_prune_only_retired_ids(monkeypatch):
    first = SamplePort(-118.0, -117.0, None, -116.0)
    second = SamplePort(-103.0, None)
    handler, daemon, clock = sampler(monkeypatch, first, second)
    first_read = first.get_noise_floor
    second_read = second.get_noise_floor
    first_times = iter(
        [(START + 0.25, 100.25), (START + 10, 110.0), (START + 20, 120.0), (START + 30, 130.0)]
    )
    second_times = iter([(START + 1.75, 101.75), (START + 11, 111.0)])

    def timed_read(original, times):
        value = original()
        clock.wall, clock.monotonic_now = next(times)
        return value

    monkeypatch.setattr(first, "get_noise_floor", lambda: timed_read(first_read, first_times))
    monkeypatch.setattr(second, "get_noise_floor", lambda: timed_read(second_read, second_times))
    await handler._record_noise_floor_async()
    before = handler._cached_noise_floor_observations
    clock.monotonic_now = 105.0
    rows = read(daemon)["radios"]
    assert rows[0]["runtime"]["noise_floor"] == {
        "dbm": -118.0,
        "observed_at": "2023-11-14T22:13:20.375000Z",
        "age_seconds": 4.75,
        "basis": "accepted-sampler-cache",
    }
    assert rows[1]["runtime"]["noise_floor"] == {
        "dbm": -103.0,
        "observed_at": "2023-11-14T22:13:21.875000Z",
        "age_seconds": 3.25,
        "basis": "accepted-sampler-cache",
    }
    await handler._record_noise_floor_async()
    after = handler._cached_noise_floor_observations
    assert after is not before
    assert before["radio-0"]["dbm"] == -118.0
    assert after["radio-0"]["dbm"] == -117.0
    assert after["radio-1"] is before["radio-1"]
    # One surviving fabric radio uses the legacy scalar sampler but retains its
    # actual loaded ID, even when that next attempt fails.
    handler.dispatcher.radio.fabric._radios.pop("radio-1")
    await handler._record_noise_floor_async()
    retained = handler._cached_noise_floor_observations
    assert set(retained) == {"radio-0"}
    assert retained["radio-0"] is after["radio-0"]
    await handler._record_noise_floor_async()
    assert set(handler._cached_noise_floor_observations) == {"radio-0"}
    clock.monotonic_now = 135.0
    assert runtime(daemon)["noise_floor"] == {
        "dbm": -116.0,
        "observed_at": "2023-11-14T22:13:50.125000Z",
        "age_seconds": 5.0,
        "basis": "accepted-sampler-cache",
    }


@pytest.mark.asyncio
async def test_observation_cache_is_bounded_without_changing_legacy_polling(monkeypatch):
    ports = [SamplePort(-110.0) for _ in range(67)]
    handler, _, _ = sampler(monkeypatch, *ports)
    await handler._record_noise_floor_async()
    assert len(handler._cached_noise_floor_observations) == 64
    assert set(handler._cached_noise_floor_observations) == {
        f"radio-{index}" for index in range(64)
    }
    assert all(port.reads == 1 for port in ports)
    assert len(handler.storage.records) == 67
    assert len(handler._cached_noise_floor_by_radio) == 67
    handler.dispatcher.radio.fabric._radios.clear()
    await handler._record_noise_floor_async()
    assert handler._cached_noise_floor_observations == {}


@pytest.mark.asyncio
async def test_single_loaded_radio_disappearance_prunes_its_observation(monkeypatch):
    handler, daemon, _ = sampler(monkeypatch, SamplePort(-118.0))
    await handler._record_noise_floor_async()
    assert set(handler._cached_noise_floor_observations) == {None}
    daemon.dispatcher.radio = None
    await handler._record_noise_floor_async()
    assert handler._cached_noise_floor_observations == {}


def test_health_projection_never_invokes_driver_or_nested_state_properties(monkeypatch, caplog):
    from openhop_core.hardware.usb_radio import USBLoRaRadio

    touched = []

    def forbidden(*args, **kwargs):
        touched.append(True)
        raise AssertionError("private-marker property or hardware I/O")

    class NestedPropertyTrap:
        is_open = property(forbidden)
        _flag = property(forbidden)

    endpoint = object.__new__(USBLoRaRadio)
    endpoint.__dict__.update(
        _initialized=True,
        _connected_event=NestedPropertyTrap(),
        _serial=NestedPropertyTrap(),
        _degraded_reason="private-marker",
    )
    for field in ("_rf_reconnecting", "_shutting_down", "is_connected", "is_configured"):
        monkeypatch.setattr(USBLoRaRadio, field, property(forbidden), raising=False)
    for method in ("get_noise_floor", "begin", "get_stats", "send", "check_radio_health"):
        monkeypatch.setattr(USBLoRaRadio, method, forbidden, raising=False)
    result = runtime(single_daemon(endpoint))
    assert result["connection"]["connected"] is None
    assert result["connection"]["transport_open"] is None
    assert not touched
    assert "private-marker" not in json.dumps(result, allow_nan=False)
    assert "private-marker" not in caplog.text


@pytest.mark.asyncio
async def test_concurrent_snapshot_cannot_pair_new_legacy_value_with_old_sample_time(monkeypatch):
    handler, daemon, clock = sampler(monkeypatch, SamplePort(-118.0, -117.0))
    await handler._record_noise_floor_async()
    old_map = handler._cached_noise_floor_observations
    clock.wall = START + 1
    clock.monotonic_now = 101.0
    legacy_written, snapshot_finished = threading.Event(), threading.Event()
    snapshots, errors = [], []
    original = type(handler).__setattr__

    def set_field(instance, name, value):
        original(instance, name, value)
        if instance is handler and name == "_cached_noise_floor" and value == -117.0:
            legacy_written.set()
            assert snapshot_finished.wait(3)

    def reader():
        try:
            assert legacy_written.wait(3)
            snapshots.append(runtime(daemon)["noise_floor"])
        except Exception as error:
            errors.append(error)
        finally:
            snapshot_finished.set()

    monkeypatch.setattr(type(handler), "__setattr__", set_field)
    worker = threading.Thread(target=reader)
    worker.start()
    try:
        await handler._record_noise_floor_async()
        assert snapshots == [
            {
                "dbm": -118.0,
                "observed_at": "2023-11-14T22:13:20.125000Z",
                "age_seconds": 1.0,
                "basis": "accepted-sampler-cache",
            }
        ]
        assert runtime(daemon)["noise_floor"] == {
            "dbm": -117.0,
            "observed_at": "2023-11-14T22:13:21.125000Z",
            "age_seconds": 0.0,
            "basis": "accepted-sampler-cache",
        }
        assert old_map[None] == {"dbm": -118.0, "observed_at": START, "observed_monotonic": 100.0}
    finally:
        snapshot_finished.set()
        legacy_written.set()
        worker.join(4)
    assert not worker.is_alive()
    assert not errors


def test_engine_and_diagnostics_import_without_mcp_sdk(tmp_path):
    script = """
import builtins
original = builtins.__import__
def without_sdk(name, *args, **kwargs):
    if name == 'mcp' or name.startswith('mcp.'):
        raise AssertionError('optional MCP SDK imported')
    return original(name, *args, **kwargs)
builtins.__import__ = without_sdk
import repeater.engine
import repeater.mcp.diagnostics
assert 'mcp' not in __import__('sys').modules
print('sdk-free')
"""
    env = dict(os.environ)
    env.pop("PYTHONHOME", None)
    # The invoking lane supplies exactly the authorized backend as PYTHONPATH.
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "sdk-free"
