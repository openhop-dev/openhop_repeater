"""Captured 20 Ah battery frames and mocked BLE transactions; no radio needed."""

import types
from typing import ClassVar

import pytest

from repeater.sensors.base import SensorBase
from repeater.sensors.ecoworthy_ble import (
    NOTIFY_UUID,
    READ_CELLS,
    READ_INFO,
    SERVICE_UUID,
    WRITE_UUID,
    EcoWorthyBLESensor,
    FrameParser,
    decode_frame,
)

INFO = bytes.fromhex("aa211a2c2e0000000000000664b0040000204e00000000151a1a1a151ab302")
CELLS = bytes.fromhex(
    "aa22308c0b9a0b900b800b00000000000000000000000000000000000000000000000000000000000000000000000000000000b402"
)
CONFIG = {"settings": {"address": "AA:BB:CC:DD:EE:FF"}}


def checksum(frame):
    return bytes(frame[:-2]) + (sum(frame[1:-2]) & 65535).to_bytes(2, "little")


def test_captured_info_and_cells():
    _, data = decode_frame(INFO)
    assert data == {
        "state_of_charge_percent": 6,
        "remaining_capacity_ah": 1.2,
        "rated_capacity_ah": 20.0,
        "battery_voltage_v": 11.82,
    }
    _, cells = decode_frame(CELLS)
    assert cells["cell_1_voltage_v"] == 2.956
    assert cells["cell_4_voltage_v"] == 2.944
    assert cells["cell_spread_mv"] == 26
    # Current/MOSFET/temperature offsets are not validated on this model.
    assert not any("current" in key or "temperature" in key for key in data)


def test_fragmentation_coalescing_and_noise():
    parser = FrameParser()
    assert parser.feed(b"noise" + INFO[:9]) == []
    assert parser.feed(INFO[9:] + CELLS[:12]) == [decode_frame(INFO)]
    assert parser.feed(CELLS[12:]) == [decode_frame(CELLS)]
    assert parser.feed(INFO + CELLS) == [decode_frame(INFO), decode_frame(CELLS)]


def test_parser_recovers_after_corruption_and_is_bounded():
    parser = FrameParser()
    bad = bytearray(INFO)
    bad[5] ^= 1
    assert parser.feed(bytes(bad) + b"\xaa\x21\xff" + CELLS) == [decode_frame(CELLS)]
    parser.feed(b"\xaa" * 10000)
    assert len(parser.buffer) <= 52
    assert parser.feed(INFO) == [decode_frame(INFO)]


@pytest.mark.parametrize("offset,value", [(0, 0), (2, 25), (11, 101), (17, 0), (14, 255)])
def test_reject_invalid_frames_and_values(offset, value):
    frame = bytearray(INFO)
    frame[offset] = value
    if offset not in (0, 2):
        frame = checksum(frame)
    with pytest.raises(ValueError):
        decode_frame(bytes(frame))


def test_reject_other_cell_counts_and_voltage_ranges():
    for offset, value in [(3, 0), (11, 2000)]:
        frame = bytearray(CELLS)
        frame[offset : offset + 2] = value.to_bytes(2, "little")
        with pytest.raises(ValueError):
            decode_frame(checksum(frame))


class FakeClient:
    writes: ClassVar[list] = []
    exited = False
    stopped = False
    mode = "good"

    def __init__(self, address, **kwargs):
        self.writer = types.SimpleNamespace(uuid=WRITE_UUID, properties=["write"])
        self.reader = types.SimpleNamespace(uuid=NOTIFY_UUID, properties=["notify"])
        self.services = self

    def get_service(self, uuid):
        return self if uuid == SERVICE_UUID and self.mode != "wrong_service" else None

    def get_characteristic(self, uuid):
        return self.writer if uuid == WRITE_UUID else self.reader

    async def connect(self):
        if self.mode == "connect_failure":
            raise OSError("adapter unavailable")

    async def disconnect(self):
        type(self).exited = True

    async def start_notify(self, reader, callback):
        self.callback = callback

    async def stop_notify(self, reader):
        type(self).stopped = True

    async def write_gatt_char(self, writer, command, response):
        assert response is True
        self.writes.append(command)
        if self.mode == "disconnect":
            raise OSError("lost connection")
        if self.mode == "missing_cells" and command == READ_CELLS:
            return
        frame = INFO if command == READ_INFO else CELLS
        if self.mode == "voltage_mismatch" and command == READ_INFO:
            f = bytearray(INFO)
            f[3:5] = (13000).to_bytes(2, "little")
            frame = checksum(f)
        self.callback(None, frame[:8])
        self.callback(None, frame[8:])


@pytest.fixture
def sensor(monkeypatch):
    FakeClient.writes = []
    FakeClient.exited = False
    FakeClient.stopped = False
    FakeClient.mode = "good"
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda *a: False)
    s = EcoWorthyBLESensor("battery", CONFIG)
    s._client_factory = FakeClient
    return s


def test_read_queries_only_and_complete_metrics(sensor):
    result = sensor.read()
    assert result["ok"]
    assert result["data"]["state_of_charge_percent"] == 6
    assert FakeClient.writes == [READ_INFO, READ_CELLS]
    assert FakeClient.exited and FakeClient.stopped
    assert all(m["available"] for m in result["metrics"])
    assert (
        next(m for m in result["metrics"] if m["data_key"] == "remaining_capacity_ah")["unit"]
        == "Ah"
    )


@pytest.mark.parametrize(
    "mode", ["disconnect", "wrong_service", "voltage_mismatch", "connect_failure"]
)
def test_ble_errors_report_unavailable_without_old_data(sensor, mode):
    assert sensor.read()["ok"]
    FakeClient.mode = mode
    result = sensor.read()
    assert result["ok"] is False and result["data"] == {}
    assert all(not m["available"] for m in result["metrics"])
    assert FakeClient.exited
    FakeClient.mode = "good"
    assert sensor.read()["ok"]  # Next poll reconnects; no stale connection/cache.


def test_timeout_disconnects_and_does_not_publish_partial_data(sensor):
    FakeClient.mode = "missing_cells"
    sensor.read_timeout_seconds = 0.02
    result = sensor.read()
    assert result["ok"] is False and result["data"] == {}
    assert FakeClient.exited and FakeClient.stopped


@pytest.mark.parametrize(
    "settings",
    [
        {},
        {"address": "battery"},
        {"address": "AA:BB:CC:DD:EE:FF", "read_timeout_seconds": True},
        {"address": "AA:BB:CC:DD:EE:FF", "read_timeout_seconds": float("nan")},
        {"address": "AA:BB:CC:DD:EE:FF", "read_timeout_seconds": 16},
    ],
)
def test_settings_validation(settings):
    with pytest.raises((ValueError, TypeError)):
        EcoWorthyBLESensor("battery", {"settings": settings})


def test_optional_dependency_missing_is_clean(monkeypatch):
    monkeypatch.setattr(SensorBase, "ensure_python_modules", lambda *a: False)
    s = EcoWorthyBLESensor("battery", CONFIG)
    assert s.read()["ok"] is False
