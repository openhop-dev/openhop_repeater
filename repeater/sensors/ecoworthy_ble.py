"""Read-only ECO-WORTHY AA21/AA22 BLE battery telemetry.

Verified on the 12.8 V / 20 Ah, four-cell portable battery. ECO-WORTHY
uses multiple BMS protocols: the brand name alone does not imply compatibility.
Requires optional ``bleak`` and a powered, accessible Bluetooth adapter.
"""

from __future__ import annotations

import asyncio
import importlib
import math
import re
from typing import ClassVar

from .base import SensorBase
from .registry import SensorRegistry

SERVICE_UUID = "00000001-0000-1000-8000-00805f9b34fb"
WRITE_UUID = "00000002-0000-1000-8000-00805f9b34fb"
NOTIFY_UUID = "00000003-0000-1000-8000-00805f9b34fb"
# Fixed telemetry queries only. No user-supplied commands or settings writes.
READ_INFO = bytes.fromhex("aa21002100")
READ_CELLS = bytes.fromhex("aa22002200")


def decode_frame(frame: bytes) -> tuple[str, dict]:
    """Decode a checksummed capture from the tested 20 Ah protocol variant."""
    if (
        len(frame) < 5
        or frame[0] != 0xAA
        or len(frame) != frame[2] + 5
        or sum(frame[1:-2]) & 0xFFFF != int.from_bytes(frame[-2:], "little")
    ):
        raise ValueError("Invalid ECO-WORTHY frame/checksum")
    if frame[1] == 0x21 and len(frame) == 31:
        voltage = int.from_bytes(frame[3:5], "little") / 1000
        soc = frame[11]
        remaining = int.from_bytes(frame[13:17], "little") / 1000
        capacity = int.from_bytes(frame[17:21], "little") / 1000
        if not (
            8 <= voltage <= 15
            and 0 <= soc <= 100
            and capacity == 20
            and 0 <= remaining <= capacity
            and abs(soc - remaining / capacity * 100) <= 3
        ):
            raise ValueError("Unsupported battery layout or implausible battery values")
        return "info", {
            "state_of_charge_percent": soc,
            "remaining_capacity_ah": remaining,
            "rated_capacity_ah": capacity,
            "battery_voltage_v": voltage,
        }
    if frame[1] == 0x22 and len(frame) == 53:
        cells = [int.from_bytes(frame[i : i + 2], "little") for i in range(3, 51, 2)]
        if not all(1500 <= v <= 4000 for v in cells[:4]) or any(cells[4:]):
            raise ValueError("Expected four LiFePO4 cells in tested protocol layout")
        data = {f"cell_{i + 1}_voltage_v": value / 1000 for i, value in enumerate(cells[:4])}
        data["cell_spread_mv"] = max(cells[:4]) - min(cells[:4])
        return "cells", data
    raise ValueError("Unsupported ECO-WORTHY response layout")


class FrameParser:
    """Bounded stream parser: BLE notifications may split or combine frames."""

    def __init__(self):
        self.buffer = bytearray()

    def feed(self, payload: bytes) -> list[tuple[str, dict]]:
        self.buffer.extend(payload)
        frames = []
        while self.buffer:
            if self.buffer[0] != 0xAA:
                del self.buffer[0]
                continue
            if len(self.buffer) < 3:
                break
            command, length = self.buffer[1:3]
            if (command, length) not in ((0x21, 26), (0x22, 48)):
                del self.buffer[0]
                continue
            size = length + 5
            if len(self.buffer) < size:
                break
            try:
                decoded = decode_frame(bytes(self.buffer[:size]))
            except ValueError:
                del self.buffer[0]
                continue
            del self.buffer[:size]
            frames.append(decoded)
        # A supported incomplete frame is at most 52 bytes.
        if len(self.buffer) > 52:
            self.buffer.clear()
        return frames


METRICS = {
    "state_of_charge_percent": ("State of charge (BMS reported)", "%"),
    "remaining_capacity_ah": ("Remaining capacity", "Ah"),
    "rated_capacity_ah": ("Rated capacity", "Ah"),
    "battery_voltage_v": ("Battery voltage", "V"),
    **{f"cell_{i}_voltage_v": (f"Cell {i} voltage", "V") for i in range(1, 5)},
    "cell_spread_mv": ("Cell voltage spread", "mV"),
}


@SensorRegistry.register("ecoworthy_ble")
class EcoWorthyBLESensor(SensorBase):
    sensor_type = "ecoworthy_ble"
    _settings_schema: ClassVar = [
        {"key": "address", "type": "string", "label": "Battery Bluetooth address", "default": ""},
        {
            "key": "read_timeout_seconds",
            "type": "number",
            "label": "Read deadline (seconds)",
            "default": 8.0,
            "min": 2.0,
            "max": 15.0,
        },
    ]

    def __init__(self, name, config=None, log=None):
        super().__init__(name, config, log)
        if not isinstance(self.settings, dict):
            raise TypeError("sensor settings must be a mapping")
        self.address = self.settings.get("address", "")
        if not isinstance(self.address, str) or not re.fullmatch(
            r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", self.address
        ):
            raise ValueError("address must be the battery's Bluetooth MAC address")
        timeout = self.settings.get("read_timeout_seconds", 8.0)
        if isinstance(timeout, bool):
            raise TypeError("read_timeout_seconds must be between 2 and 15")
        self.read_timeout_seconds = float(timeout)
        if not math.isfinite(self.read_timeout_seconds) or not 2 <= self.read_timeout_seconds <= 15:
            raise ValueError("read_timeout_seconds must be between 2 and 15")
        self._client_factory = None
        if self.ensure_python_modules([("bleak", "bleak")]):
            self._client_factory = importlib.import_module("bleak").BleakClient

    def _reading_metrics(self, ok):
        return [
            {
                "id": "/" + key,
                "source_path": "/" + key,
                "data_key": key,
                "label": label,
                "unit": unit,
                "kind": "number",
                "category": "measurement",
                "available": ok,
                **({"reason": "read_failed"} if not ok else {}),
            }
            for key, (label, unit) in METRICS.items()
        ]

    async def _transaction(self):
        parser = FrameParser()
        parts = {}
        complete = asyncio.Event()

        def notification(_sender, payload):
            for kind, data in parser.feed(bytes(payload)):
                parts[kind] = data
            if "info" in parts and "cells" in parts:
                complete.set()

        # Per-poll ownership: disconnect on success, failure and cancellation.
        # No persistent worker is left behind by SensorManager.reload/read_once.
        client = self._client_factory(self.address, timeout=self.read_timeout_seconds)
        try:
            await client.connect()
            service = client.services.get_service(SERVICE_UUID)
            if service is None:
                raise RuntimeError("Expected ECO-WORTHY BLE service not found")
            writer = service.get_characteristic(WRITE_UUID)
            reader = service.get_characteristic(NOTIFY_UUID)
            if (
                writer is None
                or reader is None
                or "write" not in writer.properties
                or "notify" not in reader.properties
            ):
                raise RuntimeError("Expected ECO-WORTHY BLE characteristics not found")
            await client.start_notify(reader, notification)
            try:
                await client.write_gatt_char(writer, READ_INFO, response=True)
                await client.write_gatt_char(writer, READ_CELLS, response=True)
                await complete.wait()
            finally:
                await asyncio.wait_for(client.stop_notify(reader), timeout=1.0)
        finally:
            await asyncio.wait_for(client.disconnect(), timeout=5.0)
        data = {**parts["info"], **parts["cells"]}
        cell_sum = sum(data[f"cell_{i}_voltage_v"] for i in range(1, 5))
        if abs(cell_sum - data["battery_voltage_v"]) > 0.15:
            raise RuntimeError("Battery/cell voltage mismatch")
        return data

    async def _bounded_read(self):
        return await asyncio.wait_for(self._transaction(), timeout=self.read_timeout_seconds)

    def _read(self):
        if self._client_factory is None:
            raise RuntimeError("bleak unavailable; install bleak in the service environment")
        try:
            return asyncio.run(self._bounded_read())
        except Exception as exc:
            # Never return a previous poll's cached/partial measurements.
            raise RuntimeError(
                "ECO-WORTHY BLE read failed; check adapter, range and exclusive access"
            ) from exc
