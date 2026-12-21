"""
Sensirion SGP40 (e.g. RAK12047) VOC air quality sensor plug-in.

Requires: pip install smbus2 sensirion-gas-index-algorithm

Config example:
  - type: sgp40
    name: "air-quality"
    enabled: true
    auto_install_packages: true
    settings:
      i2c_address: 0x59              # Fixed I2C address of the SGP40
      bus_number: 1                  # I2C bus number (1 for Raspberry Pi default)
      temperature_c: 22.0            # Fallback temperature (°C) if no ambient sensor is active
      humidity_pct: 50.0             # Fallback humidity (%) if no ambient sensor is active
      sampling_interval_seconds: 10.0  # Per-sensor polling interval (1–10 seconds)
      read_timeout_seconds: 1.0      # Max time to wait for measurement retries
      compensation_max_age_seconds: 60.0  # Maximum age of live ambient readings
"""

from __future__ import annotations

import math
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from .base import SensorBase
from .registry import SensorRegistry

# SGP40 I2C commands and timing constants (Sensirion SGP40 datasheet)
_CMD_MEASURE_RAW = (0x26, 0x0F)
_MEASUREMENT_WAIT_S = 0.05  # Datasheet specifies 30 ms max; 50 ms provides margin on shared buses

_I2C_LOCK = threading.Lock()


def _crc8(data: list[int]) -> int:
    """Calculate Sensirion 8-bit CRC (polynomial 0x31, init 0xFF)."""
    crc = 0xFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 0x80:
                crc = ((crc << 1) ^ 0x31) & 0xFF
            else:
                crc = (crc << 1) & 0xFF
    return crc


@SensorRegistry.register("sgp40")
class SGP40Sensor(SensorBase):
    """Sensirion SGP40 MOx VOC sensor with automatic ambient compensation."""

    sensor_type = "sgp40"

    _settings_schema = [
        {
            "key": "i2c_address",
            "type": "string",
            "label": "I2C Address",
            "default": "0x59",
            "help": "Fixed SGP40 I2C address: 0x59",
        },
        {
            "key": "bus_number",
            "type": "integer",
            "label": "I2C Bus Number",
            "default": 1,
            "help": "Linux I2C bus number",
        },
        {
            "key": "temperature_c",
            "type": "number",
            "label": "Fallback Temperature (°C)",
            "default": 22.0,
            "help": "Used when no ambient temperature/humidity sensor is active",
        },
        {
            "key": "humidity_pct",
            "type": "number",
            "label": "Fallback Humidity (%)",
            "default": 50.0,
            "help": "Used when no ambient temperature/humidity sensor is active",
        },
        {
            "key": "sampling_interval_seconds",
            "type": "number",
            "label": "Sampling Interval (s)",
            "default": 10.0,
            "help": "Actual per-sensor polling interval (1–10 seconds), independent of global polling",
        },
        {
            "key": "compensation_max_age_seconds",
            "type": "number",
            "label": "Maximum Compensation Age (s)",
            "default": 60.0,
            "help": "Maximum age of valid live ambient readings; otherwise use fallback values",
        },
        {
            "key": "read_timeout_seconds",
            "type": "number",
            "label": "Read Timeout (s)",
            "default": 1.0,
            "help": "Max time to wait for measurement retries",
        },
    ]

    def __init__(self, name: str, config: Optional[Dict[str, Any]] = None, log=None):
        super().__init__(name=name, config=config, log=log)

        raw_addr = self.settings.get("i2c_address", "0x59")
        try:
            address = int(raw_addr, 0) if isinstance(raw_addr, str) else raw_addr
        except ValueError:
            raise ValueError("i2c_address must be the fixed SGP40 address 0x59") from None
        if isinstance(address, bool) or address != 0x59:
            raise ValueError("i2c_address must be the fixed SGP40 address 0x59")
        self.i2c_address = 0x59
        raw_bus = self.settings.get("bus_number", 1)
        try:
            bus = int(raw_bus) if isinstance(raw_bus, (int, float, str)) else -1
        except (ValueError, OverflowError):
            raise ValueError("bus_number must be a nonnegative integer") from None
        if (
            isinstance(raw_bus, bool)
            or bus < 0
            or (not isinstance(raw_bus, str) and bus != raw_bus)
        ):
            raise ValueError("bus_number must be a nonnegative integer")
        self.bus_number = bus
        self.default_temperature = self._config_number(
            "temperature_c", self.settings.get("temperature", 22.0), -45, 130
        )
        self.default_humidity = self._config_number(
            "humidity_pct", self.settings.get("humidity", 50.0), 0, 100
        )
        self.sampling_interval = self._config_number("sampling_interval_seconds", 10.0, 1, 10)
        self.poll_interval_seconds = self.sampling_interval
        self.read_timeout_seconds = self._config_number(
            "read_timeout_seconds", 1.0, 0, 5, exclusive_min=True
        )
        self.compensation_max_age_seconds = self._config_number(
            "compensation_max_age_seconds", 60.0, 0, None, exclusive_min=True
        )

        self.available = False

        if not self.ensure_python_modules(
            [
                ("smbus2", "smbus2"),
                ("sensirion_gas_index_algorithm", "sensirion-gas-index-algorithm"),
            ]
        ):
            return

        try:
            from smbus2 import SMBus, i2c_msg  # type: ignore[import-not-found]

            try:
                from sensirion_gas_index_algorithm.voc_algorithm import (  # type: ignore[import-not-found]
                    VocAlgorithm,
                )
            except ImportError:
                from sensirion_gas_index_algorithm import (  # type: ignore[import-not-found]
                    VocAlgorithm,
                )

            self._SMBus = SMBus
            self._i2c_msg = i2c_msg
            self._voc_algo = VocAlgorithm(sampling_interval=self.sampling_interval)
            # Validate access during initialisation without keeping a bus handle open.
            with self._SMBus(self.bus_number):
                pass
            self.available = True
            self.log.info(
                "SGP40 initialized with Sensirion VocAlgorithm (addr=0x%02X, bus=%d, interval=%.1fs)",
                self.i2c_address,
                self.bus_number,
                self.sampling_interval,
            )
        except Exception as exc:
            self.log.warning("SGP40 init failed: %s", exc)
            self.available = False

    def _config_number(self, key, default, minimum, maximum, *, exclusive_min=False):
        raw = self.settings.get(key, default)
        bounds = f"> {minimum}" if exclusive_min else f">= {minimum}"
        if maximum is not None:
            bounds += f" and <= {maximum}"
        message = f"{key} must be a finite number {bounds}"
        try:
            value = float(raw)
        except (TypeError, ValueError, OverflowError):
            raise ValueError(message) from None
        if (
            isinstance(raw, bool)
            or not math.isfinite(value)
            or value < minimum
            or (exclusive_min and value == minimum)
            or (maximum is not None and value > maximum)
        ):
            raise ValueError(message)
        return value

    def _get_ambient_compensation(self) -> tuple[float, float, str]:
        """Use the freshest valid sibling reading, otherwise configured defaults."""
        now = datetime.now(timezone.utc)
        candidates = []
        for item in self.get_sibling_readings():
            if not isinstance(item, dict) or item.get("ok") is not True:
                continue
            timestamp = item.get("timestamp")
            if not isinstance(timestamp, str):
                continue
            try:
                measured_at = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
                if measured_at.tzinfo is None:
                    continue
                age = (now - measured_at).total_seconds()
            except (ValueError, OverflowError):
                continue
            if not 0 <= age <= self.compensation_max_age_seconds:
                continue
            data = item.get("data")
            if not isinstance(data, dict):
                continue
            temperature, humidity = data.get("temperature_c"), data.get("humidity_pct")
            if any(
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not low <= value <= high
                for value, low, high in ((temperature, -45, 130), (humidity, 0, 100))
            ):
                continue
            candidates.append(
                (
                    measured_at,
                    str(item.get("name") or ""),
                    temperature,
                    humidity,
                    str(item.get("type") or item.get("name")),
                )
            )
        if candidates:
            _, _, temperature, humidity, source = max(candidates, key=lambda row: row[:2])
            return float(temperature), float(humidity), source
        return self.default_temperature, self.default_humidity, "fallback"

    def _measure_raw_once(self, temperature_c: float, humidity_pct: float) -> int:
        """Send measure_raw command with encoded humidity/temperature ticks and read 16-bit SRAW_VOC."""
        # Encode relative humidity (0..100 % -> 0..65535 ticks) + CRC
        rh_ticks = max(0, min(65535, int(round((humidity_pct * 65535.0) / 100.0))))
        rh_bytes = [(rh_ticks >> 8) & 0xFF, rh_ticks & 0xFF]
        rh_crc = _crc8(rh_bytes)

        # Encode temperature (-45..130 °C -> 0..65535 ticks) + CRC
        t_ticks = max(0, min(65535, int(round(((temperature_c + 45.0) * 65535.0) / 175.0))))
        t_bytes = [(t_ticks >> 8) & 0xFF, t_ticks & 0xFF]
        t_crc = _crc8(t_bytes)

        cmd = list(_CMD_MEASURE_RAW) + rh_bytes + [rh_crc] + t_bytes + [t_crc]

        with _I2C_LOCK:
            with self._SMBus(self.bus_number) as bus:
                write = self._i2c_msg.write(self.i2c_address, cmd)
                bus.i2c_rdwr(write)
                time.sleep(_MEASUREMENT_WAIT_S)
                read = self._i2c_msg.read(self.i2c_address, 3)
                bus.i2c_rdwr(read)
                data = list(read)

        if _crc8(data[:2]) != data[2]:
            raise RuntimeError("SGP40 CRC mismatch")

        return (data[0] << 8) | data[1]

    def _read(self) -> Dict[str, Any]:
        """Read SRAW_VOC and compute the Sensirion VOC Index (1..500, 0 during warm-up)."""
        if not self.available:
            raise RuntimeError("device not available")

        temp_c, hum_pct, comp_source = self._get_ambient_compensation()

        deadline = time.monotonic() + self.read_timeout_seconds
        last_exc: Optional[Exception] = None
        while time.monotonic() <= deadline:
            try:
                raw = self._measure_raw_once(temp_c, hum_pct)
                voc_index = int(self._voc_algo.process(raw))
                return {
                    "voc_index": voc_index,
                    "gas_raw": raw,
                    "comp_source": comp_source,
                    "comp_temperature_c": temp_c,
                    "comp_humidity_pct": hum_pct,
                }
            except Exception as exc:
                last_exc = exc
                time.sleep(0.05)

        raise RuntimeError(f"read failed: {last_exc}") from last_exc
