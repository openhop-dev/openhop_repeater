from __future__ import annotations

import importlib
import logging
import math
import re
import threading
from itertools import islice
import time
from typing import Any, Dict, List, Optional

from .base import SensorBase
from .registry import SensorRegistry


class SensorManager:
    """Load and read sensor plug-ins declared in config with background polling."""

    def __init__(
        self,
        config: Dict[str, Any],
        *,
        log: Optional[logging.Logger] = None,
        registry: type[SensorRegistry] = SensorRegistry,
    ):
        self.config = config if isinstance(config, dict) else {}
        self.log = log or logging.getLogger(self.__class__.__name__)
        self.registry = registry
        self.sensors = []

        # Background polling
        self._poll_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._latest_readings: List[Dict[str, Any]] = []
        self._readings_lock = threading.RLock()
        self._running = False

        self.reload()

    def _get_sensor_definitions(self) -> List[Dict[str, Any]]:
        """Extract sensor definitions from config."""
        section = self.config.get("sensors", {})
        if not isinstance(section, dict):
            return []
        global_auto_install = bool(section.get("auto_install_packages", False))
        definitions = section.get("definitions") or section.get("sensors")
        if not isinstance(definitions, list):
            return []
        out: List[Dict[str, Any]] = []
        for d in definitions:
            if not isinstance(d, dict):
                continue
            entry = dict(d)
            entry.setdefault("auto_install_packages", global_auto_install)
            out.append(entry)
        return out

    def _load_sensor_module(self, sensor_type: str) -> None:
        """Import sensor module so @SensorRegistry.register decorators execute."""
        module_name = str(sensor_type).strip().lower().replace("-", "_")
        package_name = __name__.rsplit(".", 1)[0]
        importlib.import_module(f"{package_name}.{module_name}")

    def reload(self) -> None:
        self.sensors = []
        with self._readings_lock:
            self._latest_readings = []
        for definition in self._get_sensor_definitions():
            if not definition.get("enabled", True):
                continue

            sensor_type = definition.get("type")
            name = definition.get("name") or str(sensor_type or "sensor")
            if not sensor_type:
                self.log.warning("Skipping sensor definition %r: missing type", name)
                continue

            try:
                self._load_sensor_module(sensor_type)
                sensor = self.registry.create(sensor_type, name=name, config=definition)
                if isinstance(sensor, SensorBase):
                    sensor.set_readings_provider(self.get_cached_readings)
            except Exception as exc:
                self.log.warning("Skipping sensor %r of type %r: %s", name, sensor_type, exc)
                continue

            self.sensors.append(sensor)

    def start(self) -> None:
        if self._running:
            return
        self.reload()

        # Start background polling thread if enabled and sensors exist
        section = self.config.get("sensors", {})
        if not isinstance(section, dict) or not section.get("enabled", False):
            self.log.debug("Sensor manager disabled in config")
            return

        if not self.sensors:
            self.log.debug("No sensors loaded; skipping background polling")
            return

        self._stop_event.clear()
        self._poll_thread = threading.Thread(
            target=self._poll_loop, name="sensor-manager", daemon=True
        )
        self._poll_thread.start()
        self._running = True
        self.log.info("Sensor manager polling started (%d sensors)", len(self.sensors))

    def stop(self) -> None:
        if not self._running:
            with self._readings_lock:
                self._latest_readings = []
            return
        self._stop_event.set()
        if self._poll_thread and self._poll_thread.is_alive():
            self._poll_thread.join(timeout=2.0)
        self._running = False
        with self._readings_lock:
            self._latest_readings = []
        self.log.info("Sensor manager polling stopped")

    def get_cached_readings(self) -> List[Dict[str, Any]]:
        """Return a snapshot without exposing mutable cached envelopes or flat data."""
        with self._readings_lock:
            snapshots = []
            for reading in self._latest_readings:
                snapshot = dict(reading)
                if isinstance(snapshot.get("data"), dict):
                    snapshot["data"] = dict(snapshot["data"])
                snapshots.append(snapshot)
            return snapshots

    def read_all(self) -> List[Dict[str, Any]]:
        readings: List[Dict[str, Any]] = []
        for sensor in self.sensors:
            readings.append(self._read_sensor(sensor))
        return readings

    def _read_sensor(self, sensor) -> Dict[str, Any]:
        try:
            return sensor.read()
        except Exception as exc:
            self.log.warning("Sensor manager caught read error for %s: %s", sensor.name, exc)
            return {
                "name": sensor.name,
                "type": getattr(sensor, "sensor_type", "sensor"),
                "ok": False,
                "timestamp": None,
                "data": {},
                "error": f"{type(exc).__name__}: {exc}",
            }

    @staticmethod
    def _sensor_poll_interval(sensor, default_interval: float) -> float:
        raw = getattr(sensor, "poll_interval_seconds", default_interval)
        try:
            interval = float(raw)
        except (TypeError, ValueError):
            interval = default_interval
        return max(0.1, interval)

    def _poll_loop(self) -> None:
        """Background thread: poll sensors at configured interval and cache readings."""
        section = self.config.get("sensors", {})
        poll_interval = 30.0
        if isinstance(section, dict):
            try:
                poll_interval = float(section.get("poll_interval_seconds", 30.0))
            except (TypeError, ValueError):
                pass

        self.log.debug("Sensor polling loop started (interval=%.1f sec)", poll_interval)

        next_read_at: Dict[str, float] = {}
        latest_by_name: Dict[str, Dict[str, Any]] = {}

        while not self._stop_event.is_set():
            now = time.monotonic()
            next_due_in = poll_interval
            try:
                updated = False
                for sensor in self.sensors:
                    name = sensor.name
                    interval = self._sensor_poll_interval(sensor, poll_interval)
                    due_at = next_read_at.get(name, 0.0)
                    if now >= due_at:
                        latest_by_name[name] = self._read_sensor(sensor)
                        next_read_at[name] = now + interval
                        updated = True
                    next_due_in = min(next_due_in, max(0.0, next_read_at[name] - now))

                if updated:
                    readings = [
                        latest_by_name[s.name] for s in self.sensors if s.name in latest_by_name
                    ]
                    with self._readings_lock:
                        self._latest_readings = readings
            except Exception as exc:
                self.log.warning("Sensor poll cycle failed: %s", exc)

            # Wait for next poll or stop signal
            self._stop_event.wait(max(0.1, next_due_in))

        self.log.debug("Sensor polling loop stopped")

    def get_monitoring_readings(
        self,
        *,
        names=None,
        limit=50,
        work_budget=4096,
        entry_budget=2048,
        max_depth=6,
        max_string_length=256,
    ) -> dict:
        """Select before copying; export bounded observations, never configuration/errors.

        All nested containers are detached and share one traversal budget. Partial
        source traversal is explicit rather than claiming a complete selection.
        """
        limit = max(1, min(int(limit), 1000))
        work_budget = max(1, min(int(work_budget), 4096))
        remaining = max(1, min(int(entry_budget), 8192))
        max_depth = max(1, min(int(max_depth), 8))
        max_string_length = max(1, min(int(max_string_length), 1024))
        selected_names = None if names is None else set(islice(names, 1000))
        truncated = False
        omitted = object()
        sensitive = (
            "password",
            "passwd",
            "secret",
            "token",
            "credential",
            "authorization",
            "cookie",
            "private",
            "username",
            "config",
            "settings",
            "endpoint",
            "url",
            "connection_string",
            "api_key",
            "apikey",
            "access_key",
        )

        def clean(value, depth=0):
            nonlocal remaining, truncated
            if remaining <= 0 or depth > max_depth:
                truncated = True
                return omitted
            remaining -= 1
            if value is None or type(value) is bool:
                return value
            if type(value) is int:
                return value if value.bit_length() <= 64 else omitted
            if type(value) is float:
                return value if math.isfinite(value) else omitted
            if type(value) is str:
                text = value[:max_string_length]
                truncated |= len(value) > max_string_length
                if re.search(
                    r"(?i)(?:[a-z][a-z0-9+.-]*://|bearer\s|password\s*[:=]|token\s*[:=])", text
                ):
                    return omitted
                return text
            if type(value) is dict:
                # Descriptor identity is another route to a removed credential:
                # do not export its label/display value after removing the data key.
                for identity_key in ("source_path", "data_key", "path", "id"):
                    identifier = value.get(identity_key)
                    if isinstance(identifier, str):
                        if len(identifier) > max_string_length:
                            truncated = True
                            return omitted
                        if any(word in identifier.lower() for word in sensitive):
                            return omitted
                out = {}
                for key, child in islice(value.items(), max(0, remaining)):
                    if remaining <= 0:
                        truncated = True
                        break
                    # Spend budget even for denied/unsupported keys.
                    remaining -= 1
                    if not isinstance(key, str) or len(key) > max_string_length:
                        truncated = True
                        continue
                    lowered = key.lower()
                    if any(word in lowered for word in sensitive):
                        continue
                    # Numeric device error codes/counters are measurements; raw
                    # exception/diagnostic text is not a public observation.
                    if any(
                        word in lowered for word in ("error", "exception", "traceback")
                    ) and type(child) not in (int, float, bool):
                        continue
                    copied = clean(child, depth + 1)
                    if copied is not omitted:
                        out[key] = copied
                if remaining <= 0:
                    truncated = True
                return out
            if type(value) in (list, tuple):
                out = []
                for child in islice(value, max(0, remaining)):
                    if remaining <= 0:
                        truncated = True
                        break
                    copied = clean(child, depth + 1)
                    if copied is not omitted:
                        out.append(copied)
                if remaining <= 0:
                    truncated = True
                return out
            return omitted

        readings = []
        if not self._readings_lock.acquire(timeout=0.05):
            raise TimeoutError("sensor cache busy")
        try:
            source = self._latest_readings
            inspected = 0
            for reading in islice(source, work_budget):
                inspected += 1
                if not isinstance(reading, dict):
                    continue
                if selected_names is not None and reading.get("name") not in selected_names:
                    continue
                if len(readings) >= limit:
                    truncated = True
                    break
                # Fixed top-level allowlist, never copy the whole plugin result.
                item = {}
                for key in ("name", "type", "ok", "timestamp", "data", "metrics", "units"):
                    if key in reading:
                        copied = clean(reading[key])
                        if copied is not omitted:
                            item[key] = copied
                readings.append(item)
                if remaining <= 0:
                    break
            complete = inspected >= len(source)
            truncated |= not complete
        finally:
            self._readings_lock.release()
        return {"readings": readings, "selection_complete": complete, "truncated": truncated}

    def get_summary(self) -> Dict[str, Any]:
        section = self.config.get("sensors", {})
        poll_interval = 30.0
        if isinstance(section, dict):
            try:
                poll_interval = float(section.get("poll_interval_seconds", 30.0))
            except (TypeError, ValueError):
                pass

        # Get cached readings (or empty list if not running)
        with self._readings_lock:
            readings = list(self._latest_readings) if self._latest_readings else []

        return {
            "enabled": bool(isinstance(section, dict) and section.get("enabled", False)),
            "poll_interval_seconds": poll_interval,
            "configured": len(self._get_sensor_definitions()),
            "loaded": len(self.sensors),
            "running": self._running,
            "readings": readings,
        }
