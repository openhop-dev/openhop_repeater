"""Bounded monitoring and explicit controls over existing domain owners."""

from __future__ import annotations

import asyncio
import concurrent.futures
import math
import time
import threading
from datetime import datetime, timedelta, timezone

from repeater import __version__
from repeater.radio_configuration import RadioConfigurationError, RadioTopologyService
from repeater.data_acquisition.sqlite_handler import MonitoringStorageError

from .models import (
    HTTP_RPC_DEADLINE,
    RuntimeReadError,
    bound_envelope,
    packet_window,
    parse_rfc3339,
    utc_string,
)
from . import capabilities, controls, diagnostics
from .workers import WorkerError, WorkerLane


class MCPRuntime:
    def __init__(self, daemon, settings):
        self.daemon = daemon
        self.settings = settings
        self._accepting = True
        self.radio_configuration = RadioTopologyService(daemon)
        limits = settings.limits
        self.lane = WorkerLane(
            limits.max_concurrent_calls,
            limits.max_pending_calls,
            limits.request_timeout_seconds,
            name="mcp-monitoring",
            stop_requested=lambda: bool(getattr(daemon, "_stop_requested", False)),
        )

    def stop_admission(self) -> None:
        self._accepting = False
        self.lane.stop_admission()

    async def close(self) -> None:
        self.stop_admission()
        await self.lane.close()

    async def _authorize(self, authorize) -> None:
        if not self.settings.permissions.monitoring:
            raise RuntimeReadError("forbidden")
        if authorize is not None:
            try:
                result = await authorize()
            except asyncio.CancelledError:
                raise
            except Exception:
                raise RuntimeReadError("forbidden") from None
            if result is False:
                raise RuntimeReadError("forbidden")

    def _source(self) -> dict:
        public_key = None
        identity = getattr(self.daemon, "local_identity", None)
        if identity is not None:
            raw = identity.get_public_key()
            if isinstance(raw, bytes) and len(raw) == 32:
                public_key = raw.hex()
        config = getattr(self.daemon, "config", {})
        section = config.get("repeater", {}) if isinstance(config, dict) else {}
        name = section.get("node_name") if isinstance(section, dict) else None
        return {"public_key": public_key, "name": name[:128] if isinstance(name, str) else None}

    def _arguments(self, name, args, now):
        if name in controls.SETTINGS_TOOLS:
            return controls.validate(name, args)
        allowed = {
            "get_repeater_status": set(),
            "get_sensor_readings": {"names", "limit"},
            "get_neighbor_links": {"active_within_seconds", "limit"},
            "query_packets": {
                "start_time",
                "end_time",
                "packet_type",
                "route",
                "limit",
                "packet_hash",
                "before",
            },
            "get_traffic_summary": {"hours", "start_time", "end_time", "bucket_seconds"},
            "get_radio_diagnostics": {"radio_id", "start_time", "end_time", "limit"},
            "get_radio_capabilities": {"radio_id", "limit"},
        }
        if name not in allowed:
            raise RuntimeReadError("unknown_tool")
        if type(args) is not dict or set(args) - allowed[name]:
            raise RuntimeReadError("invalid_arguments")
        out = dict(args)
        if name in (
            "get_sensor_readings",
            "get_neighbor_links",
            "query_packets",
            "get_radio_diagnostics",
            "get_radio_capabilities",
        ):
            maximum = min(1000, self.settings.limits.max_rows)
            limit = args.get("limit", min(50, maximum))
            if type(limit) is not int or not 1 <= limit <= self.settings.limits.max_rows:
                raise RuntimeReadError("invalid_arguments")
            # Accept the configured public schema range while independently
            # capping source selection at its hard ceiling, not just output bytes.
            out["limit"] = min(limit, maximum)
            if name in ("get_radio_diagnostics", "get_radio_capabilities"):
                out["limit"] = min(out["limit"], diagnostics.MAX_RADIOS)
                if args.get("radio_id") is not None:
                    controls.text(args["radio_id"], maximum=128, name=True)
        if name == "get_sensor_readings":
            names = args.get("names")
            if names is not None and (
                type(names) is not list
                or len(names) > maximum
                or any(type(value) is not str or not value or len(value) > 128 for value in names)
            ):
                raise RuntimeReadError("invalid_arguments")
            out["names"] = names
        if name == "get_neighbor_links":
            active = args.get("active_within_seconds", 90)
            if (
                type(active) not in (int, float)
                or not math.isfinite(active)
                or not 0 <= active <= 604800
            ):
                raise RuntimeReadError("invalid_arguments")
            out["active_within_seconds"] = active
        if name in ("query_packets", "get_radio_diagnostics"):
            start, end = packet_window(
                args.get("start_time"),
                args.get("end_time"),
                now,
                self.settings.limits.max_history_hours,
            )
            out.pop("start_time", None)
            out.pop("end_time", None)
            out.update(start_timestamp=start.timestamp(), end_timestamp=end.timestamp())
        if name == "query_packets":
            packet_hash = args.get("packet_hash")
            if packet_hash is not None and (
                type(packet_hash) is not str or not 1 <= len(packet_hash) <= 64
            ):
                raise RuntimeReadError("invalid_arguments")
            before = args.get("before")
            if before is not None and (
                args.get("start_time") is None
                or args.get("end_time") is None
                or type(before) is not dict
                or set(before) != {"timestamp", "id"}
                or type(before["timestamp"]) not in (int, float)
                or not out["start_timestamp"] <= before["timestamp"] < out["end_timestamp"]
                or type(before["id"]) is not int
                or not 1 <= before["id"] < 2**63
            ):
                raise RuntimeReadError("invalid_arguments")
            for field, maximum in (("packet_type", 15), ("route", 3)):
                value = args.get(field)
                if value is not None and (type(value) is not int or not 0 <= value <= maximum):
                    raise RuntimeReadError("invalid_arguments")
                out[field] = value
        if name == "get_traffic_summary":
            maximum = self.settings.limits.max_history_hours
            start_time, end_time = args.get("start_time"), args.get("end_time")
            hours = args.get("hours")
            if start_time is not None or end_time is not None:
                if hours is not None or start_time is None or end_time is None:
                    raise RuntimeReadError("invalid_arguments")
                start, end = packet_window(start_time, end_time, now, maximum)
            else:
                supported = [h for h in (1, 6, 24, 48, 168) if h <= maximum]
                if hours is None:
                    hours = max(h for h in supported if h <= 24)
                if type(hours) is not int or hours not in supported:
                    raise RuntimeReadError("invalid_arguments")
                start, end = now - timedelta(hours=hours), now
            out = {
                "start_timestamp": start.timestamp(),
                "end_timestamp": end.timestamp(),
                "hours": hours,
                "limit": min(1000, self.settings.limits.max_rows),
            }
            seconds = args.get("bucket_seconds")
            if seconds is not None:
                if (
                    type(seconds) is not int
                    or not 1 <= seconds <= 604800
                    or (end - start).total_seconds() > seconds * out["limit"]
                ):
                    raise RuntimeReadError("invalid_arguments")
                out["bucket_seconds"] = seconds
        return out

    async def call(self, name: str, args: dict, authorize=None, admit=None) -> dict:
        """Run an allowlisted tool on the existing owned worker lane.

        Writes require async authorization and synchronous worker admission.
        Both reject by raising or returning False; the worker guard rechecks
        persisted authority after ConfigManager lock waits, before handoff.
        """
        if name in controls.WRITE_TOOLS and (authorize is None or admit is None):
            raise RuntimeReadError("forbidden")
        if not self._accepting or bool(getattr(self.daemon, "_stop_requested", False)):
            raise RuntimeReadError("unavailable")
        now = datetime.now(timezone.utc)
        call_deadline = time.monotonic() + self.settings.limits.request_timeout_seconds
        http_deadline = HTTP_RPC_DEADLINE.get()
        if http_deadline is not None:
            # Authentication/body parsing already consumed part of HTTP's
            # budget. Leave bounded time for the SDK to serialize an explicit
            # unknown write outcome before the outer transport deadline fires.
            reserve = min(0.25, self.settings.limits.request_timeout_seconds / 4)
            call_deadline = min(call_deadline, http_deadline - reserve)
        remaining = call_deadline - time.monotonic()
        if remaining <= 0:
            raise RuntimeReadError("timeout")
        args = self._arguments(name, args, now)
        try:
            await asyncio.wait_for(self._authorize(authorize), remaining)
        except asyncio.TimeoutError:
            raise RuntimeReadError("timeout") from None
        loop = asyncio.get_running_loop()
        handed_off = threading.Event()

        def operation(cancel_event, deadline):
            deadline = min(deadline, call_deadline)
            # Execute the async credential recheck on its owning event loop AFTER
            # this job leaves the worker queue, and before reading any domain data.
            authorization = asyncio.run_coroutine_threadsafe(self._authorize(authorize), loop)
            try:
                while True:
                    if cancel_event.is_set() or time.monotonic() >= deadline:
                        raise RuntimeReadError("timeout")
                    try:
                        authorization.result(
                            timeout=min(0.02, max(0.001, deadline - time.monotonic()))
                        )
                        break
                    except concurrent.futures.TimeoutError:
                        continue
            finally:
                if not authorization.done():
                    authorization.cancel()
            if cancel_event.is_set() or not self._accepting:
                raise RuntimeReadError("cancelled")
            if time.monotonic() >= deadline:
                raise RuntimeReadError("timeout")
            if name == "send_advert":
                if admit is None or admit(cancel_event, deadline) is False:
                    raise RuntimeReadError("forbidden")

                async def transmit():
                    # This coroutine runs on the daemon's owning event loop.
                    # Recheck after its scheduling wait, before domain handoff.
                    await self._authorize(authorize)
                    if cancel_event.is_set() or not self._accepting or time.monotonic() >= deadline:
                        raise RuntimeReadError("cancelled")
                    handed_off.set()
                    return await controls.transmit(self.daemon, args)

                handoff = asyncio.run_coroutine_threadsafe(transmit(), loop)
                # The worker owns this future until it actually finishes, even
                # if the HTTP waiter has gone away. No retry or detached task.
                return handoff.result()
            if name in controls.SETTINGS_TOOLS:

                def check():
                    if cancel_event.is_set() or not self._accepting:
                        raise RuntimeReadError("cancelled")
                    if time.monotonic() >= deadline:
                        raise RuntimeReadError("timeout")

                with controls.config_lock(check):
                    # Same persisted check, now after the ConfigManager lock
                    # wait, synchronously on this worker (never the event loop).
                    if admit is not None and admit(cancel_event, deadline) is False:
                        raise RuntimeReadError("forbidden")
                    check()
                    if name in controls.WRITE_TOOLS and name not in (
                        "apply_radio_changes",
                        "update_radio_settings",
                    ):
                        handed_off.set()
                    try:
                        if name == "get_radio_configuration":
                            result = self.radio_configuration.snapshot()
                        elif name == "preview_radio_changes":
                            result = self.radio_configuration.preview(args["operations"])
                        elif name in ("apply_radio_changes", "update_radio_settings"):

                            def before_commit():
                                check()
                                if admit is None or admit(cancel_event, deadline) is False:
                                    raise RuntimeReadError("forbidden")
                                check()
                                handed_off.set()

                            if name == "apply_radio_changes":
                                result = self.radio_configuration.apply(
                                    args["operations"],
                                    args["expected_revision"],
                                    before_commit,
                                )
                            else:
                                ids, default, _ = controls.radio_targets(self.daemon)
                                target = args.get("radio_id") or default
                                if target not in ids:
                                    raise RuntimeReadError("invalid_arguments")
                                result = self.radio_configuration.update_rf(
                                    args["settings"],
                                    target,
                                    before_commit,
                                )
                        else:
                            result = controls.execute(self.daemon, name, args)
                    except RadioConfigurationError as error:
                        raise RuntimeReadError(error.code) from None
                if name in controls.WRITE_TOOLS:
                    return result
                return bound_envelope(
                    {
                        "source": self._source(),
                        "generated_at": utc_string(now),
                        "observed_at": None,
                        "data_source": (
                            "configuration"
                            if name in ("get_radio_configuration", "preview_radio_changes")
                            else "runtime-cache"
                        ),
                        "availability": "available",
                        "truncated": False,
                        "data": result,
                    },
                    self.settings.limits.max_response_bytes,
                )
            data, observed_at = {}, None
            if name == "get_radio_capabilities":
                data = capabilities.snapshot(
                    self.daemon,
                    **args,
                    cancel_event=cancel_event,
                    deadline=deadline,
                )
                available = data["availability"] == "available"
            elif name == "get_radio_diagnostics":
                data = diagnostics.snapshot(
                    self.daemon,
                    **args,
                    cancel_event=cancel_event,
                    deadline=deadline,
                )
                available = data["availability"] == "available"
            elif name == "get_repeater_status":
                handler = getattr(self.daemon, "repeater_handler", None)
                available = handler is not None
                if available:
                    data = handler.get_monitoring_status()
                    data["version"] = str(__version__)[:128]
                    state = getattr(self.daemon, "radio_status", "unknown")
                    data["radio_state"] = (
                        state if state in ("ok", "disabled", "degraded") else "unknown"
                    )
            elif name == "get_sensor_readings":
                manager = getattr(self.daemon, "sensor_manager", None)
                available = manager is not None
                if available:
                    data = manager.get_monitoring_readings(**args)
                    times = []
                    for reading in data["readings"]:
                        try:
                            times.append(parse_rfc3339(reading.get("timestamp")))
                        except RuntimeReadError:
                            pass
                    observed_at = utc_string(max(times)) if times else None
            elif name == "get_neighbor_links":
                handler = getattr(self.daemon, "repeater_handler", None)
                tracker = getattr(handler, "neighbour_link_tracker", None)
                available = tracker is not None
                if available:
                    data = tracker.get_monitoring_links(**args)
                    times = [row["last_seen"] for row in data["links"] if "last_seen" in row]
                    if times:
                        observed_at = utc_string(datetime.fromtimestamp(max(times), timezone.utc))
            else:
                handler = getattr(self.daemon, "repeater_handler", None)
                storage = getattr(handler, "storage", None)
                available = storage is not None
                data = {"packets": []} if name == "query_packets" else {}
                if available:
                    try:
                        query_args = {key: value for key, value in args.items() if key != "hours"}
                        getter = (
                            storage.query_packet_metadata
                            if name == "query_packets"
                            else storage.get_monitoring_traffic
                        )
                        data = getter(**query_args, cancel_event=cancel_event, deadline=deadline)
                    except MonitoringStorageError as error:
                        # An absent subsystem is handled above without a read.
                        # Configured storage failures are operational tool errors,
                        # never a successful unavailable/empty history envelope.
                        raise RuntimeReadError(error.code) from None
                data["window"] = {
                    "start_time": utc_string(
                        datetime.fromtimestamp(args["start_timestamp"], timezone.utc)
                    ),
                    "end_time": utc_string(
                        datetime.fromtimestamp(args["end_timestamp"], timezone.utc)
                    ),
                }
                if name == "query_packets":
                    times = [row["timestamp"] for row in data["packets"]]
                    latest = max(times) if times else None
                else:
                    latest = data.get("totals", {}).pop("last_observed_timestamp", None)
                    data["hours"] = args["hours"]
                observed_at = (
                    utc_string(datetime.fromtimestamp(latest, timezone.utc))
                    if latest is not None
                    else None
                )
            truncated = bool(data.pop("truncated", False))
            result = bound_envelope(
                {
                    "source": self._source(),
                    "generated_at": utc_string(now),
                    "observed_at": observed_at,
                    "data_source": "runtime-cache+sqlite"
                    if name == "get_radio_diagnostics"
                    else "sqlite"
                    if name in ("query_packets", "get_traffic_summary")
                    else "runtime-cache",
                    "availability": "available" if available else "unavailable",
                    "truncated": truncated,
                    "data": data,
                },
                self.settings.limits.max_response_bytes,
            )
            if name == "query_packets" and result["truncated"] and not data["packets"]:
                raise RuntimeReadError("response_too_large")
            return result

        try:
            remaining = call_deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeReadError("timeout")
            return await asyncio.wait_for(self.lane.run(operation), remaining)
        except asyncio.TimeoutError:
            if name in controls.WRITE_TOOLS and handed_off.is_set():
                return controls.outcome("unknown", "outcome_unknown")
            raise RuntimeReadError("timeout") from None
        except RuntimeReadError:
            raise
        except WorkerError as error:
            if name in controls.WRITE_TOOLS and handed_off.is_set():
                return controls.outcome("unknown", "outcome_unknown")
            raise RuntimeReadError(error.code) from None
