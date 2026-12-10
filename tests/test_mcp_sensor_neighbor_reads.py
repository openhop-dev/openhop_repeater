"""Bounded detached cached observations, never sensor polling or neighbour pruning."""

import json
import time
from types import SimpleNamespace

import pytest

from repeater.mcp.runtime import MCPRuntime

from repeater.neighbour_links import NeighbourLink, NeighbourLinkTracker
from repeater.sensors.manager import SensorManager


def test_selected_sensor_cache_is_detached_bounded_and_credential_free():
    manager = SensorManager({})
    manager.read_all = lambda: (_ for _ in ()).throw(AssertionError("hardware polling"))
    manager.get_summary = lambda: (_ for _ in ()).throw(AssertionError("broad snapshot"))
    untouched = {"name": "other", "data": {"password": "do-not-export"}}
    manager._latest_readings = [
        untouched,
        {
            "name": "temperature",
            "type": "synthetic",
            "ok": True,
            "timestamp": "2026-11-26T04:00:00.125+00:00",
            "error": "do-not-export",
            "data": {
                "temperature": {"value": 21.25, "unit": "°C", "token": "do-not-export"},
                "message": "x" * 10000,
                "url": "https://user:do-not-export@example.test",
            },
            "metrics": [
                {
                    "path": "/temperature/value",
                    "unit": "°C",
                    "label": "Temperature",
                    "type": "number",
                    "password": "do-not-export",
                }
            ],
        },
    ]
    getter = getattr(manager, "get_monitoring_readings", None)
    assert callable(getter), "source-select bounded cache getter is absent"
    result = getter(names=["temperature"], limit=1, max_string_length=40)
    assert result["readings"][0]["timestamp"] == "2026-11-26T04:00:00.125+00:00"
    assert result["readings"][0]["data"]["temperature"] == {"value": 21.25, "unit": "°C"}
    assert result["readings"][0]["metrics"][0]["path"] == "/temperature/value"
    assert "do-not-export" not in json.dumps(result)
    assert len(result["readings"][0]["data"]["message"]) == 40
    assert result["truncated"]
    result["readings"][0]["data"]["temperature"]["value"] = 0
    assert manager._latest_readings[1]["data"]["temperature"]["value"] == 21.25


def test_neighbor_top_n_preserves_inactive_and_per_radio_observations_without_mutation():
    tracker = NeighbourLinkTracker({})
    now, mono = time.time(), time.monotonic()
    for index in range(6):
        width = 1 if index % 2 else 2
        link = NeighbourLink(
            peer_hash=f"{index:0{width * 2}X}",
            path_hash_size=width,
            first_seen=now - 1000,
            last_seen=now - index * 100,
            last_seen_monotonic=mono - index * 100,
        )
        link.update(
            now=now - index * 100,
            now_monotonic=mono - index * 100,
            rssi=-90,
            snr=2.5,
            score=0.5,
            is_duplicate=False,
            alpha=0.2,
            rx_radio_id="radio-a",
        )
        link.update(
            now=now - index * 100 - 10,
            now_monotonic=mono - index * 100 - 10,
            rssi=-100,
            snr=1.5,
            score=0.4,
            is_duplicate=False,
            alpha=0.2,
            rx_radio_id="radio-b",
        )
        tracker.links[f"{width}:{link.peer_hash}"] = link
    tracker.snapshot = lambda **kwargs: (_ for _ in ()).throw(AssertionError("broad snapshot"))
    tracker.purge_expired_locked = lambda *args: (_ for _ in ()).throw(AssertionError("write"))
    getter = getattr(tracker, "get_monitoring_links", None)
    assert callable(getter), "bounded neighbour selection is absent"
    result = getter(limit=3, active_within_seconds=90)
    assert [row["peer_hash"] for row in result["links"]] == ["0000", "01", "0002"]
    assert [row["active"] for row in result["links"]] == [True, False, False]
    assert result["links"][0]["radios"][0]["last_seen"] == now
    assert result["links"][0]["radios"][1]["last_seen"] == now - 10
    assert all("reachable" not in row for row in result["links"])
    assert result["selection_complete"] and result["truncated"]
    partial = getter(limit=3, active_within_seconds=90, work_budget=2)
    assert not partial["selection_complete"] and partial["truncated"]
    assert len(tracker.links) == 6
    result["links"][0]["radios"][0]["sample_count"] = 0
    assert tracker.links["2:0000"].radios["radio-a"].sample_count == 1


def test_neighbor_limit_selects_most_recent_after_wall_clock_moves_back():
    tracker = NeighbourLinkTracker({})
    mono = time.monotonic()
    tracker.links["1:AA"] = NeighbourLink("AA", 1, 2000, 2000, mono - 300)
    tracker.links["1:BB"] = NeighbourLink("BB", 1, 1000, 1000, mono - 5)

    (link,) = tracker.get_monitoring_links(limit=1, active_within_seconds=90)["links"]
    assert link["peer_hash"] == "BB"
    assert link["active"] and link["last_seen"] == 1000


def test_neighbor_hash_is_not_shortened_to_a_different_width_identity():
    tracker = NeighbourLinkTracker({})
    tracker.links["4:000000AA"] = NeighbourLink("000000AA", 4, 1, 2, time.monotonic())
    result = tracker.get_monitoring_links(limit=1)
    assert result["links"][0]["peer_hash"] == "000000AA"
    assert result["links"][0]["path_hash_size"] == 4


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "budget,names,observed_at",
    [
        (16384, ["sensor-1", "sensor-2"], "2026-11-26T04:02:00Z"),
        (8192, ["sensor-1"], "2026-11-26T04:01:00.125000Z"),
        (4096, [], None),
    ],
)
async def test_runtime_sensor_observation_time_tracks_returned_readings(budget, names, observed_at):
    manager = SensorManager({})
    manager._latest_readings = [
        {
            "name": f"sensor-{i}",
            "type": "synthetic",
            "ok": True,
            "timestamp": f"2026-11-26T04:0{i}:00{'.125' if i == 1 else ''}+00:00",
            "data": {f"reading-{j}": "x" * 170 for j in range(8)},
        }
        for i in range(3)
    ]
    settings = SimpleNamespace(
        limits=SimpleNamespace(
            max_concurrent_calls=1,
            max_pending_calls=1,
            request_timeout_seconds=1,
            max_rows=50,
            max_history_hours=168,
            max_response_bytes=budget,
        ),
        permissions=SimpleNamespace(monitoring=True),
        public_url="",
    )
    daemon = SimpleNamespace(sensor_manager=manager, config={}, local_identity=None)
    runtime = MCPRuntime(daemon, settings)
    try:
        result = await runtime.call("get_sensor_readings", {"names": ["sensor-1", "sensor-2"]})
    finally:
        await runtime.close()
    assert result["availability"] == "available"
    assert result["data_source"] == "runtime-cache"
    assert result["truncated"] is (len(names) < 2)
    assert [row["name"] for row in result["data"]["readings"]] == names
    assert result["observed_at"] == observed_at
    assert len(json.dumps(result).encode()) < settings.limits.max_response_bytes // 3


@pytest.mark.asyncio
async def test_runtime_neighbors_label_recency_without_asserting_reachability():
    tracker = NeighbourLinkTracker({})
    now, mono = time.time(), time.monotonic()
    tracker.links["1:AA"] = NeighbourLink("AA", 1, now - 1000, now - 100, mono - 100)
    settings = SimpleNamespace(
        limits=SimpleNamespace(
            max_concurrent_calls=1,
            max_pending_calls=1,
            request_timeout_seconds=1,
            max_rows=50,
            max_history_hours=168,
            max_response_bytes=65536,
        ),
        permissions=SimpleNamespace(monitoring=True),
        public_url="",
    )
    daemon = SimpleNamespace(
        repeater_handler=SimpleNamespace(neighbour_link_tracker=tracker),
        config={},
        local_identity=None,
    )
    runtime = MCPRuntime(daemon, settings)
    try:
        result = await runtime.call("get_neighbor_links", {"active_within_seconds": 90, "limit": 2})
    finally:
        await runtime.close()
    assert result["data"]["links"][0]["active"] is False
    assert result["data"]["links"][0]["path_hash_size"] == 1
    assert result["observed_at"].endswith("Z")
    assert "reachable" not in str(result)


def test_sensor_nested_entry_budget_bounds_source_work_not_only_output_size():
    inspected = []

    class CountedKey(str):
        def lower(self):
            inspected.append(str(self))
            return super().lower()

    manager = SensorManager({})
    manager._latest_readings = [
        {
            "name": "selected",
            "data": {
                CountedKey(f"group-{i}"): {CountedKey(f"field-{j}"): j for j in range(100)}
                for i in range(100)
            },
        }
    ]
    result = manager.get_monitoring_readings(names=["selected"], limit=1, entry_budget=16)
    assert len(inspected) <= 16, "nested traversal spent its budget then kept inspecting siblings"
    assert result["truncated"]


def test_sensor_cache_source_selection_never_copies_unselected_payloads():
    class Unselected(dict):
        def items(self):
            raise AssertionError("unselected payload inspected")

    class CountedList(list):
        inspected = 0

        def __iter__(self):
            for item in super().__iter__():
                self.inspected += 1
                yield item

    manager = SensorManager({})
    source = CountedList(
        {"name": f"other-{i}", "data": Unselected(secret="hidden")} for i in range(10000)
    )
    manager._latest_readings = source
    result = manager.get_monitoring_readings(names=["selected"], limit=1, work_budget=7)
    assert source.inspected == 7 and result["readings"] == []
    assert not result["selection_complete"] and result["truncated"]


def test_sensor_descriptor_cannot_reexport_removed_credentials_as_display_value():
    manager = SensorManager({})
    descriptor = {
        "id": "/cpu/temp",
        "source_path": "/cpu/temp",
        "data_key": "temperature",
        "label": "CPU temperature",
        "unit": "°C",
        "kind": "number",
        "category": "measurement",
        "available": True,
    }
    manager._latest_readings = [
        {
            "name": "synthetic",
            "ok": True,
            "data": {"temperature": 21.25, "api_key": "DO_NOT_EXPORT"},
            "metrics": [
                descriptor,
                {
                    "id": "/auth/password",
                    "source_path": "/auth/password",
                    "data_key": "password",
                    "label": "Password",
                    "display_value": "DO_NOT_EXPORT",
                },
            ],
        }
    ]
    result = manager.get_monitoring_readings(limit=1)
    assert result["readings"][0]["metrics"] == [descriptor]
    assert "DO_NOT_EXPORT" not in json.dumps(result)


@pytest.mark.asyncio
async def test_omitted_limit_respects_smaller_configured_row_cap():
    manager = SensorManager({})
    manager._latest_readings = [{"name": f"sensor-{i}", "data": {"value": i}} for i in range(3)]
    settings = SimpleNamespace(
        limits=SimpleNamespace(
            max_concurrent_calls=1,
            max_pending_calls=1,
            request_timeout_seconds=1,
            max_rows=2,
            max_history_hours=168,
            max_response_bytes=65536,
        ),
        permissions=SimpleNamespace(monitoring=True),
        public_url="",
    )
    runtime = MCPRuntime(SimpleNamespace(sensor_manager=manager, config={}), settings)
    try:
        result = await runtime.call("get_sensor_readings", {})
    finally:
        await runtime.close()
    assert len(result["data"]["readings"]) == 2 and result["truncated"]


def test_numeric_error_telemetry_and_its_descriptor_are_not_treated_as_credentials():
    manager = SensorManager({})
    descriptor = {
        "id": "/ERR",
        "source_path": "/ERR",
        "data_key": "error_code",
        "label": "Error",
        "unit": None,
        "kind": "number",
        "available": True,
    }
    manager._latest_readings = [
        {
            "name": "synthetic",
            "data": {"error_code": 5, "error_count": 7, "error": "PRIVATE_DIAGNOSTIC"},
            "metrics": [descriptor],
        }
    ]
    result = manager.get_monitoring_readings(limit=1)
    assert result["readings"][0]["data"] == {"error_code": 5, "error_count": 7}
    assert result["readings"][0]["metrics"] == [descriptor]
    assert "PRIVATE_DIAGNOSTIC" not in json.dumps(result)
