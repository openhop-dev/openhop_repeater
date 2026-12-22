"""Cross-check packet history, dashboard and diagnostic views of one time window."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from repeater.data_acquisition.sqlite_handler import SQLiteHandler
from repeater.data_acquisition.storage_collector import StorageCollector
from repeater.web.api_endpoints import APIEndpoints


@pytest.fixture
def history(tmp_path):
    storage = StorageCollector.__new__(StorageCollector)
    storage.sqlite_handler = SQLiteHandler(tmp_path)
    storage.rrd_handler = None
    api = APIEndpoints.__new__(APIEndpoints)
    api.config = {}
    api.daemon_instance = SimpleNamespace(repeater_handler=SimpleNamespace(storage=storage))
    yield api, storage
    storage.sqlite_handler._connect().close()


@pytest.mark.parametrize("with_rrd", [True, False])
def test_type_totals_match_packet_rows_and_graph_including_open_minute(
    history, monkeypatch, with_rrd
):
    api, storage = history
    now = 1_700_000_033
    monkeypatch.setattr("time.time", lambda: now)
    if with_rrd:
        # A constant rate has no max/min spread; the current minute isn't closed either.
        storage.rrd_handler = Mock()
        storage.rrd_handler.get_packet_type_stats.return_value = {"total_packets": 0}
    for age, kind in [(3601, 1), (3599, 1), (180, 1), (50, 4), (1, 4), (0.5, 4)]:
        storage.sqlite_handler.store_packet({"timestamp": now - age, "type": kind})

    totals = api.packet_type_stats(hours="1")["data"]
    graph = api.packet_type_graph_data(hours="1")["data"]
    assert totals["total_packets"] == api.packet_stats(hours="1")["data"]["total_packets"] == 5
    assert totals["data_source"] == "sqlite"
    assert totals["packet_type_totals"] == {s["name"]: s["data"][0][1] for s in graph["series"]}
    assert sorted(totals["packet_type_totals"].values()) == [2, 3]
    assert api.packet_type_stats(hours="6")["data"]["total_packets"] == 6

    # New rows must invalidate the type breakdown along with the node totals.
    storage.sqlite_handler.store_packet({"timestamp": now, "type": 1})
    assert api.packet_type_stats(hours="1")["data"]["total_packets"] == 6
    assert api.packet_stats(hours="1")["data"]["total_packets"] == 6


@pytest.mark.parametrize("with_rrd", [True, False])
def test_lbt_counts_all_rows_in_the_requested_buckets_but_only_attempted_tx_for_retries(
    history, with_rrd
):
    api, storage = history
    if with_rrd:
        storage.rrd_handler = Mock()
        storage.rrd_handler.get_data.return_value = {
            "timestamps": [0, 60, 120, 180],
            "step": 60,
            "metrics": {"rx_count": [1 / 6, 1 / 6, 1 / 6, None]},
        }
    for ts in [4, 5, 6, 89, 90, 109, 110, 180, 181]:
        storage.sqlite_handler.store_packet(
            {
                "timestamp": ts,
                "type": 1,
                "transmitted": ts in (5, 90),
                "drop_reason": "TX failed" if ts == 6 else None,
                "lbt_attempts": 1 if ts == 6 else 0,
                "lbt_channel_busy": ts in (6, 89),
                "rssi": -80 if ts == 5 else -90 if ts == 89 else None,
                "snr": 0 if ts == 89 else None,
            }
        )

    data = api.lbt_diagnostics(start_timestamp=5, end_timestamp=180, bucket_seconds=90)["data"]
    first, second, third = data["buckets"]
    assert first["rf"]["rx_count"] == 3
    assert first["rf"]["tx_count"] == 1
    assert first["rf"]["drop_count"] == 2
    assert first["rf"]["traffic_volume"] == 4
    assert first["rf"]["packet_loss_rate_pct"] == pytest.approx(200 / 3)
    assert first["rf"]["avg_rssi"] == -85
    assert first["rf"]["avg_snr"] == 0
    assert first["transmissions"] == 2
    assert first["total_attempts"] == 3
    assert first["busy_channel_events"] == 1
    assert first["retry_rate_pct"] == 50
    assert second["rf"]["rx_count"] == 3
    assert third["rf"]["rx_count"] == third["rf"]["drop_count"] == 1
    assert third["transmissions"] == 0
    assert third["retry_rate_pct"] is None
    assert data["summary"]["total_transmissions"] == 3
    assert data["packet_type_buckets"][0]["rf"] == first["rf"]
