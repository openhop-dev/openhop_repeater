"""Stored path evidence, identity ambiguity and bounded, read-only HTTP access."""

import json
import sqlite3
import threading
import time
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock

import cherrypy
import pytest

from repeater.data_acquisition.sqlite_handler import SQLiteHandler
from repeater.path_analytics import PathAnalyticsUnavailable, path_explorer
from repeater.web.api_endpoints import APIEndpoints
from tests.test_network_usage_http import usage_http as usage_http

END = int(time.time()) - 100
PROFILES = [{"radio_id": "a"}, {"radio_id": "b"}]


@pytest.fixture
def history(tmp_path):
    return SQLiteHandler(tmp_path)


def store(history, *, hops=None, identity="11" * 8, **extra):
    row = {
        "timestamp": END - 10,
        "type": 5,
        "route": 1,
        "length": 30,
        "rssi": -90,
        "snr": 3.5,
        "original_path": ["AA", "BB"] if hops is None else hops,
        "rx_radio_id": "a",
        "packet_hash": identity,
        **extra,
    }
    history.store_packet(row)


def report(history, **kwargs):
    return path_explorer(history, end_timestamp=END, radio_profiles=PROFILES, **kwargs)


def test_cross_path_and_radio_duplicates_do_not_inflate_unique_packets(history):
    store(history, transmitted=True)
    store(history, hops=["CC", "BB"], is_duplicate=True)
    store(history, hops=["AA", "BB"], rx_radio_id="b", is_duplicate=True)
    store(history, identity="22" * 8)
    data = report(history)
    assert data["summary"]["observations"] == 4
    assert data["summary"]["unique_packets"] == 2
    assert data["summary"]["repeated_observations"] == 2
    assert next(n for n in data["nodes"] if n["hash"] == "BB")["unique_packets"] == 2
    assert len(data["paths"]) == 3
    edge = next(
        e for e in data["edges"] if e["source"] == "1:BB" and e["target"] == "observer:radio:a"
    )
    assert edge["unique_packets"] == 2 and edge["rssi_mean"] == -90
    assert all("rssi_mean" not in edge for edge in data["edges"] if edge["kind"] == "sequence")
    assert all("rssi_mean" not in node for node in data["nodes"])
    assert sum(b["observations"] for b in data["timeline"]) == 4
    assert set(data["paths"][0]["samples"][0]) == {
        "id",
        "timestamp",
        "type",
        "packet_hash",
        "is_duplicate",
    }


def test_only_recorded_flood_paths_and_half_open_window_are_used(history):
    for route in (0, 1, 2, 3):
        store(history, route=route)
    store(history, type=9)
    store(history, hops=[])
    store(history, hops=["AB", "ABCD"])
    store(history, hops=["not hex"])
    store(history, timestamp=END)
    store(history, timestamp=END - 3600)
    store(history, timestamp=END - 3601)
    data = report(history)
    assert data["summary"]["observations"] == 3
    assert data["coverage"]["excluded"] == {
        "direct_or_other_route": 2,
        "trace": 1,
        "missing_or_invalid_path": 3,
    }
    assert data["coverage"]["limited"] is None


def test_legacy_missing_hash_does_not_invent_unique_counts(history):
    store(history, identity=None)
    data = report(history)
    assert data["summary"]["unique_packets"] is None
    assert data["summary"]["repeated_observations"] is None
    assert data["summary"]["unidentified_observations"] == 1


def test_ambiguous_names_and_hash_widths_stay_distinct(history):
    store(history, hops=["AA"])
    store(history, hops=["AABB"])
    with history._connect() as conn:
        for key, name in [("AABB" + "11" * 30, "First"), ("AACC" + "22" * 30, "Second")]:
            conn.execute(
                "INSERT INTO adverts(timestamp,pubkey,node_name,is_repeater,is_new_neighbor,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)",
                (END - 30, key, name, 1, 0, END - 100, END - 30),
            )
        conn.execute(
            "UPDATE adverts SET timestamp=?,node_name=? WHERE pubkey=?",
            (END - 20, "Renamed", "AABB" + "11" * 30),
        )
        conn.execute(
            "INSERT INTO adverts(timestamp,pubkey,node_name,is_repeater,is_new_neighbor,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)",
            (END + 1, "DDEE" + "33" * 30, "Future", 1, 0, END - 100, END + 1),
        )
    nodes = {n["id"]: n for n in report(history)["nodes"]}
    assert nodes["1:AA"]["name"] is None and nodes["1:AA"]["candidate_count"] == 2
    assert nodes["2:AABB"]["name"] == "Renamed" and nodes["2:AABB"]["candidate_count"] == 1


def test_radio_scope_only_infers_legacy_ingress_for_single_radio(history):
    store(history, rx_radio_id=None)
    store(history)
    assert report(history, radio_id="a")["summary"]["observations"] == 1
    data = path_explorer(
        history, end_timestamp=END, radio_id="a", radio_profiles=[{"radio_id": "a"}]
    )
    assert data["summary"]["observations"] == 2
    assert report(history)["summary"]["observations"] == 2
    assert any(p["radio_id"] is None for p in report(history)["paths"])


@pytest.mark.parametrize(
    "kwargs",
    [
        {"hours": 0},
        {"hours": "1.0"},
        {"hours": True},
        {"end_timestamp": float("nan")},
        {"end_timestamp": float("inf")},
        {"end_timestamp": 0},
        {"radio_id": "missing"},
    ],
)
def test_invalid_parameters_are_rejected(history, kwargs):
    with pytest.raises(ValueError):
        path_explorer(history, radio_profiles=PROFILES, **kwargs)


def test_limits_are_explicit_and_recent_rows_are_kept(history, monkeypatch):
    store(history, timestamp=END - 30)
    store(history, identity="22" * 8, timestamp=END - 20)
    store(history, identity="33" * 8, timestamp=END - 10)
    monkeypatch.setattr("repeater.path_analytics.MAX_ROWS", 2)
    data = report(history)
    assert data["summary"]["observations"] == 2
    assert data["coverage"]["limited"] == "row_limit"
    assert data["coverage"]["oldest_scanned_timestamp"] == END - 20


def test_report_never_creates_a_missing_database(tmp_path):
    history = SQLiteHandler.__new__(SQLiteHandler)
    history.sqlite_path = tmp_path / "missing.db"
    with pytest.raises(Exception):
        report(history)
    assert not history.sqlite_path.exists()


def test_concurrent_reports_are_bounded_and_writer_can_checkpoint(history, monkeypatch):
    store(history)
    import repeater.path_analytics as module

    assert module._gate.acquire(blocking=False)
    try:
        with pytest.raises(PathAnalyticsUnavailable):
            report(history)
    finally:
        module._gate.release()
    before = history.sqlite_path.stat().st_mtime_ns
    report(history)
    assert history.sqlite_path.stat().st_mtime_ns == before
    with history._connect() as conn:
        assert conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()[0] == 0
    store(history, identity="44" * 8)
    assert report(history)["summary"]["observations"] == 2


def test_api_get_contract_rejects_mutations_and_returns_safe_errors(history, monkeypatch):
    api = APIEndpoints.__new__(APIEndpoints)
    api._get_storage = lambda: SimpleNamespace(sqlite_handler=history)
    api._active_radio_profiles = lambda: PROFILES
    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="POST"))
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(status=200, headers={}))
    assert api.path_explorer()["success"] is False and cherrypy.response.status == 405
    cherrypy.request.method = "GET"
    cherrypy.response.status = 200
    assert api.path_explorer(hours="bad")["success"] is False and cherrypy.response.status == 400
    store(history)
    cherrypy.response.status = 200
    assert api.path_explorer(end_timestamp=END)["data"]["summary"]["observations"] == 1
    api._get_storage = Mock(side_effect=RuntimeError("private path/password"))
    result = api.path_explorer()
    assert cherrypy.response.status == 503 and "private" not in json.dumps(result)


def test_replay_uses_fixed_start_and_exclusive_snapshot_end(history):
    store(history, timestamp=END - 200, identity="AA" * 8)
    store(history, timestamp=END - 50, identity="BB" * 8)
    data = path_explorer(
        history,
        hours=1,
        start_timestamp=END - 300,
        end_timestamp=END - 100,
        radio_profiles=PROFILES,
    )
    assert data["summary"]["observations"] == 1
    assert data["start_timestamp"] == END - 300 and data["end_timestamp"] == END - 100
    assert len(data["timeline"]) == 60 and sum(b["observations"] for b in data["timeline"]) == 1
    with pytest.raises(ValueError):
        path_explorer(
            history, hours=1, start_timestamp=END - 4000, end_timestamp=END, radio_profiles=PROFILES
        )


def test_one_read_snapshot_allows_concurrent_wal_writer(history, monkeypatch):
    from contextlib import contextmanager

    original = history.monitoring_read_connection
    writer_done = []
    public_key = "AA" + "11" * 31
    with history._connect() as conn:
        conn.execute(
            "INSERT INTO adverts(timestamp,pubkey,node_name,is_repeater,is_new_neighbor,first_seen,last_seen) VALUES(?,?,?,?,?,?,?)",
            (END - 20, public_key, "Original", 1, 0, END - 100, END - 20),
        )

    def write():
        store(history, identity="FE" * 8)
        with history._connect() as conn:
            conn.execute("UPDATE adverts SET node_name='Renamed' WHERE pubkey=?", (public_key,))
        writer_done.append(True)

    @contextmanager
    def connection(**kwargs):
        with original(**kwargs) as conn:

            class Wrapper:
                count = 0

                def execute(self, sql, args=()):
                    cursor = conn.execute(sql, args)
                    if "FROM packets" in sql:
                        self.count += 1
                        if self.count == 2:
                            thread = threading.Thread(target=write)
                            thread.start()
                            thread.join(2)
                            assert not thread.is_alive()
                    return cursor

            yield Wrapper()

    store(history)
    monkeypatch.setattr(history, "monitoring_read_connection", connection)
    data = report(history)
    assert writer_done == [True] and data["summary"]["observations"] == 1
    assert sum(p["observations"] for p in data["paths"]) == 1
    assert next(n for n in data["nodes"] if n["hash"] == "AA")["name"] == "Original"
    monkeypatch.setattr(history, "monitoring_read_connection", original)
    data = report(history)
    assert data["summary"]["observations"] == 2
    assert next(n for n in data["nodes"] if n["hash"] == "AA")["name"] == "Renamed"


@pytest.mark.parametrize("abort", [False, True])
def test_snapshot_streams_limited_metadata_and_closes_on_early_exit(history, abort):
    for index in range(3):
        store(history, timestamp=END - 10 + index, payload="private packet body")
    with pytest.raises(RuntimeError, match="stop aggregation") if abort else nullcontext():
        with history.path_explorer_snapshot(
            start_timestamp=END - 3600,
            end_timestamp=END,
            radio_id=None,
            single_radio_id=None,
            row_limit=2,
            cancel_event=threading.Event(),
            deadline=time.monotonic() + 5,
        ) as snapshot:
            row = next(snapshot.packets())
            assert row["timestamp"] == END - 8
            assert set(row.keys()) == {
                "id",
                "timestamp",
                "type",
                "route",
                "rssi",
                "snr",
                "is_duplicate",
                "packet_hash",
                "original_path",
                "rx_radio_id",
            }
            assert sum(1 for _ in snapshot.packets()) == 2
            if abort:
                raise RuntimeError("stop aggregation")
    with pytest.raises(sqlite3.ProgrammingError):
        snapshot.packets()
    with history._connect() as conn:
        assert conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0


def test_authenticated_http_dispatch_read_only_and_no_root_alias(usage_http, monkeypatch):
    get, collector = usage_http
    monkeypatch.setattr(
        APIEndpoints,
        "_get_storage",
        lambda self: SimpleNamespace(sqlite_handler=collector.database),
    )
    monkeypatch.setattr(APIEndpoints, "_active_radio_profiles", lambda self: PROFILES)
    store(collector.database, payload="synthetic-body-must-not-appear")
    path = "/api/path_explorer"
    status, body = get(f"?hours=1&end_timestamp={END}", path=path)
    data = json.loads(body)["data"]
    assert status == 200 and data["summary"]["observations"] == 1
    assert b"synthetic-body" not in body
    assert get(path=path, authenticated=False)[0] == 401
    assert get(path="/path_explorer")[0] == 404
    assert get(path=path, method="POST")[0] == 405
    assert get("?hours=168", path=path)[0] == 400
    assert get("?hours=1&radio_id=missing", path=path)[0] == 400


def test_unattributed_ingress_cannot_collide_with_a_configured_radio_name(history):
    store(history, rx_radio_id=None)
    store(history, rx_radio_id="unattributed")
    roots = {edge["target"] for edge in report(history)["edges"] if edge["kind"] == "last_hop"}
    assert roots == {"observer:unknown", "observer:radio:unattributed"}
