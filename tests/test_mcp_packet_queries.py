"""Real SQLite metadata-only monitoring reads and cooperative database deadlines."""

import asyncio
import sqlite3
import threading
import time
from collections import Counter
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from repeater.data_acquisition.sqlite_handler import MonitoringStorageError, SQLiteHandler
from repeater.data_acquisition.storage_collector import StorageCollector
from repeater.mcp.runtime import MCPRuntime, RuntimeReadError
from repeater.mcp.workers import WorkerError, WorkerLane


@pytest.fixture
def history(tmp_path):
    handler = SQLiteHandler(tmp_path)
    conn = handler._connect()
    conn.executemany(
        "INSERT INTO packets(timestamp,type,route,length,transmitted,is_duplicate,"
        "packet_hash,payload,raw_packet,transport_codes,original_path,drop_reason,rx_radio_id,tx_radio_id) "
        "VALUES (?,1,1,20,?,?,'same-hash','PRIVATE_BODY','PRIVATE_RAW','PRIVATE_CODE',"
        "'PRIVATE_PATH',?,'radio-a','radio-b')",
        [
            (100.25, 0, 0, None),
            (101.25, 1, 0, None),
            (101.25, 0, 1, "Duplicate"),
            (102.25, 0, 0, "sensitive failure text"),
            (103.25, 1, 0, None),
        ],
    )
    conn.commit()
    yield handler
    conn.close()
    handler._local.conn = None


def test_packet_metadata_read_is_half_open_stable_and_never_selects_bodies(history, monkeypatch):
    getter = getattr(history, "query_packet_metadata", None)
    assert callable(getter), "strict metadata-only read seam absent"
    real_connect = sqlite3.connect
    opened = []
    forbidden = {
        "payload",
        "raw_packet",
        "transport_codes",
        "original_path",
        "forwarded_path",
        "header",
        "path_hash",
    }

    class OwnedConnection(sqlite3.Connection):
        closed = False

        def close(self):
            self.closed = True
            super().close()

    def connect(*args, **kwargs):
        assert kwargs.get("uri") is True and "mode=ro" in args[0]
        conn = real_connect(*args, factory=OwnedConnection, **kwargs)

        def authorizer(action, table, column, db, trigger):
            if action == sqlite3.SQLITE_READ and column in forbidden:
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        conn.set_authorizer(authorizer)
        opened.append(conn)
        return conn

    monkeypatch.setattr(sqlite3, "connect", connect)
    result = getter(
        start_timestamp=100.25,
        end_timestamp=103.25,
        limit=3,
        cancel_event=threading.Event(),
        deadline=time.monotonic() + 2,
    )
    assert [row["id"] for row in result["packets"]] == [4, 3, 2]
    assert result["truncated"]
    assert [row["packet_hash"] for row in result["packets"]][1:] == ["same-hash", "same-hash"]
    assert not any(forbidden.intersection(row) for row in result["packets"])
    assert "sensitive" not in str(result) and "PRIVATE" not in str(result)
    assert opened and all(conn.closed for conn in opened)


def test_monitoring_rows_and_summary_share_safe_drop_reasons(history):
    cases = [
        ("FLOOD loop detected (strict)", "FLOOD loop detected (strict)"),
        ("Max flood hops limit reached (62/48)", "Max flood hops limit reached"),
        ("Max flood hops limit reached (53/48)", "Max flood hops limit reached"),
        ("Path would exceed MAX_PATH_SIZE", "Path would exceed MAX_PATH_SIZE"),
        ("advert penalty box active (90.0s remaining)", "advert penalty box active"),
        ("advert min-interval hit (14.61s < 30.00s)", "advert min-interval hit"),
        ("advert rate limit exceeded", "advert rate limit exceeded"),
        ("trace_received", "trace_received"),
        ("FLOOD loop detected (private text)", "Other recorded reason"),
        ("private failure", "Other recorded reason"),
        ("", None),
        (None, None),
    ]
    with history._connect() as conn:
        conn.executemany(
            "INSERT INTO packets(timestamp,type,route,length,transmitted,is_duplicate,drop_reason) "
            "VALUES (200,1,1,20,0,0,?)",
            [(reason,) for reason, _ in cases],
        )
    window = {
        "start_timestamp": 200,
        "end_timestamp": 201,
        "cancel_event": threading.Event(),
        "deadline": time.monotonic() + 2,
    }
    packets = history.query_packet_metadata(**window)["packets"]
    assert [p["drop_reason"] for p in reversed(packets)] == [label for _, label in cases]
    groups = history.get_monitoring_traffic(**window)["not_transmitted_reasons"]
    assert {g["reason"]: g["record_count"] for g in groups} == Counter(
        label or "No recorded reason" for _, label in cases
    )


def test_traffic_summary_reads_one_coherent_wal_snapshot(history, monkeypatch):
    getter = getattr(history, "get_monitoring_traffic", None)
    assert callable(getter), "transactional traffic read absent"
    real_connect = sqlite3.connect
    wrote = threading.Event()
    errors = []
    threads = []
    committed_during_reads = []

    def writer():
        try:
            with real_connect(history.volatile_path) as conn:
                conn.execute(
                    "INSERT INTO packets(timestamp,type,route,length,transmitted,is_duplicate) "
                    "VALUES (100.75,2,1,12,0,0)"
                )
        except Exception as error:
            errors.append(type(error).__name__)
        finally:
            wrote.set()

    def connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)

        def trace(sql):
            if "GROUP BY type" in sql and not threads:
                thread = threading.Thread(target=writer, name="synthetic-wal-writer")
                threads.append(thread)
                thread.start()
                # sqlite trace callbacks swallow raised assertions; retain the
                # timing oracle and assert outside the callback instead.
                committed_during_reads.append(wrote.wait(2))

        conn.set_trace_callback(trace)
        return conn

    monkeypatch.setattr(sqlite3, "connect", connect)
    try:
        result = getter(
            start_timestamp=100.25,
            end_timestamp=103.25,
            limit=50,
            cancel_event=threading.Event(),
            deadline=time.monotonic() + 3,
        )
    finally:
        for thread in threads:
            thread.join(2)
    assert not errors and wrote.is_set()
    assert committed_during_reads == [True], (
        "WAL writer must commit before subsequent snapshot reads"
    )
    assert result["totals"]["record_count"] == 4
    assert sum(row["record_count"] for row in result["packet_types"]) == 4
    assert sum(row["record_count"] for row in result["radios"]) == 4
    assert result["totals"]["not_transmitted_count"] == 3
    assert result["totals"]["local_tx_recorded_count"] == 1
    assert "loss" not in str(result) and "delivery" not in str(result)
    next_result = getter(
        start_timestamp=100.25,
        end_timestamp=103.25,
        limit=50,
        cancel_event=threading.Event(),
        deadline=time.monotonic() + 2,
    )
    assert next_result["totals"]["record_count"] == 5


def packet_runtime(history, **overrides):
    collector = StorageCollector.__new__(StorageCollector)
    collector.sqlite_handler = history
    limits = dict(
        max_concurrent_calls=1,
        max_pending_calls=1,
        request_timeout_seconds=1,
        max_rows=50,
        max_history_hours=168,
        max_response_bytes=65536,
    )
    limits.update(overrides)
    daemon = SimpleNamespace(
        repeater_handler=SimpleNamespace(storage=collector), config={}, local_identity=None
    )
    settings = SimpleNamespace(
        limits=SimpleNamespace(**limits),
        permissions=SimpleNamespace(monitoring=True),
        public_url="",
    )
    return MCPRuntime(daemon, settings)


@pytest.mark.asyncio
async def test_exact_hash_pages_resume_from_last_visible_packet(history):
    conn = history._connect()
    conn.execute("UPDATE packets SET packet_hash='other-hash' WHERE id=4")
    conn.commit()
    runtime = packet_runtime(history, max_response_bytes=2350)
    window = {"start_time": "1970-01-01T00:01:40Z", "end_time": "1970-01-01T00:01:44Z"}
    args = {**window, "packet_hash": "same-hash", "limit": 3}
    seen = []
    try:
        for _ in range(4):
            result = await runtime.call("query_packets", args)
            rows = result["data"]["packets"]
            assert rows and all(row["packet_hash"] == "same-hash" for row in rows)
            if not seen:
                assert len(rows) < args["limit"]  # byte budget, not only the SQL row limit
            seen.extend(row["id"] for row in rows)
            if not result["truncated"]:
                break
            args["before"] = {k: rows[-1][k] for k in ("timestamp", "id")}
        assert seen == [5, 3, 2, 1]  # 3 and 2 share a timestamp
        assert not result["truncated"]
        missing = await runtime.call("query_packets", {**window, "packet_hash": "same"})
        assert not missing["data"]["packets"]
        runtime.settings.limits.max_response_bytes = 1300
        with pytest.raises(RuntimeReadError, match="response_too_large"):
            await runtime.call("query_packets", window)
        for bad in (
            {"before": {"timestamp": 101.25, "id": 2}},
            {**window, "before": {"timestamp": float("nan"), "id": 2}},
            {**window, "before": {"timestamp": 101.25, "id": 2**63}},
            {**window, "before": {"timestamp": 101.25, "id": True}},
            {**window, "packet_hash": "x" * 65},
        ):
            with pytest.raises(RuntimeReadError, match="invalid_arguments"):
                await runtime.call("query_packets", bad)
    finally:
        await runtime.close()


@pytest.mark.asyncio
async def test_runtime_packet_query_validates_aware_window_and_preserves_duplicate_records(history):
    runtime = packet_runtime(history)
    try:
        result = await runtime.call(
            "query_packets",
            {
                "start_time": "1970-01-01T00:01:40.25Z",
                "end_time": "1970-01-01T01:01:43.25+01:00",
                "packet_type": 1,
                "route": 1,
                "limit": 3,
            },
        )
        assert [row["id"] for row in result["data"]["packets"]] == [4, 3, 2]
        assert result["truncated"] and result["data_source"] == "sqlite"
        assert result["data"]["window"] == {
            "start_time": "1970-01-01T00:01:40.250000Z",
            "end_time": "1970-01-01T00:01:43.250000Z",
        }
        assert result["observed_at"] == "1970-01-01T00:01:42.250000Z"
        for bad in (
            "1970-01-01T00:01:40",
            "1970-01-01",
            "not-a-time",
            100.25,
            float("nan"),
            "1970-01-01T00:00:00+01:60",
            "9999-01-01T00:00:00Z",
        ):
            with pytest.raises(RuntimeReadError) as error:
                await runtime.call("query_packets", {"start_time": bad})
            assert error.value.code == "invalid_arguments"
        for args in (
            {"start_time": "1970-01-01T00:01:40Z", "end_time": "1970-01-01T00:01:39Z"},
            {"start_time": "1970-01-01T00:01:40Z", "end_time": "1971-01-01T00:01:40Z"},
            {"route": True},
            {"packet_type": "1"},
            {"limit": 100000},
            {"payload": "x"},
        ):
            with pytest.raises(RuntimeReadError) as error:
                await runtime.call("query_packets", args)
            assert error.value.code == "invalid_arguments"
    finally:
        await runtime.close()


@pytest.mark.asyncio
async def test_runtime_traffic_hours_enum_defaults_and_excludes_future(history, monkeypatch):
    import repeater.mcp.runtime as runtime_module

    calls = []

    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            calls.append(1)
            return datetime.fromtimestamp(102.25, timezone.utc)

    monkeypatch.setattr(runtime_module, "datetime", FixedDateTime)
    runtime = packet_runtime(history, max_history_hours=6)
    try:
        result = await runtime.call("get_traffic_summary", {})
        assert len(calls) == 1
        assert result["data"]["hours"] == 6
        assert result["data"]["totals"]["record_count"] == 3
        assert result["observed_at"] == "1970-01-01T00:01:41.250000Z"
        assert result["data"]["window"]["end_time"] == "1970-01-01T00:01:42.250000Z"
        assert result["data_source"] == "sqlite"
        for hours in (1, 6):
            assert (await runtime.call("get_traffic_summary", {"hours": hours}))["data"][
                "hours"
            ] == hours
        for hours in (0, 2, 24, 168, True, 1.0, "6", float("inf")):
            with pytest.raises(RuntimeReadError) as error:
                await runtime.call("get_traffic_summary", {"hours": hours})
            assert error.value.code == "invalid_arguments"
    finally:
        await runtime.close()


@pytest.mark.asyncio
async def test_incident_traffic_window_and_sparse_buckets(history):
    runtime = packet_runtime(history, max_rows=3)
    start = "1970-01-01T00:01:38.250000Z"
    end = "1970-01-01T00:01:43.250000Z"
    args = {"start_time": start, "end_time": end}
    try:
        data = (await runtime.call("get_traffic_summary", {**args, "bucket_seconds": 2}))["data"]
        assert data["window"] == args and data["hours"] is None
        assert data["totals"]["record_count"] == 4  # row at end excluded
        assert [
            (b["start_timestamp"], b["record_count"], b["duplicate_count"]) for b in data["buckets"]
        ] == [(100.25, 3, 1), (102.25, 1, 0)]
        assert sum(b["local_tx_recorded_count"] for b in data["buckets"]) == 1
        assert sum(b["not_transmitted_count"] for b in data["buckets"]) == 3
        assert "buckets" not in (await runtime.call("get_traffic_summary", args))["data"]
        for invalid in (
            {"start_time": start},
            {"end_time": end},
            {**args, "hours": 1},
            {**args, "bucket_seconds": 1},
            {**args, "bucket_seconds": True},
            {**args, "bucket_seconds": 0},
            {**args, "start_time": end},
        ):
            with pytest.raises(RuntimeReadError, match="invalid_arguments"):
                await runtime.call("get_traffic_summary", invalid)
    finally:
        await runtime.close()


@pytest.mark.asyncio
async def test_bucket_boundary_does_not_round_packet_into_wrong_interval(history):
    with history._connect() as conn:
        conn.executemany(
            "INSERT INTO packets(timestamp,type,route,length,transmitted,is_duplicate) VALUES (?,1,1,10,0,0)",
            [(1.3999999999999997,), (1.4,)],
        )
    runtime = packet_runtime(history)
    try:
        result = await runtime.call(
            "get_traffic_summary",
            {
                "start_time": "1970-01-01T00:00:00.4Z",
                "end_time": "1970-01-01T00:00:02.4Z",
                "bucket_seconds": 1,
            },
        )
        assert [(b["start_timestamp"], b["record_count"]) for b in result["data"]["buckets"]] == [
            (0.4, 1),
            (1.4, 1),
        ]
    finally:
        await runtime.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("stop_mode", ["cancel_caller", "close_lane"])
async def test_real_recursive_sql_is_cancelled_by_progress_handler_and_connection_closed(
    history, monkeypatch, stop_mode
):
    real_connect = sqlite3.connect
    entered, closed = threading.Event(), threading.Event()

    class OwnedConnection(sqlite3.Connection):
        def close(self):
            super().close()
            closed.set()

    def connect(*args, **kwargs):
        conn = real_connect(*args, factory=OwnedConnection, **kwargs)
        conn.set_trace_callback(lambda sql: entered.set() if "WITH RECURSIVE" in sql else None)
        return conn

    monkeypatch.setattr(sqlite3, "connect", connect)
    lane = WorkerLane(1, 0, 1, name="mcp-recursive-sql")

    def expensive(cancel_event, deadline):
        with history.monitoring_read_connection(
            cancel_event=cancel_event, deadline=deadline
        ) as conn:
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n "
                "WHERE x<100000000) SELECT SUM(x) FROM n"
            ).fetchone()

    task = asyncio.create_task(lane.run(expensive))
    try:
        for _ in range(100):
            if entered.is_set():
                break
            await asyncio.sleep(0.002)
        assert entered.is_set()
        await asyncio.sleep(0.01)
        if stop_mode == "cancel_caller":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            await asyncio.wait_for(lane.close(), 0.3)
            with pytest.raises(WorkerError):
                await task
        await asyncio.wait_for(lane.close(), 0.3)
        assert closed.is_set() and lane.active_count == 0
    finally:
        await lane.close()
    assert not any(t.name.startswith("mcp-recursive-sql") for t in threading.enumerate())


def test_real_recursive_sql_deadline_and_busy_lock_are_bounded(history, tmp_path):
    started = time.monotonic()
    with pytest.raises(MonitoringStorageError) as error:
        with history.monitoring_read_connection(
            cancel_event=threading.Event(), deadline=started + 0.03
        ) as conn:
            conn.execute(
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n "
                "WHERE x<100000000) SELECT SUM(x) FROM n"
            ).fetchone()
    assert error.value.code == "timeout" and time.monotonic() - started < 0.3
    locked = SQLiteHandler.__new__(SQLiteHandler)
    locked.volatile_path = tmp_path / "synthetic-locked.db"
    writer = sqlite3.connect(locked.volatile_path)
    writer.execute("CREATE TABLE packets(id INTEGER PRIMARY KEY, timestamp REAL)")
    writer.commit()
    writer.execute("BEGIN EXCLUSIVE")
    try:
        started = time.monotonic()
        with pytest.raises(MonitoringStorageError) as error:
            locked.query_packet_metadata(
                start_timestamp=0,
                end_timestamp=10,
                limit=1,
                cancel_event=threading.Event(),
                deadline=started + 1,
            )
        assert error.value.code == "unavailable" and time.monotonic() - started < 0.3
    finally:
        writer.rollback()
        writer.close()


@pytest.mark.asyncio
async def test_missing_database_is_a_tool_error_not_created_or_confused_with_empty(
    history, tmp_path
):
    runtime = packet_runtime(history)
    try:
        empty = await runtime.call(
            "query_packets",
            {"start_time": "1970-01-01T00:00:01Z", "end_time": "1970-01-01T00:00:02Z"},
        )
        assert empty["availability"] == "available" and empty["data"]["packets"] == []
        missing = tmp_path / "absent" / "do-not-create.db"
        history.volatile_path = missing
        with pytest.raises(RuntimeReadError) as error:
            await runtime.call("query_packets", {})
        assert error.value.code == "unavailable"
        assert not missing.exists() and not missing.parent.exists()
        assert "do-not-create" not in str(error.value)
    finally:
        await runtime.close()


@pytest.mark.asyncio
async def test_packet_window_defaults_capture_now_once_without_persistent_writes(
    history, monkeypatch
):
    import repeater.mcp.runtime as runtime_module

    calls = []

    class FixedDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            calls.append(1)
            return datetime.fromtimestamp(103.25, timezone.utc)

    monkeypatch.setattr(runtime_module, "datetime", FixedDateTime)
    path = history.volatile_path
    before = (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_size)
    count = history._connect().execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    runtime = packet_runtime(history)
    try:
        default = await runtime.call("query_packets", {})
        assert len(calls) == 1
        assert default["data"]["window"] == {
            "start_time": "1969-12-31T23:01:43.250000Z",
            "end_time": "1970-01-01T00:01:43.250000Z",
        }
        end_only = await runtime.call("query_packets", {"end_time": "1970-01-01T00:01:42.25Z"})
        assert len(calls) == 2
        assert end_only["data"]["window"]["start_time"] == "1969-12-31T23:01:42.250000Z"
        start_only = await runtime.call("query_packets", {"start_time": "1970-01-01T00:01:40.25Z"})
        assert len(calls) == 3
        assert start_only["data"]["window"]["end_time"] == "1970-01-01T00:01:43.250000Z"
        summary = await runtime.call("get_traffic_summary", {})
        assert summary["data"]["hours"] == 24 and len(calls) == 4
    finally:
        await runtime.close()
    assert before == (path.read_bytes(), path.stat().st_mtime_ns, path.stat().st_size)
    assert history._connect().execute("SELECT COUNT(*) FROM packets").fetchone()[0] == count
