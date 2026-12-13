"""Synthetic cache-only endpoints and real temporary SQLite/WAL; never hardware."""

import json
import sqlite3
import threading
import time
from types import SimpleNamespace

from openhop_core.rf_fabric import FabricRadio
import pytest

from repeater.mcp.models import RuntimeReadError


START = 1_700_000_000.125
END = 1_700_000_060.625


class CacheOnlyRadio:
    def __init__(self):
        self._initialized = True
        self.is_connected = True
        self._degraded = False
        self.crc_error_count = 7

    def set_rx_callback(self, callback):
        self.callback = callback

    def forbidden(self, *args, **kwargs):
        raise AssertionError("fresh hardware I/O is forbidden")

    get_noise_floor = forbidden
    get_stats = forbidden
    get_fem_state = forbidden
    get_agc_reset_interval = forbidden
    get_rx_boosted_gain = forbidden
    check_radio_health = forbidden
    begin = forbidden
    send = forbidden

    @property
    def is_degraded(self):
        return self.forbidden()

    @property
    def frequency(self):
        return self.forbidden()

    @property
    def last_error(self):
        return self.forbidden()


def daemon_with_radios(*radio_ids):
    endpoints = [(CacheOnlyRadio(), identifier) for identifier in radio_ids]
    fabric_radio = FabricRadio(radios=endpoints, default_radio_id=radio_ids[-1])
    return SimpleNamespace(
        dispatcher=SimpleNamespace(radio=SimpleNamespace(_radio=fabric_radio)),
        repeater_handler=SimpleNamespace(
            _cached_noise_floor_by_radio={radio_ids[0]: -117.25},
            storage=None,
        ),
        # Pending desired state must never retarget a diagnostic query.
        config={"radios": [{"id": "pending"}], "fabric": {"default_radio": "pending"}},
        radio_stack_meta={"radio_ids": ["old-boot"], "default_radio": "old-boot"},
    )


def take_snapshot(daemon, **kwargs):
    from repeater.mcp.diagnostics import snapshot

    return snapshot(
        daemon,
        start_timestamp=START,
        end_timestamp=END,
        cancel_event=threading.Event(),
        deadline=time.monotonic() + 3,
        **kwargs,
    )


def test_loaded_fabric_map_wins_over_pending_config_without_touching_hardware():
    result = take_snapshot(daemon_with_radios("alpha", "B"))

    assert result["topology_source"] == "dispatcher-fabric"
    assert result["default_radio_id"] == "B"
    assert [radio["radio_id"] for radio in result["radios"]] == ["alpha", "B"]
    assert result["window"] == {
        "start_time": "2023-11-14T22:13:20.125000Z",
        "end_time": "2023-11-14T22:14:20.625000Z",
        "bounds": "[start,end)",
    }
    assert result["truncated"] is False
    first = result["radios"][0]
    assert first["runtime"]["noise_floor"] == {
        "dbm": -117.25,
        "observed_at": None,
        "age_seconds": None,
        "basis": "sampler-cache-time-unknown",
    }
    assert first["egress"]["availability"] == "unavailable"
    assert "pending" not in json.dumps(result)


def test_filter_uses_exact_loaded_id_even_beyond_the_list_limit():
    daemon = daemon_with_radios("alpha", "B", " spaced ID ")
    result = take_snapshot(daemon, radio_id=" spaced ID ", limit=1)
    assert [row["radio_id"] for row in result["radios"]] == [" spaced ID "]
    assert result["requested_radio_id"] == " spaced ID "
    assert result["truncated"] is False
    listed = take_snapshot(daemon, limit=1)
    assert [row["radio_id"] for row in listed["radios"]] == ["alpha"]
    assert listed["truncated"] is True


@pytest.mark.parametrize("radio_id", ["unknown-secret-marker", "b", "alpha ", "", 3])
def test_unknown_or_invalid_id_never_falls_back_to_default(radio_id):
    with pytest.raises(RuntimeReadError, match="^invalid_arguments$"):
        take_snapshot(daemon_with_radios("alpha", "B"), radio_id=radio_id)


@pytest.mark.parametrize("limit", [0, -1, 65, True, 1.5])
def test_invalid_radio_limit_is_rejected(limit):
    with pytest.raises(RuntimeReadError, match="^invalid_arguments$"):
        take_snapshot(daemon_with_radios("alpha", "B"), limit=limit)


@pytest.mark.parametrize(
    ("start", "end"),
    [
        (float("nan"), END),
        (START, float("inf")),
        (True, END),
        (START, START),
        (END, START),
        (START, START + 604800.001),
        (1e30, 1e30 + 1e20),
    ],
)
def test_nonfinite_or_unbounded_window_is_rejected(start, end):
    from repeater.mcp.diagnostics import snapshot

    with pytest.raises(RuntimeReadError, match="^invalid_arguments$"):
        snapshot(
            daemon_with_radios("alpha", "B"),
            start_timestamp=start,
            end_timestamp=end,
            cancel_event=threading.Event(),
            deadline=time.monotonic() + 3,
        )


def test_cancellation_and_expired_deadline_do_not_query_storage():
    from repeater.mcp.diagnostics import snapshot

    cancelled = threading.Event()
    cancelled.set()
    for event, deadline, expected in (
        (cancelled, time.monotonic() + 3, "cancelled"),
        (threading.Event(), time.monotonic() - 1, "timeout"),
    ):
        with pytest.raises(RuntimeReadError, match=f"^{expected}$"):
            snapshot(
                daemon_with_radios("alpha", "B"),
                start_timestamp=START,
                end_timestamp=END,
                cancel_event=event,
                deadline=deadline,
            )


def test_cached_transport_states_do_not_claim_tcp_auth_or_connection_readiness():
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio
    from openhop_core.hardware.usb_radio import USBLoRaRadio

    daemon = daemon_with_radios("tcp", "usb")
    endpoints = daemon.dispatcher.radio._radio.fabric._radios
    tcp = object.__new__(TCPLoRaRadio)
    tcp.__dict__.update(_initialized=True, _sock=object(), token="private-marker")
    ready = threading.Event()
    ready.set()
    usb = object.__new__(USBLoRaRadio)
    usb.__dict__.update(_initialized=True, _connected_event=ready, _serial=object())
    endpoints["tcp"] = SimpleNamespace(_radio=tcp)
    endpoints["usb"] = usb
    result = take_snapshot(daemon)
    connection = result["radios"][0]["runtime"]["connection"]
    assert connection["transport_open"] is None
    assert connection["transport_basis"] == "tcp-socket-present-unverified"
    assert connection["connected"] is None
    assert connection["auth_ready"] is None
    assert connection["auth_basis"] == "not-cached"
    assert result["radios"][1]["runtime"]["connection"]["connected"] is True
    tcp._sock = None
    ready.clear()
    result = take_snapshot(daemon)
    assert result["radios"][0]["runtime"]["connection"]["transport_open"] is False
    assert result["radios"][1]["runtime"]["connection"]["connected"] is False
    assert "private-marker" not in json.dumps(result)


def test_cached_degraded_state_and_scalar_counters_are_safe_and_timestamp_unknown():
    daemon = daemon_with_radios("alpha", "B")
    endpoint = daemon.dispatcher.radio._radio.fabric._radios["alpha"]
    endpoint.is_connected = False
    endpoint._degraded = True
    endpoint._degraded_reason = "private-marker"
    endpoint.stats = {"rx_packets": 8, "tx_packets": 3, "private-marker": "private-marker"}
    runtime = take_snapshot(daemon)["radios"][0]["runtime"]
    assert runtime["connection"]["connected"] is False
    assert runtime["connection"]["degraded"] is True
    assert runtime["counters"] == {"rx": 8, "tx": 3, "driver_crc_errors": 7}
    assert runtime["observed_at"] is None
    assert "private-marker" not in json.dumps(runtime)


def test_untrusted_cached_values_become_unknown_not_nan_or_secret_strings():
    daemon = daemon_with_radios("alpha", "B")
    endpoint = daemon.dispatcher.radio._radio.fabric._radios["alpha"]
    endpoint._initialized = "private-marker"
    endpoint.is_connected = "private-marker"
    endpoint._degraded = "private-marker"
    endpoint.crc_error_count = "private-marker"
    endpoint._rx_count = -1
    endpoint._tx_count = True
    daemon.repeater_handler._cached_noise_floor_by_radio["alpha"] = float("nan")
    runtime = take_snapshot(daemon)["radios"][0]["runtime"]
    assert runtime["initialized"] is None
    assert runtime["connection"]["connected"] is None
    assert runtime["connection"]["degraded"] is None
    assert runtime["noise_floor"]["dbm"] is None
    assert all(value is None for value in runtime["counters"].values())
    assert "private-marker" not in json.dumps(runtime, allow_nan=False)


@pytest.fixture
def stored_daemon(tmp_path):
    from repeater.data_acquisition.sqlite_handler import SQLiteHandler

    store = SQLiteHandler(tmp_path)
    daemon = daemon_with_radios("alpha", "B")
    daemon.repeater_handler.storage = SimpleNamespace(sqlite_handler=store)
    with sqlite3.connect(store.volatile_path) as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        connection.executemany(
            "INSERT INTO packet_egress(packet_id,timestamp,radio_id,success,"
            "lbt_attempts,lbt_backoff_ms_total,lbt_channel_busy) VALUES (1,?,?,?,?,?,?)",
            [
                (START - 0.001, "alpha", 0, 5, 100.0, 1),
                (START, "alpha", 1, 2, 25.5, 1),
                (START + 1.25, "B", 1, 0, 0.0, 0),
                (START + 2, None, 1, 4, 50.0, 1),
                (START + 3, "retired", 0, 4, 50.0, 1),
                (END - 0.25, "alpha", 0, 0, 0.0, 0),
                (END, "alpha", 1, 9, 999.0, 1),
            ],
        )
    yield daemon, store
    store._local.conn.close()


def test_real_egress_counts_include_failures_not_legacy_or_out_of_window_rows(stored_daemon):
    daemon, _ = stored_daemon
    result = take_snapshot(daemon)
    assert result["history"]["availability"] == "available"
    assert result["history"]["basis"] == "physical-egress-records"
    assert result["history"]["unattributed_rows"] == "excluded"
    assert result["history"]["rows_considered"] == 3
    alpha, second = [row["egress"] for row in result["radios"]]
    assert alpha["local_send_count"] == 2
    assert alpha["local_success_count"] == 1
    assert alpha["local_failure_count"] == 1
    assert alpha["last_outcome"] == "local_send_failed"
    assert alpha["last_time"] == "2023-11-14T22:14:20.375000Z"
    assert alpha["lbt"] == {
        "basis": "stored-nonzero-lower-bounds",
        "extra_attempts_total": 2,
        "backoff_ms_total": 25.5,
        "busy_count": 1,
        "zero_or_unknown_count": 1,
    }
    assert second["local_send_count"] == 1
    assert second["local_success_count"] == 1
    assert second["local_failure_count"] == 0
    assert second["lbt"]["extra_attempts_total"] is None
    assert second["lbt"]["backoff_ms_total"] is None
    assert second["lbt"]["busy_count"] is None
    assert "remote_delivery" not in json.dumps(result)
    selected = take_snapshot(daemon, radio_id="B")
    assert selected["history"]["rows_considered"] == 1
    assert selected["radios"][0]["egress"] == second


def test_missing_dispatcher_uses_only_bounded_boot_ids_not_desired_config():
    daemon = SimpleNamespace(
        dispatcher=None,
        radio_stack_meta={"radio_ids": ["boot-A", "boot-B"], "default_radio": "boot-B"},
        config={"radios": [{"id": "private-marker"}]},
    )
    result = take_snapshot(daemon)
    assert result["topology_source"] == "boot-metadata"
    assert result["availability"] == "unavailable"
    assert result["default_radio_id"] == "boot-B"
    assert [row["radio_id"] for row in result["radios"]] == ["boot-A", "boot-B"]
    assert all(row["runtime"]["availability"] == "unavailable" for row in result["radios"])
    assert all(row["runtime"]["initialized"] is None for row in result["radios"])
    assert "private-marker" not in json.dumps(result)
    missing = take_snapshot(SimpleNamespace(config=daemon.config))
    assert missing["radios"] == []
    assert missing["topology_source"] == "unavailable"


@pytest.mark.parametrize("legacy", [False, True], ids=["one-radio-fabric", "legacy-radio"])
def test_single_radio_egress_distinguishes_missing_evidence_from_recorded_sends(
    stored_daemon, legacy
):
    _, store = stored_daemon
    daemon = daemon_with_radios("alpha")
    if legacy:
        daemon.dispatcher.radio = CacheOnlyRadio()
        daemon.radio_stack_meta = {"radio_ids": ["alpha"]}
    daemon.repeater_handler.storage = store
    # Rows from an earlier multi-radio configuration remain useful.
    result = take_snapshot(daemon)
    assert result["radios"][0]["egress"]["local_send_count"] == 2
    with sqlite3.connect(store.volatile_path) as connection:
        connection.execute("DELETE FROM packet_egress WHERE radio_id='alpha'")
    result = take_snapshot(daemon)
    assert result["history"]["rows_considered"] == 0
    assert result["radios"][0]["egress"] == {
        "availability": "unavailable",
        "reason": "current-topology-single-radio",
    }
    assert result["history"]["collection_policy"] == "multi-radio-only"


def test_empty_egress_uses_loaded_topology_not_selected_or_boot_radio_count(stored_daemon):
    daemon, _ = stored_daemon
    daemon.dispatcher.radio._radio.fabric._radios["new"] = CacheOnlyRadio()
    selected = take_snapshot(daemon, radio_id="new")
    assert selected["radios"][0]["egress"]["local_send_count"] == 0
    daemon.dispatcher = None
    daemon.radio_stack_meta = {"radio_ids": ["new"]}
    boot = take_snapshot(daemon)
    assert boot["radios"][0]["egress"] == {
        "availability": "unavailable",
        "reason": "current-topology-unknown",
    }


def test_an_empty_loaded_fabric_does_not_resurrect_stale_boot_endpoints():
    daemon = daemon_with_radios("alpha", "B")
    daemon.dispatcher.radio._radio.fabric._radios.clear()
    result = take_snapshot(daemon)
    assert result["radios"] == []
    assert result["topology_source"] == "dispatcher-fabric"
    assert result["default_radio_id"] is None
    assert result["availability"] == "unavailable"


def test_legacy_single_endpoint_and_null_radio_are_not_equated_to_healthy_fabric():
    from repeater.config import NullRadio

    endpoint = CacheOnlyRadio()
    daemon = SimpleNamespace(
        dispatcher=SimpleNamespace(radio=endpoint),
        repeater_handler=SimpleNamespace(_cached_noise_floor=-118.5),
        radio_stack_meta={"mode": "single", "radio_ids": ["radio0"], "default_radio": "radio0"},
    )
    result = take_snapshot(daemon)
    assert result["topology_source"] == "dispatcher-single"
    assert result["radios"][0]["radio_id"] == "radio0"
    assert result["radios"][0]["runtime"]["noise_floor"]["dbm"] == -118.5
    daemon.dispatcher.radio = NullRadio()
    result = take_snapshot(daemon)
    assert result["radios"][0]["runtime"]["availability"] == "unavailable"
    assert result["radios"][0]["runtime"]["basis"] == "null-radio"


def test_raw_dispatcher_fabric_is_resolved_without_default_attribute_passthrough():
    daemon = daemon_with_radios("alpha", "B")
    daemon.dispatcher.radio = daemon.dispatcher.radio._radio.fabric
    result = take_snapshot(daemon)
    assert result["topology_source"] == "dispatcher-fabric"
    assert [row["radio_id"] for row in result["radios"]] == ["alpha", "B"]


def test_egress_row_budget_reports_partial_counts_and_keeps_newest_outcome(
    stored_daemon, monkeypatch
):
    import repeater.mcp.diagnostics as diagnostics

    daemon, _ = stored_daemon
    monkeypatch.setattr(diagnostics, "EGRESS_ROW_LIMIT", 2)
    result = take_snapshot(daemon)
    assert result["truncated"] is True
    assert result["history"]["truncated"] is True
    assert result["history"]["rows_considered"] == 2
    assert result["history"]["row_limit"] == 2
    assert result["history"]["counts_scope"] == "latest-bounded-rows"
    alpha, second = [row["egress"] for row in result["radios"]]
    assert alpha["local_send_count"] == 1
    assert alpha["last_outcome"] == "local_send_failed"
    assert alpha["counts_complete"] is False
    assert second["local_send_count"] == 1
    assert second["counts_complete"] is False
    filtered = take_snapshot(daemon, radio_id="B")
    assert filtered["truncated"] is False
    assert filtered["history"]["counts_scope"] == "selected-window"


def test_large_or_invalid_utf8_cached_scalars_never_escape_the_public_projection():
    daemon = daemon_with_radios("alpha", "B")
    daemon.repeater_handler._cached_noise_floor_by_radio["alpha"] = 10**1000
    result = take_snapshot(daemon)
    assert result["radios"][0]["runtime"]["noise_floor"]["dbm"] is None
    fabric = daemon.dispatcher.radio._radio.fabric
    fabric._radios["private-marker" * 1000] = CacheOnlyRadio()
    fabric._default_radio_id = "private-marker" * 1000
    result = take_snapshot(daemon, limit=1)
    assert result["default_radio_id"] is None
    assert len(json.dumps(result, allow_nan=False).encode("utf-8")) < 10000
    fabric._radios = {"\ud800": CacheOnlyRadio()}
    with pytest.raises(RuntimeReadError, match="^unavailable$"):
        take_snapshot(daemon)


def test_existing_read_owner_keeps_one_readonly_transaction_and_closes_connection(
    stored_daemon, monkeypatch
):
    daemon, store = stored_daemon
    connect = sqlite3.connect
    queries, readers, closed = [], [], []

    class ObservedConnection(sqlite3.Connection):
        def close(self):
            closed.append(self)
            return super().close()

    def read_connection(database, *args, **kwargs):
        assert str(database).endswith("?mode=ro")
        assert kwargs["uri"] is True
        assert kwargs["timeout"] <= 0.05
        connection = connect(database, *args, factory=ObservedConnection, **kwargs)
        connection.set_trace_callback(queries.append)
        readers.append(connection)
        return connection

    monkeypatch.setattr(sqlite3, "connect", read_connection)
    take_snapshot(daemon)
    assert len(readers) == 1
    assert closed == readers
    assert queries[0] == "PRAGMA query_only=ON"
    assert queries[1] == "BEGIN"
    assert queries[-1] == "COMMIT"
    assert sum(query.startswith("SELECT ") for query in queries) == 1
    assert not any(query.startswith(("INSERT", "UPDATE", "DELETE", "CREATE")) for query in queries)
    with connect(store.volatile_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM packet_egress").fetchone()[0] == 7


@pytest.mark.parametrize("failure", ["missing", "corrupt", "missing-table"])
def test_configured_storage_failures_are_safe_errors_not_empty_success(
    stored_daemon, tmp_path, failure, caplog
):
    daemon, store = stored_daemon
    target = tmp_path / f"private-marker-{failure}.db"
    if failure == "corrupt":
        target.write_bytes(b"private-marker-not-a-database")
    elif failure == "missing-table":
        with sqlite3.connect(target) as connection:
            connection.execute("CREATE TABLE unrelated(value INTEGER)")
    store.volatile_path = target
    with pytest.raises(RuntimeReadError, match="^unavailable$") as error:
        take_snapshot(daemon)
    assert "private-marker" not in str(error.value)
    assert "private-marker" not in caplog.text
    if failure == "missing":
        assert not target.exists()


@pytest.mark.parametrize("interrupt", ["cancelled", "timeout"])
def test_actual_sql_vm_cancellation_and_deadline_release_the_read_connection(
    stored_daemon, monkeypatch, interrupt
):
    from repeater.mcp.diagnostics import snapshot

    daemon, store = stored_daemon
    with sqlite3.connect(store.volatile_path) as connection:
        connection.executemany(
            "INSERT INTO packet_egress(packet_id,timestamp,radio_id,success) VALUES (1,?,'B',0)",
            [(START + 5,)] * 2000,
        )
    connect = sqlite3.connect
    cancelled, interrupted, closed = threading.Event(), [], []
    deadline = time.monotonic() + (0.2 if interrupt == "timeout" else 3)

    class InterruptedConnection(sqlite3.Connection):
        def set_progress_handler(self, progress_handler, n):
            def progress():
                interrupted.append(True)
                if interrupt == "cancelled":
                    cancelled.set()
                else:
                    time.sleep(max(0, deadline - time.monotonic()) + 0.01)
                return progress_handler()

            return super().set_progress_handler(progress, n)

        def close(self):
            closed.append(True)
            return super().close()

    def read_connection(database, *args, **kwargs):
        return connect(database, *args, factory=InterruptedConnection, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", read_connection)
    with pytest.raises(RuntimeReadError, match=f"^{interrupt}$"):
        snapshot(
            daemon,
            start_timestamp=START,
            end_timestamp=END,
            cancel_event=cancelled,
            deadline=deadline,
        )
    assert interrupted
    assert closed == [True]
    # WAL remains usable after cancellation/rollback and reader closure.
    with connect(store.volatile_path) as connection:
        connection.execute(
            "INSERT INTO packet_egress(packet_id,timestamp,radio_id,success) VALUES (1,?,'B',1)",
            (START + 6,),
        )


def test_even_a_shadowed_instance_dictionary_must_not_invoke_a_property():
    touched = []

    class PollingDictionary:
        @property
        def __dict__(self):
            touched.append(True)
            raise AssertionError("private-marker hardware property")

    daemon = daemon_with_radios("alpha", "B")
    daemon.dispatcher.radio._radio.fabric._radios["alpha"] = PollingDictionary()
    result = take_snapshot(daemon)
    assert not touched
    assert result["radios"][0]["runtime"]["availability"] == "unavailable"
    assert result["radios"][0]["runtime"]["basis"] == "cache-unavailable"


@pytest.mark.parametrize(
    "changes",
    [
        {"start_timestamp": 10**1000, "end_timestamp": 10**1000 + 1},
        {"deadline": float("inf")},
        {"deadline": float("nan")},
        {"radio_ids": ["\ud800"]},
    ],
    ids=["huge-unix-time", "infinite-deadline", "nan-deadline", "invalid-utf8-id"],
)
def test_storage_owner_itself_rejects_unbounded_or_unencodable_queries(stored_daemon, changes):
    _, store = stored_daemon
    arguments = {
        "radio_ids": ["alpha", "B"],
        "start_timestamp": START,
        "end_timestamp": END,
        "row_limit": 20,
        "cancel_event": threading.Event(),
        "deadline": time.monotonic() + 3,
        **changes,
    }
    with pytest.raises(ValueError, match="^invalid monitoring query$"):
        store.get_monitoring_radio_egress(**arguments)


def test_no_named_egress_does_not_reattribute_packet_or_legacy_history(stored_daemon):
    daemon, store = stored_daemon
    with sqlite3.connect(store.volatile_path) as connection:
        connection.execute("DELETE FROM packet_egress WHERE radio_id IN ('alpha','B')")
    store.store_packet(
        {"timestamp": START + 10, "type": 1, "route": 1, "length": 40, "transmitted": True}
    )
    result = take_snapshot(daemon)
    assert result["history"]["availability"] == "available"
    assert result["history"]["rows_considered"] == 0
    for row in result["radios"]:
        assert row["egress"]["local_send_count"] == 0
        assert row["egress"]["last_time"] is None
        assert row["egress"]["last_outcome"] is None
        assert row["egress"]["lbt"]["extra_attempts_total"] is None
    daemon.repeater_handler.storage = None
    absent = take_snapshot(daemon)
    assert absent["history"]["availability"] == "unavailable"
    assert all("local_send_count" not in row["egress"] for row in absent["radios"])


def test_loaded_and_boot_topologies_are_source_bounded_before_serialization():
    daemon = daemon_with_radios("alpha", "B")
    daemon.dispatcher.radio._radio.fabric._radios = {
        f"radio-{index}": CacheOnlyRadio() for index in range(1000)
    }
    result = take_snapshot(daemon, limit=64)
    assert len(result["radios"]) == 64
    assert result["truncated"] is True
    assert len(json.dumps(result, allow_nan=False).encode("utf-8")) < 100000
    daemon.dispatcher = None
    daemon.radio_stack_meta = {"radio_ids": [f"boot-{index}" for index in range(1000)]}
    boot = take_snapshot(daemon, limit=64)
    assert len(boot["radios"]) == 64
    assert boot["truncated"] is True


def test_wal_commit_during_snapshot_cannot_mix_counts_and_last_outcome(stored_daemon, monkeypatch):
    daemon, store = stored_daemon
    connect = sqlite3.connect
    read_started, committed = threading.Event(), threading.Event()
    writer_errors = []

    def write():
        try:
            assert read_started.wait(3)
            with connect(store.volatile_path) as connection:
                connection.execute(
                    "INSERT INTO packet_egress(packet_id,timestamp,radio_id,success) "
                    "VALUES (1,?,'B',0)",
                    (END - 0.125,),
                )
        except Exception as error:
            writer_errors.append(error)
        finally:
            committed.set()

    class PausedCursor(sqlite3.Cursor):
        def fetchall(self):
            rows = super().fetchall()
            if not read_started.is_set():
                assert self.connection.in_transaction
                read_started.set()
                assert committed.wait(3)
            return rows

    class PausedConnection(sqlite3.Connection):
        def execute(self, sql, parameters=()):
            return self.cursor(factory=PausedCursor).execute(sql, parameters)

    def read_connection(database, *args, **kwargs):
        return connect(database, *args, factory=PausedConnection, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", read_connection)
    writer = threading.Thread(target=write)
    writer.start()
    try:
        old = take_snapshot(daemon, radio_id="B")["radios"][0]["egress"]
        assert old["local_send_count"] == 1
        assert old["last_outcome"] == "local_send_succeeded"
        new = take_snapshot(daemon, radio_id="B")["radios"][0]["egress"]
        assert new["local_send_count"] == 2
        assert new["last_outcome"] == "local_send_failed"
        assert new["last_time"] == "2023-11-14T22:14:20.500000Z"
    finally:
        read_started.set()
        writer.join(4)
    assert not writer.is_alive()
    assert not writer_errors


def test_actual_owned_worker_executes_snapshot_and_sql_off_the_calling_thread(stored_daemon):
    import asyncio

    from repeater.mcp.diagnostics import snapshot
    from repeater.mcp.workers import WorkerLane

    daemon, _ = stored_daemon
    caller, workers = threading.get_ident(), []

    async def run():
        lane = WorkerLane(1, 0, 3, name="radio-diagnostics-test")

        def operation(cancel_event, deadline):
            workers.append(threading.get_ident())
            return snapshot(
                daemon,
                start_timestamp=START,
                end_timestamp=END,
                cancel_event=cancel_event,
                deadline=deadline,
            )

        try:
            return await lane.run(operation)
        finally:
            await lane.close()

    result = asyncio.run(run())
    assert len(workers) == 1 and workers[0] != caller
    assert result["history"]["rows_considered"] == 3


def test_unknown_fabric_layout_falls_back_to_boot_metadata_without_polling_properties():
    daemon = daemon_with_radios("alpha", "B")
    daemon.dispatcher.radio = SimpleNamespace(fabric=object())
    daemon.radio_stack_meta = {"radio_ids": ["alpha", "B"], "default_radio": "B"}
    result = take_snapshot(daemon)
    assert result["topology_source"] == "boot-metadata"
    assert [row["radio_id"] for row in result["radios"]] == ["alpha", "B"]
    assert all(row["runtime"]["availability"] == "unavailable" for row in result["radios"])


def test_malformed_lbt_attempt_counts_remain_unknown_not_fractional_or_nonfinite(stored_daemon):
    daemon, store = stored_daemon
    with sqlite3.connect(store.volatile_path) as connection:
        connection.execute("DELETE FROM packet_egress")
        connection.execute(
            "INSERT INTO packet_egress(packet_id,timestamp,radio_id,success,lbt_attempts,"
            "lbt_backoff_ms_total,lbt_channel_busy) VALUES (1,?,'alpha',0,2.5,?,0)",
            (START, float("inf")),
        )
    lbt = take_snapshot(daemon, radio_id="alpha")["radios"][0]["egress"]["lbt"]
    assert lbt["extra_attempts_total"] is None
    assert lbt["backoff_ms_total"] is None
    assert lbt["busy_count"] is None
    assert lbt["zero_or_unknown_count"] == 1
