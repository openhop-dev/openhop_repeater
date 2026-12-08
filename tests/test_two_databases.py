"""repeater.db holds durable tables, repeater-volatile.db the volatile ones."""

import sqlite3
import time

from repeater.data_acquisition.sqlite_handler import SQLiteHandler

DURABLE_TABLES = {
    "api_tokens",
    "acl_entries",
    "transport_keys",
    "companion_contacts",
    "companion_channels",
    "companion_prefs",
}
VOLATILE_TABLES = {
    "packets",
    "packet_egress",
    "adverts",
    "noise_floor",
    "crc_errors",
    "network_usage",
    "network_usage_batches",
    "network_usage_names",
    "network_usage_coverage",
    "room_messages",
    "room_client_sync",
    "companion_messages",
    "companion_message_history",
    "neighbor_scopes",
    "daemon_state",
}


def _tables(path):
    with sqlite3.connect(path) as conn:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        return {row[0] for row in rows} - {"sqlite_sequence", "migrations"}


def test_each_table_lives_in_exactly_one_database(tmp_path):
    handler = SQLiteHandler(tmp_path / "disk", volatile_dir=tmp_path / "ram")
    assert _tables(handler.sqlite_path) == DURABLE_TABLES
    assert _tables(handler.volatile_path) == VOLATILE_TABLES


def test_durable_data_survives_a_lost_volatile_database(tmp_path):
    disk, ram = tmp_path / "disk", tmp_path / "ram"
    handler = SQLiteHandler(disk, volatile_dir=ram)
    token_id = handler.create_api_token("ci", "hash-1")
    handler.store_packet({"timestamp": time.time(), "type": 1, "route": 1, "length": 40})
    for conn_path in (handler.volatile_path,):
        assert conn_path.exists()

    # A reboot empties the tmpfs: drop the volatile file and its WAL files.
    for path in ram.iterdir():
        path.unlink()

    restarted = SQLiteHandler(disk, volatile_dir=ram)
    with restarted._connect() as conn:
        assert conn.execute("SELECT id FROM api_tokens").fetchall() == [(token_id,)]
        assert conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0


def test_durable_writes_never_touch_the_volatile_file(tmp_path):
    handler = SQLiteHandler(tmp_path / "disk", volatile_dir=tmp_path / "ram")
    handler.create_api_token("ci", "hash-1")
    with sqlite3.connect(handler.volatile_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0
    with sqlite3.connect(handler.sqlite_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM api_tokens").fetchone()[0] == 1


def test_volatile_writes_never_touch_the_durable_file(tmp_path):
    handler = SQLiteHandler(tmp_path / "disk", volatile_dir=tmp_path / "ram")
    handler.store_packet({"timestamp": time.time(), "type": 1, "route": 1, "length": 40})
    handler.set_daemon_state("k", {"v": 1})
    with sqlite3.connect(handler.sqlite_path) as conn:
        assert {row[0] for row in conn.execute("SELECT name FROM sqlite_master")} >= {"api_tokens"}
        assert "packets" not in _tables(handler.sqlite_path)
    assert handler.get_daemon_state("k") == {"v": 1}


def test_a_second_handler_on_the_same_directories_sees_the_same_data(tmp_path):
    # http_server.py builds its own SQLiteHandler next to the collector's.
    first = SQLiteHandler(tmp_path / "disk", volatile_dir=tmp_path / "ram")
    second = SQLiteHandler(tmp_path / "disk", volatile_dir=tmp_path / "ram")
    token_id = first.create_api_token("ci", "hash-1")
    first.store_packet({"timestamp": time.time(), "type": 1, "route": 1, "length": 40})
    with second._connect() as conn:
        assert conn.execute("SELECT id FROM api_tokens").fetchall() == [(token_id,)]
        assert conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1


def test_database_stats_list_tables_of_both_databases(tmp_path):
    handler = SQLiteHandler(tmp_path / "disk", volatile_dir=tmp_path / "ram")
    handler.create_api_token("ci", "hash-1")
    handler.store_packet({"timestamp": time.time(), "type": 1, "route": 1, "length": 40})
    stats = handler.get_table_stats()
    names = {table["name"] for table in stats["tables"]}
    assert {"api_tokens", "packets"} <= names
    assert stats["database_size_bytes"] == handler.database_size_bytes() > 0


def test_vacuum_covers_both_databases(tmp_path):
    handler = SQLiteHandler(tmp_path / "disk", volatile_dir=tmp_path / "ram")
    handler.create_api_token("ci", "hash-1")
    handler.store_packet({"timestamp": time.time(), "type": 1, "route": 1, "length": 40})
    handler.vacuum()


def _make_legacy_install(path):
    """Pre-split layout: tokens and a packet with its index, all in repeater.db."""
    legacy = SQLiteHandler(path)
    legacy.create_api_token("ci", "hash-1")
    for p in path.glob("repeater-volatile.db*"):
        p.unlink()
    with sqlite3.connect(legacy.sqlite_path) as conn:
        conn.execute("CREATE TABLE packets (id INTEGER PRIMARY KEY, timestamp REAL, type INTEGER)")
        conn.execute("CREATE INDEX idx_legacy_packets_ts ON packets(timestamp)")
        conn.execute("INSERT INTO packets (timestamp, type) VALUES (1.0, 1)")
    return legacy.sqlite_path


def test_upgrade_without_volatile_dir_imports_the_old_history(tmp_path):
    _make_legacy_install(tmp_path)

    upgraded = SQLiteHandler(tmp_path)
    with upgraded._connect() as conn:
        assert conn.execute("SELECT name FROM api_tokens").fetchall() == [("ci",)]
        assert conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1
        assert conn.execute(
            "SELECT 1 FROM main.sqlite_master WHERE name='idx_legacy_packets_ts'"
        ).fetchone()
    assert not list(tmp_path.glob("*.import"))
    # The old tables stay in repeater.db until an explicit cleanup.
    with sqlite3.connect(upgraded.sqlite_path) as conn:
        assert conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 1


def test_import_logs_its_start_and_the_number_of_rows_copied(tmp_path, caplog):
    _make_legacy_install(tmp_path)

    with caplog.at_level("INFO"):
        SQLiteHandler(tmp_path)

    messages = [r.getMessage() for r in caplog.records]
    assert any(m.startswith("Starting migration of 1 volatile tables") for m in messages)
    assert any("Migration done: copied 1 rows in 1 volatile tables" in m for m in messages)


def test_import_happens_once(tmp_path):
    _make_legacy_install(tmp_path)
    SQLiteHandler(tmp_path)
    with sqlite3.connect(tmp_path / "repeater-volatile.db") as conn:
        conn.execute("DELETE FROM packets")
    again = SQLiteHandler(tmp_path)
    with again._connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0


def test_upgrade_with_volatile_dir_does_not_import_stale_history(tmp_path):
    _make_legacy_install(tmp_path / "disk")
    upgraded = SQLiteHandler(tmp_path / "disk", volatile_dir=tmp_path / "ram")
    with upgraded._connect() as conn:
        assert conn.execute("SELECT name FROM api_tokens").fetchall() == [("ci",)]
        assert conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 0
    upgraded.store_packet({"timestamp": time.time(), "type": 1, "route": 1, "length": 40})
    assert len(upgraded.get_recent_packets(10)) == 1


def test_default_layout_keeps_both_files_in_storage_dir(tmp_path):
    handler = SQLiteHandler(tmp_path)
    handler.create_api_token("ci", "hash-1")
    assert (tmp_path / "repeater.db").exists()
    assert (tmp_path / "repeater-volatile.db").exists()
    assert _tables(tmp_path / "repeater.db") == DURABLE_TABLES


def test_synchronous_is_normal_for_volatile_and_full_for_durable(tmp_path):
    handler = SQLiteHandler(tmp_path / "disk", volatile_dir=tmp_path / "ram")
    with handler._connect() as conn:
        # PRAGMA synchronous: 1 = NORMAL, 2 = FULL.
        assert conn.execute("PRAGMA main.synchronous").fetchone()[0] == 1
        assert conn.execute("PRAGMA durable.synchronous").fetchone()[0] == 2


def test_durable_tables_are_always_schema_qualified_in_the_handler_sql():
    import inspect
    import re

    from repeater.data_acquisition import sqlite_handler

    names = "|".join(sorted(DURABLE_TABLES))
    unqualified = re.compile(
        r"\b(?:FROM|INTO|UPDATE|JOIN|TABLE(?: IF NOT EXISTS)?)\s+(?:" + names + r")\b"
    )
    offenders = [
        line.strip()
        for line in inspect.getsource(sqlite_handler).splitlines()
        if unqualified.search(line)
    ]
    assert offenders == []


def test_a_duplicate_durable_table_in_the_volatile_file_does_not_shadow_the_durable_one(
    tmp_path,
):
    disk, ram = tmp_path / "disk", tmp_path / "ram"
    handler = SQLiteHandler(disk, volatile_dir=ram)
    token_id = handler.create_api_token("ci", "hash-1")

    # Simulate a stray same-named table in ``main``: unqualified queries would hit it.
    with sqlite3.connect(handler.volatile_path) as conn:
        conn.execute(
            "CREATE TABLE api_tokens (id INTEGER PRIMARY KEY, name TEXT, "
            "token_hash TEXT, created_at REAL, last_used REAL)"
        )

    restarted = SQLiteHandler(disk, volatile_dir=ram)
    assert [t["id"] for t in restarted.list_api_tokens()] == [token_id]
    assert restarted.verify_api_token("hash-1") is not None
