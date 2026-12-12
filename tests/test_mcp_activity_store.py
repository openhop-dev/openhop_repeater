"""Real temporary SQLite activity retention, concurrency and privacy boundaries."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from repeater.mcp.activity import ActivityStore
from repeater.mcp.store import StoreError
from repeater.mcp.tokens import MCPTokenStore

ACTOR = {"grant_id": "agent_synthetic", "grant_name": "Synthetic agent"}
RESULT = {
    "status": "applied",
    "saved": True,
    "applied": True,
    "scheduled": False,
    "restart_required": False,
    "error_code": None,
}


def test_unverified_identity_requires_the_exact_fixed_sentinel_pair(tmp_path):
    from repeater.mcp.activity import UNVERIFIED_ACTOR

    with pytest.raises(StoreError, match="invalid_request"):
        store = ActivityStore(tmp_path / "activity")
        try:
            store.begin({**UNVERIFIED_ACTOR, "grant_name": "Spoofed token"}, "http.post", [], [])
        finally:
            store.close()


def test_refinement_of_an_actually_pruned_request_is_not_durable_evidence(tmp_path):
    now = [1700000000.125]
    store = ActivityStore(tmp_path / "activity", clock=lambda: now[0])
    try:
        identifier = attempt(store)
        now[0] += store.MAX_AGE_SECONDS + 1
        fresh = attempt(store)
        assert (
            store.refine(identifier, ACTOR, "set_repeater_mode", ["repeater"], ["mode:monitor"])
            is False
        )
        assert store.finish(identifier, RESULT) is False
        assert [entry["id"] for entry in store.page()["entries"]] == [fresh]
    finally:
        store.close()


def attempt(store):
    return store.begin(ACTOR, "set_repeater_mode", ["repeater"], ["mode:monitor"])


def test_retention_count_seek_order_and_reopen(tmp_path):
    directory = tmp_path / "activity"
    store = ActivityStore(directory, clock=lambda: 1700000000.125)
    try:
        identifiers = [attempt(store) for _ in range(1003)]
    finally:
        store.close()
    with sqlite3.connect(directory / ActivityStore.DB_NAME) as db:
        assert db.execute("SELECT count(*) FROM activity").fetchone()[0] == 1000
    reader = ActivityStore.open_existing(directory, clock=lambda: 1700000000.25)
    try:
        collected, before = [], None
        while True:
            page = reader.page(limit=50, before_id=before)
            collected.extend(entry["id"] for entry in page["entries"])
            if not page["has_more"]:
                assert page["next_before_id"] is None
                break
            before = page["next_before_id"]
        assert collected == list(reversed(identifiers[-1000:]))
        assert len(collected) == len(set(collected))
        assert reader.page(limit=1)["entries"][0]["created_at"] == 1700000000.125
    finally:
        reader.close()


def test_age_retention_filters_readonly_without_cleanup_then_writer_prunes(tmp_path):
    now = [1700000000.125]
    store = ActivityStore(tmp_path / "activity", clock=lambda: now[0])
    try:
        old = attempt(store)
        now[0] += 1
        cutoff = attempt(store)
        now[0] += 30 * 86400
        reader = ActivityStore.open_existing(store.directory, clock=lambda: now[0])
        try:
            assert [row["id"] for row in reader.page()["entries"]] == [cutoff]
        finally:
            reader.close()
        with sqlite3.connect(store.directory / store.DB_NAME) as db:
            assert db.execute("SELECT count(*) FROM activity").fetchone()[0] == 2
        fresh = attempt(store)
        with sqlite3.connect(store.directory / store.DB_NAME) as db:
            assert [row[0] for row in db.execute("SELECT id FROM activity ORDER BY id")] == [
                cutoff,
                fresh,
            ]
        assert old < cutoff < fresh
    finally:
        store.close()


def test_concurrent_workers_preserve_all_attempts_and_finish_results(tmp_path):
    store = ActivityStore(tmp_path / "activity")

    def write(_):
        identifier = attempt(store)
        assert store.finish(identifier, RESULT)
        return identifier

    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            ids = list(pool.map(write, range(40)))
        assert len(set(ids)) == 40
        rows = store.page(limit=50)["entries"]
        assert len(rows) == 40
        assert all(row["status"] == "applied" for row in rows)
    finally:
        store.close()


def test_activity_introduction_and_reopen_do_not_change_token_state(tmp_path):
    directory = tmp_path / "mcp"
    token_store = MCPTokenStore(directory, lambda: "SYNTHETIC_ADMIN_MARKER")
    token = token_store.issue("Existing agent", "http://127.0.0.1:8001/mcp", access="read_write")
    token_store.close()
    before = {path.name: path.read_bytes() for path in directory.iterdir() if path.is_file()}
    history = ActivityStore(directory / "activity")
    identifier = attempt(history)
    history.close()
    assert {name: (directory / name).read_bytes() for name in before} == before
    reopened = MCPTokenStore(directory, lambda: "SYNTHETIC_ADMIN_MARKER")
    try:
        assert (
            reopened.verify(token["token"], "http://127.0.0.1:8001/mcp")["grant_id"]
            == token["token_info"]["id"]
        )
    finally:
        reopened.close()
    history = ActivityStore(directory / "activity")
    try:
        (entry,) = history.page()["entries"]
        assert entry["id"] == identifier and entry["status"] == "unknown"
        assert entry["saved"] is None and entry["applied"] is None and entry["scheduled"] is None
    finally:
        history.close()


@pytest.mark.parametrize(
    "field,value",
    [
        ("tool", "arbitrary_unknown"),
        ("actor_id", "x" * 129),
        ("actor_name", "x" * 129),
        ("actor_name", "bad\u200bname"),
        ("targets", ["http://private:secret@host"]),
        ("targets", ["x"] * 33),
        ("targets", ["x" * 129]),
        ("summary", ["PRIVATE_RAW_MARKER"]),
        ("summary", ["mode:monitor"] * 33),
    ],
)
def test_rejects_nonallowlisted_or_unbounded_record_before_persistence(tmp_path, field, value):
    store = ActivityStore(tmp_path / "activity")
    actor, tool, targets, summary = dict(ACTOR), "set_repeater_mode", ["repeater"], ["mode:monitor"]
    if field.startswith("actor_"):
        actor["grant_id" if field == "actor_id" else "grant_name"] = value
    elif field == "tool":
        tool = value
    elif field == "targets":
        targets = value
    else:
        summary = value
    try:
        with pytest.raises(StoreError, match="invalid_request"):
            store.begin(actor, tool, targets, summary)
        assert store.page()["entries"] == []
        assert b"PRIVATE_RAW_MARKER" not in (store.directory / store.DB_NAME).read_bytes()
    finally:
        store.close()


@pytest.mark.parametrize(
    "field,value",
    [
        ("status", "not-a-known-status"),
        ("saved", 1),
        ("applied", "true"),
        ("scheduled", []),
        ("restart_required", None),
        ("error_code", "PRIVATE_EXCEPTION_MARKER"),
    ],
)
def test_invalid_final_result_cannot_replace_initial_unknown(tmp_path, field, value):
    store = ActivityStore(tmp_path / "activity")
    try:
        identifier = attempt(store)
        with pytest.raises(StoreError, match="invalid_request"):
            store.finish(identifier, {**RESULT, field: value})
        (entry,) = store.page()["entries"]
        assert entry["status"] == "unknown"
        assert b"PRIVATE_EXCEPTION_MARKER" not in (store.directory / store.DB_NAME).read_bytes()
    finally:
        store.close()


@pytest.mark.parametrize(
    "options",
    [
        {"limit": True},
        {"limit": 0},
        {"limit": 51},
        {"before_id": 0},
        {"before_id": True},
        {"before_id": 2**63},
    ],
)
def test_invalid_store_seek_bounds_are_rejected_even_when_absent(tmp_path, options):
    with pytest.raises(StoreError, match="invalid_request"):
        ActivityStore.existing_page(tmp_path / "absent", **options)
    assert not (tmp_path / "absent").exists()


def test_symlinked_parent_is_rejected_without_creating_or_repairing_target(tmp_path):
    target = tmp_path / "private-target"
    target.mkdir(mode=0o755)
    link = tmp_path / "linked"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(StoreError, match="state_invalid"):
        ActivityStore(link / "activity")
    assert list(target.iterdir()) == []
    assert target.stat().st_mode & 0o777 == 0o755


def test_absent_activity_under_nondirectory_parent_is_not_fresh_history(tmp_path):
    parent = tmp_path / "mcp"
    parent.write_text("MALFORMED_PRIVATE_MARKER")
    with pytest.raises(StoreError, match="state_invalid"):
        ActivityStore.existing_page(parent / "activity")
    assert parent.read_text() == "MALFORMED_PRIVATE_MARKER"


def test_query_only_reader_is_nonmutating_and_cannot_finish(tmp_path):
    store = ActivityStore(tmp_path / "activity")
    identifier = attempt(store)
    store.close()
    before = {
        path.name: (
            path.read_bytes(),
            path.stat().st_ino,
            path.stat().st_mtime_ns,
            path.stat().st_ctime_ns,
            path.stat().st_size,
        )
        for path in store.directory.iterdir()
    }
    reader = ActivityStore.open_existing(store.directory)
    try:
        assert reader.page()["entries"][0]["id"] == identifier
        with pytest.raises(StoreError):
            reader.finish(identifier, RESULT)
    finally:
        reader.close()
    after = {
        path.name: (
            path.read_bytes(),
            path.stat().st_ino,
            path.stat().st_mtime_ns,
            path.stat().st_ctime_ns,
            path.stat().st_size,
        )
        for path in store.directory.iterdir()
    }
    assert before == after


@pytest.mark.parametrize(
    "damage",
    [
        "database_symlink",
        "sidecar_symlink",
        "permissions",
        "marker",
        "foreign_schema",
        "missing_database",
        "extra_trigger",
        "oversized_marker",
    ],
)
def test_existing_reader_rejects_malformed_state_without_repair(tmp_path, damage):
    directory = tmp_path / "activity"
    store = ActivityStore(directory)
    attempt(store)
    store.close()
    database = directory / ActivityStore.DB_NAME
    if damage == "database_symlink":
        moved = tmp_path / "outside.sqlite3"
        database.rename(moved)
        database.symlink_to(moved)
    elif damage == "sidecar_symlink":
        (directory / (ActivityStore.DB_NAME + "-journal")).symlink_to(database)
    elif damage == "permissions":
        database.chmod(0o644)
    elif damage == "marker":
        (directory / ActivityStore.MARKER_NAME).write_text("MALFORMED_PRIVATE_MARKER")
    elif damage == "foreign_schema":
        with sqlite3.connect(database) as db:
            db.execute("CREATE TABLE private (secret TEXT)")
    elif damage == "missing_database":
        database.unlink()
    elif damage == "extra_trigger":
        with sqlite3.connect(database) as db:
            db.execute(
                "CREATE TRIGGER unexpected AFTER INSERT ON activity BEGIN DELETE FROM activity; END"
            )
    else:
        (directory / ActivityStore.MARKER_NAME).write_text("x" * 3000)
    before = {
        path.name: (
            path.lstat().st_ino,
            path.lstat().st_mode,
            path.lstat().st_mtime_ns,
            path.lstat().st_ctime_ns,
        )
        for path in directory.iterdir()
    }
    with pytest.raises(StoreError, match="state_invalid"):
        ActivityStore.existing_page(directory)
    after = {
        path.name: (
            path.lstat().st_ino,
            path.lstat().st_mode,
            path.lstat().st_mtime_ns,
            path.lstat().st_ctime_ns,
        )
        for path in directory.iterdir()
    }
    assert after == before
