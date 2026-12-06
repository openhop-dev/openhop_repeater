"""Native private SQLite batch regression tests (no SDK)."""

import pytest
from repeater.mcp.activity import ActivityStore
from repeater.mcp.store import StoreError

ACTOR = {"grant_id": "synthetic", "grant_name": "Synthetic"}
RESULT = dict(
    status="completed",
    saved=None,
    applied=None,
    scheduled=None,
    restart_required=False,
    error_code=None,
)


def snapshot(identifier, status="unknown"):
    return dict(
        id=identifier,
        created_at=1700000000.125,
        updated_at=1700000000.125,
        actor_id=ACTOR["grant_id"],
        actor_name=ACTOR["grant_name"],
        tool="get_repeater_status",
        targets=["repeater"],
        summary=[],
        **{**RESULT, "status": status},
    )


def test_reserved_ranges_survive_restart_and_atomic_batch(tmp_path):
    store = ActivityStore(tmp_path / "activity", clock=lambda: 1700000001.0)
    try:
        first, last = store.reserve_ids()
        assert first > 0 and last - first == 1023
        rows = [snapshot(first + i, "completed") for i in range(10)]
        assert store.apply_batch([(None, row) for row in rows]) == {row["id"] for row in rows}
        assert len(store.page()["entries"]) == 10
    finally:
        store.close()
    store = ActivityStore(tmp_path / "activity", clock=lambda: 1700000001.0)
    try:
        assert store.reserve_ids()[0] > last
        good = snapshot(last + 1)
        conflicting = {**rows[0], "status": "failed"}
        with pytest.raises(StoreError):
            store.apply_batch([(None, good), (None, conflicting)])
        assert len(store.page()["entries"]) == 10
    finally:
        store.close()


def test_commit_then_lost_ack_is_idempotent_and_old_cas_never_overwrites(tmp_path):
    class LostAck(ActivityStore):
        lose = False

        def _commit_activity(self, db):
            super()._commit_activity(db)
            if self.lose:
                self.lose = False
                raise OSError("SYNTHETIC_PRIVATE_ERROR")

    store = LostAck(tmp_path / "activity", clock=lambda: 1700000001.0)
    try:
        first, _ = store.reserve_ids()
        initial, final = snapshot(first), snapshot(first, "completed")
        store.lose = True
        with pytest.raises(StoreError, match="temporarily_unavailable"):
            store.apply_batch([(None, initial)])
        assert store.apply_batch([(None, initial)]) == {first}
        assert store.apply_batch([(initial, final)]) == {first}
        with pytest.raises(StoreError, match="state_invalid"):
            store.apply_batch([(None, initial)])
        assert store.page()["entries"][0]["status"] == "completed"
        store.lose = True
        with pytest.raises(StoreError):
            store.reserve_ids()
        assert store.reserve_ids()[0] >= first + 2048
    finally:
        store.close()


def test_protected_unknown_survives_retention_until_terminal_then_no_resurrection(tmp_path):
    now = [1700000001.0]
    store = ActivityStore(tmp_path / "activity", clock=lambda: now[0])
    try:
        first, _ = store.reserve_ids()
        control = {**snapshot(first), "tool": "set_repeater_mode"}
        assert store.apply_batch([(None, control)], protected_ids=(first,)) == {first}
        now[0] += store.MAX_AGE_SECONDS + 1
        fresh = {**snapshot(first + 1), "created_at": now[0], "updated_at": now[0]}
        assert store.apply_batch([(None, fresh)], protected_ids=(first,)) == {first + 1}
        assert first in store.retained_ids
        terminal = {**control, "status": "completed", "updated_at": now[0]}
        assert store.apply_batch([(control, terminal)]) == set()
        assert first not in store.retained_ids
        assert store.apply_batch([(control, terminal)]) == set()
    finally:
        store.close()


def test_snapshot_update_preserves_creation_timestamp(tmp_path):
    store = ActivityStore(tmp_path / "activity", clock=lambda: 1700000001.0)
    try:
        first, _ = store.reserve_ids()
        original = snapshot(first)
        assert store.apply_batch([(None, original)]) == {first}
        changed = {
            **original,
            "created_at": original["created_at"] + 0.1,
            "updated_at": original["updated_at"] + 0.2,
        }
        with pytest.raises(StoreError, match="invalid_request"):
            store.apply_batch([(original, changed)])
        assert store.page()["entries"][0]["created_at"] == original["created_at"]
    finally:
        store.close()


def test_a_pruned_old_pending_id_is_not_reinserted_during_retry(tmp_path, monkeypatch):
    monkeypatch.setattr(ActivityStore, "MAX_RECORDS", 2)
    statements = []

    class TraceStore(ActivityStore):
        def _connect(self, readonly=False):
            db = super()._connect(readonly=readonly)
            db.set_trace_callback(statements.append)
            return db

    store = TraceStore(tmp_path / "activity", clock=lambda: 1700000001.0)
    try:
        first, _ = store.reserve_ids()
        rows = [snapshot(first + i) for i in range(3)]
        assert store.apply_batch([(None, row) for row in rows]) == {first + 1, first + 2}
        statements.clear()
        assert store.apply_batch([(None, rows[0])]) == set()
        assert not any(sql.startswith("INSERT INTO activity") for sql in statements)
    finally:
        store.close()


def test_batch_validates_every_row_before_opening_write_transaction(tmp_path):
    statements = []

    class TraceStore(ActivityStore):
        def _connect(self, readonly=False):
            db = super()._connect(readonly=readonly)
            db.set_trace_callback(statements.append)
            return db

    store = TraceStore(tmp_path / "activity", clock=lambda: 1700000001.0)
    try:
        first, _ = store.reserve_ids()
        statements.clear()
        invalid = {**snapshot(first + 1), "summary": ["SYNTHETIC_RAW_BODY"]}
        with pytest.raises(StoreError, match="invalid_request"):
            store.apply_batch([(None, snapshot(first)), (None, invalid)])
        assert not any(sql.startswith("BEGIN") for sql in statements)
        assert store.page()["entries"] == []
        with store._connect() as db:
            assert db.execute("PRAGMA synchronous").fetchone()[0] == 2
            assert db.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
    finally:
        store.close()
