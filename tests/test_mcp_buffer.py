"""SDK-free bounded writer, native private SQLite, event-held failure ports."""

import importlib
import threading
import time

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


def test_ten_requests_visible_pending_then_one_batch_reopen(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer

    class CountingStore(ActivityStore):
        batches = []

        def apply_batch(self, changes, **options):
            result = super().apply_batch(changes, **options)
            self.batches.append(len(changes))
            return result

    directory = tmp_path / "activity"
    buffer = ActivityBuffer(directory, store_factory=CountingStore)
    assert not directory.exists()
    buffer.start()
    buffer.start()
    assert buffer.wait_ready()
    try:
        ids = [buffer.begin(ACTOR, "get_repeater_status", ["repeater"], []) for _ in range(10)]
        assert len(set(ids)) == 10
        assert all(buffer.finish(i, RESULT) is False for i in ids)
        page = buffer.page()
        assert [row["id"] for row in page["entries"]] == ids[::-1]
        assert {row["recording_state"] for row in page["entries"]} == {"pending"}
        assert CountingStore.batches == []
        assert buffer.flush(None, deadline=time.monotonic() + 2)
        assert CountingStore.batches == [10]
        assert all(buffer.state(i) == "durable" for i in ids)
        assert buffer.health()["pending_requests"] == 0
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)
    assert len(ActivityStore.existing_page(directory)["entries"]) == 10
    again = ActivityBuffer(directory)
    again.start()
    assert again.wait_ready()
    try:
        assert again.begin(ACTOR, "mcp.ping", [], []) > ids[-1] + 1000
    finally:
        again.shutdown()
        assert again.wait_closed(2)


def test_missing_or_closed_metadata_admission_is_not_pending(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    buffer = ActivityBuffer(tmp_path / "activity")
    buffer.start()
    assert buffer.wait_ready()
    try:
        with pytest.raises(StoreError, match="temporarily_unavailable"):
            buffer.refine(999, ACTOR, "mcp.ping", [], [])
        with pytest.raises(StoreError, match="temporarily_unavailable"):
            buffer.finish(999, RESULT)
        identifier = buffer.begin(ACTOR, "mcp.ping", [], [])
        buffer.stop_admission()
        assert buffer.refine(identifier, ACTOR, "get_repeater_status", ["repeater"], [])
        assert buffer.finish(identifier, RESULT) is False
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)
    with pytest.raises(StoreError, match="temporarily_unavailable"):
        buffer.refine(identifier, ACTOR, "mcp.ping", [], [])


def test_lost_ack_reconciles_without_stale_version_receipt(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    entered, release, retried = threading.Event(), threading.Event(), threading.Event()

    class LostAckStore(ActivityStore):
        calls = 0

        def apply_batch(self, changes, **options):
            self.calls += 1
            result = super().apply_batch(changes, **options)
            if self.calls == 1:
                entered.set()
                assert release.wait(3)
                raise StoreError("temporarily_unavailable")
            retried.set()
            return result

    buffer = ActivityBuffer(tmp_path / "activity", store_factory=LostAckStore)
    buffer.start()
    assert buffer.wait_ready()
    try:
        identifier = buffer.begin(ACTOR, "set_repeater_mode", ["repeater"], ["mode:monitor"])
        # A caller cancellation must not cancel the actual writer or its ownership.
        done = threading.Event()
        worker = threading.Thread(
            target=lambda: (buffer.flush(identifier, deadline=time.monotonic() + 3), done.set())
        )
        worker.start()
        assert entered.wait(2)
        assert buffer.finish(identifier, RESULT) is False
        release.set()
        assert retried.wait(3)
        assert buffer.flush(identifier, deadline=time.monotonic() + 3)
        worker.join(3)
        assert done.is_set()
        row = buffer.page()["entries"][0]
        assert row["status"] == "completed" and row["recording_state"] == "durable"
        # Final metadata is immutable, never falsely acknowledge a different result.
        with pytest.raises(StoreError):
            buffer.finish(identifier, {**RESULT, "status": "failed"})
    finally:
        release.set()
        buffer.shutdown()
        assert buffer.wait_closed(3)


def test_reservation_failure_recovers_on_the_same_bounded_writer(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    failed, recovered = threading.Event(), threading.Event()

    class ReserveFailure(ActivityStore):
        attempts = 0

        def reserve_ids(self, count=1024):
            self.attempts += 1
            if self.attempts == 1:
                failed.set()
                raise StoreError("temporarily_unavailable")
            result = super().reserve_ids(count)
            recovered.set()
            return result

    buffer = ActivityBuffer(tmp_path / "activity", store_factory=ReserveFailure)
    buffer.start()
    try:
        assert failed.wait(2)
        assert recovered.wait(2.5)
        assert buffer.wait_ready()
        identifier = buffer.begin(ACTOR, "mcp.ping", [], [])
        assert identifier > 0
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(3)


def test_shutdown_retains_actual_writer_lock_until_blocked_io_settles(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    entered, release = threading.Event(), threading.Event()

    class HeldStore(ActivityStore):
        def apply_batch(self, changes, **options):
            entered.set()
            assert release.wait(3)
            return super().apply_batch(changes, **options)

    directory = tmp_path / "activity"
    buffer = ActivityBuffer(directory, batch_size=1, store_factory=HeldStore)
    buffer.start()
    assert buffer.wait_ready()
    try:
        buffer.begin(ACTOR, "mcp.ping", [], [])
        assert entered.wait(2)
        assert buffer.shutdown(timeout=0.01) is False
        assert buffer.wait_closed(0.01) is False
        with pytest.raises(StoreError):
            ActivityStore(directory)
        # Independent readonly inspection works during the actual writer hold.
        assert ActivityStore.existing_page(directory)["entries"] == []
    finally:
        release.set()
        assert buffer.wait_closed(3)
    reopened = ActivityStore(directory)
    reopened.close()


def test_control_barrier_is_visible_to_an_independent_callback_read(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    buffer = ActivityBuffer(tmp_path / "activity")
    buffer.start()
    assert buffer.wait_ready()
    try:
        identifier = buffer.begin(ACTOR, "http.post", [], [])
        buffer.refine(identifier, ACTOR, "set_repeater_mode", ["repeater"], ["mode:monitor"])
        assert buffer.flush(identifier, deadline=time.monotonic() + 2)

        def control_callback():
            row = ActivityStore.existing_page(buffer.directory)["entries"][0]
            assert row["id"] == identifier and row["status"] == "unknown"
            assert row["tool"] == "set_repeater_mode"

        control_callback()
        assert buffer.finish(identifier, RESULT) is False
        assert buffer.state(identifier) == "pending"
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)


def test_failure_backoff_bounds_capacity_without_busy_loop(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    failed = threading.Event()

    class FailingStore(ActivityStore):
        calls = 0

        def apply_batch(self, changes, **options):
            type(self).calls += 1
            failed.set()
            raise StoreError("temporarily_unavailable")

    buffer = ActivityBuffer(
        tmp_path / "activity", max_records=2, batch_size=2, store_factory=FailingStore
    )
    buffer.start()
    assert buffer.wait_ready()
    try:
        first = buffer.begin(ACTOR, "mcp.ping", [], [])
        second = buffer.begin(ACTOR, "mcp.ping", [], [])
        assert failed.wait(2)
        assert not buffer.flush(first, deadline=time.monotonic() + 0.1)
        # Dirty mutations and shutdown notifications may wake, never skip retry delay.
        buffer.finish(first, RESULT)
        buffer.finish(second, RESULT)
        with pytest.raises(StoreError):
            buffer.begin(ACTOR, "mcp.ping", [], [])
        assert FailingStore.calls == 1
        assert buffer.health()["pending_requests"] == 2
        assert buffer.health()["failure_code"] == "temporarily_unavailable"
    finally:
        buffer.shutdown(timeout=0.1)
        assert buffer.wait_closed(2)


def test_page_nonmutating_exclusive_cursor_and_fifty_row_has_more(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    directory = tmp_path / "activity"
    buffer = ActivityBuffer(directory)
    assert buffer.page()["entries"] == [] and not directory.exists()
    buffer.start()
    assert buffer.wait_ready()
    try:
        ids = [buffer.begin(ACTOR, "mcp.ping", [], []) for _ in range(51)]
        for identifier in ids:
            buffer.finish(identifier, RESULT)
        assert buffer.flush(None, deadline=time.monotonic() + 2)
        before = {
            p.name: (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_ctime_ns)
            for p in directory.iterdir()
        }
        page = buffer.page(limit=50)
        assert page["has_more"] and len(page["entries"]) == 50
        assert buffer.page(limit=50, before_id=page["next_before_id"])["entries"][0]["id"] == ids[0]
        after = {
            p.name: (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_ctime_ns)
            for p in directory.iterdir()
        }
        assert before == after
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)


def test_retention_expires_receipts_instead_of_claiming_deleted_rows(tmp_path, monkeypatch):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    monkeypatch.setattr(ActivityStore, "MAX_RECORDS", 2)
    buffer = ActivityBuffer(tmp_path / "activity")
    buffer.start()
    assert buffer.wait_ready()
    try:
        first = buffer.begin(ACTOR, "mcp.ping", [], [])
        buffer.finish(first, RESULT)
        assert buffer.flush(first)
        # An active control consumes a retention slot without becoming a receipt.
        control = buffer.begin(ACTOR, "set_repeater_mode", ["repeater"], ["mode:monitor"])
        assert buffer.flush(control)
        newest = buffer.begin(ACTOR, "mcp.ping", [], [])
        buffer.finish(newest, RESULT)
        assert buffer.flush(newest)
        assert buffer.state(first) == "unavailable"
        assert buffer.flush(first, deadline=time.monotonic() + 0.1) is False
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)


def test_expired_read_cannot_capture_a_new_final_version(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    now = [time.time()]
    buffer = ActivityBuffer(tmp_path / "activity", clock=lambda: now[0])
    buffer.start()
    assert buffer.wait_ready()
    try:
        identifier = buffer.begin(ACTOR, "mcp.ping", [], [])
        assert buffer.flush(identifier)
        now[0] += ActivityStore.MAX_AGE_SECONDS + 1
        with pytest.raises(StoreError, match="temporarily_unavailable"):
            buffer.finish(identifier, RESULT)
        with pytest.raises(StoreError, match="temporarily_unavailable"):
            buffer.refine(identifier, ACTOR, "mcp.ping", [], [])
        assert buffer.state(identifier) == "unavailable"
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)


def test_oldest_dirty_timer_does_not_slide_with_new_requests(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    tick = [0.0]
    batch = threading.Event()

    class TimedStore(ActivityStore):
        def apply_batch(self, changes, **options):
            result = super().apply_batch(changes, **options)
            batch.set()
            return result

    buffer = ActivityBuffer(
        tmp_path / "activity", monotonic=lambda: tick[0], store_factory=TimedStore
    )
    buffer.start()
    assert buffer.wait_ready()
    try:
        first = buffer.begin(ACTOR, "mcp.ping", [], [])
        tick[0] = 29.0
        buffer.begin(ACTOR, "mcp.ping", [], [])
        assert not batch.wait(0.05)
        tick[0] = 30.0
        buffer.begin(ACTOR, "mcp.ping", [], [])
        assert batch.wait(2)
        assert buffer.state(first) == "durable"
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)


def test_snapshot_publication_race_retries_once_then_safe_error(tmp_path, monkeypatch):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    buffer = ActivityBuffer(tmp_path / "activity")
    buffer.start()
    assert buffer.wait_ready()
    try:
        identifier = buffer.begin(ACTOR, "http.post", [], [])
        original = ActivityStore.existing_page
        calls = []

        def changing(directory, **options):
            page = original(directory, **options)
            calls.append(1)
            buffer.refine(identifier, ACTOR, "mcp.ping" if len(calls) % 2 else "http.post", [], [])
            return page

        monkeypatch.setattr(ActivityStore, "existing_page", changing)
        with pytest.raises(StoreError, match="temporarily_unavailable"):
            buffer.page()
        assert len(calls) == 2
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)


def test_unknown_terminal_equal_to_durable_snapshot_releases_admission_slot(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    now = time.time()
    buffer = ActivityBuffer(tmp_path / "activity", max_records=1, clock=lambda: now)
    buffer.start()
    assert buffer.wait_ready()
    try:
        identifier = buffer.begin(ACTOR, "mcp.ping", [], [])
        assert buffer.flush(identifier)
        assert buffer.finish(identifier, {**RESULT, "status": "unknown"}) is True
        assert buffer.begin(ACTOR, "mcp.ping", [], []) > identifier
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)


def test_newer_final_version_stays_pending_when_old_batch_ack_arrives(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    first_entered, first_release = threading.Event(), threading.Event()
    second_entered, second_release = threading.Event(), threading.Event()

    class HeldVersion(ActivityStore):
        calls = 0

        def apply_batch(self, changes, **options):
            self.calls += 1
            if self.calls == 1:
                first_entered.set()
                assert first_release.wait(3)
            elif self.calls == 2:
                second_entered.set()
                assert second_release.wait(3)
            return super().apply_batch(changes, **options)

    buffer = ActivityBuffer(tmp_path / "activity", batch_size=1, store_factory=HeldVersion)
    buffer.start()
    assert buffer.wait_ready()
    try:
        identifier = buffer.begin(ACTOR, "mcp.ping", [], [])
        assert first_entered.wait(2)
        assert buffer.finish(identifier, RESULT) is False
        first_release.set()
        assert second_entered.wait(2)
        assert buffer.state(identifier) == "pending"
        assert buffer.flush(identifier, deadline=time.monotonic() + 0.02) is False
        second_release.set()
        assert buffer.flush(identifier, deadline=time.monotonic() + 2)
        assert buffer.page()["entries"][0]["status"] == "completed"
    finally:
        first_release.set()
        second_release.set()
        buffer.shutdown()
        assert buffer.wait_closed(3)


def test_injected_clock_preserves_reopened_page_visibility(tmp_path):
    ActivityBuffer = importlib.import_module("repeater.mcp.buffer").ActivityBuffer
    buffer = ActivityBuffer(tmp_path / "activity", clock=lambda: 1700000000.125)
    buffer.start()
    assert buffer.wait_ready()
    try:
        identifier = buffer.begin(ACTOR, "mcp.ping", [], [])
        buffer.finish(identifier, RESULT)
        assert buffer.flush(identifier)
        assert buffer.page()["entries"][0]["id"] == identifier
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(2)
