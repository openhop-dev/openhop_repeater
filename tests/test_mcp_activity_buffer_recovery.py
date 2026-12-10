"""Coverage for releasing failed capture without losing active or uncertain rows."""

import threading
import time

import pytest

from repeater.mcp.activity import ActivityStore
from repeater.mcp.buffer import ActivityBuffer
from repeater.mcp.store import StoreError
from tests.test_mcp_buffer import ACTOR, RESULT


def test_abandon_does_not_reclaim_another_active_control(tmp_path):
    buffer = ActivityBuffer(tmp_path / "activity", max_records=2)
    buffer.start()
    assert buffer.wait_ready()
    try:
        active = buffer.begin(ACTOR, "set_repeater_mode", [], [])
        closed = buffer.begin(ACTOR, "set_repeater_mode", [], [])
        assert buffer.flush(None, deadline=time.monotonic() + 2)
        buffer.abandon(closed)
        buffer.abandon(closed)
        assert buffer.state(closed) == "unavailable", "no final-outcome receipt was captured"
        replacement = buffer.begin(ACTOR, "mcp.ping", [], [])
        assert replacement > closed
        with pytest.raises(StoreError):
            buffer.begin(ACTOR, "mcp.ping", [], [])
        # The other owner's protected unknown attempt still exists and can finish.
        assert buffer.finish(active, RESULT) is False
        assert buffer.flush(active, deadline=time.monotonic() + 2)
        rows = ActivityStore.existing_page(buffer.directory)["entries"]
        by_id = {row["id"]: row for row in rows}
        assert by_id[active]["status"] == "completed"
        assert by_id[closed]["status"] == "unknown"
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(3)


def test_abandon_keeps_an_inflight_snapshot_owned_until_ack(tmp_path):
    entered, release = threading.Event(), threading.Event()

    class HeldStore(ActivityStore):
        def apply_batch(self, changes, **options):
            entered.set()
            assert release.wait(3)
            return super().apply_batch(changes, **options)

    buffer = ActivityBuffer(
        tmp_path / "activity", max_records=1, batch_size=1, store_factory=HeldStore
    )
    buffer.start()
    assert buffer.wait_ready()
    try:
        closed = buffer.begin(ACTOR, "set_repeater_mode", [], [])
        assert entered.wait(2)
        buffer.abandon(closed)
        with pytest.raises(StoreError):
            buffer.begin(ACTOR, "mcp.ping", [], [])
        release.set()
        assert buffer.flush(closed, deadline=time.monotonic() + 2)
        assert buffer.begin(ACTOR, "mcp.ping", [], []) > closed
        rows = ActivityStore.existing_page(buffer.directory)["entries"]
        assert any(row["id"] == closed and row["status"] == "unknown" for row in rows)
    finally:
        release.set()
        buffer.shutdown()
        assert buffer.wait_closed(3)
