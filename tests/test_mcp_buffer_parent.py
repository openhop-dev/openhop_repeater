"""Parent regressions for healthy ID refill and bounded retention reclamation."""

import threading
import time
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from repeater.mcp.activity import ActivityStore
from repeater.mcp.buffer import ActivityBuffer
from tests.test_mcp_buffer import ACTOR, RESULT


def test_id_refill_is_reserved_before_current_range_runs_out(tmp_path):
    prefetched = threading.Event()

    class TinyRanges(ActivityStore):
        calls = 0

        def reserve_ids(self, count=1024):
            self.calls += 1
            value = super().reserve_ids(count=4)
            if self.calls == 2:
                prefetched.set()
            return value

    buffer = ActivityBuffer(tmp_path / "activity", store_factory=TinyRanges)
    buffer.start()
    assert buffer.wait_ready()
    try:
        ids = [buffer.begin(ACTOR, "mcp.ping", [], [])]
        assert prefetched.wait(0.5), (
            "healthy recording must prefetch IDs, not lose the first request after exhaustion"
        )
        for _ in range(7):
            ids.append(buffer.begin(ACTOR, "mcp.ping", [], []))
        assert ids == list(range(1, 9))
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(3)


def test_retired_rows_release_bounded_admission_slots(tmp_path):
    class TinyRetention(ActivityStore):
        MAX_RECORDS = 1

    buffer = ActivityBuffer(tmp_path / "activity", max_records=2, store_factory=TinyRetention)
    buffer.start()
    assert buffer.wait_ready()
    try:
        ids = [buffer.begin(ACTOR, "mcp.ping", [], []) for _ in range(2)]
        for identifier in ids:
            buffer.finish(identifier, RESULT)
        assert buffer.flush(ids[-1], deadline=time.monotonic() + 2)
        assert buffer.state(ids[0]) == "unavailable"
        buffer.begin(ACTOR, "mcp.ping", [], [])
        buffer.begin(ACTOR, "mcp.ping", [], [])
    finally:
        buffer.shutdown()
        assert buffer.wait_closed(3)


@pytest.mark.parametrize("durable_control", [False, True])
def test_abrupt_process_exit_has_explicit_history_floor_and_no_id_reuse(tmp_path, durable_control):
    directory = tmp_path / "activity"
    code = """import json,os,sys,time
from repeater.mcp.buffer import ActivityBuffer
b=ActivityBuffer(sys.argv[1]);b.start();assert b.wait_ready()
actor={'grant_id':'synthetic','grant_name':'Synthetic'}
i=b.begin(actor,'set_repeater_mode' if sys.argv[2]=='True' else 'mcp.ping',[],[])
if sys.argv[2]=='True': assert b.flush(i,deadline=time.monotonic()+2)
else: b.finish(i,dict(status='completed',saved=None,applied=None,scheduled=None,restart_required=False,error_code=None))
print(json.dumps({'id':i}),flush=True)
os._exit(0)
"""
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    result = subprocess.run(
        [sys.executable, "-c", code, str(directory), str(durable_control)],
        env=env,
        text=True,
        capture_output=True,
        timeout=8,
        check=True,
    )
    identifier = json.loads(result.stdout)["id"]
    rows = ActivityStore.existing_page(directory)["entries"]
    if durable_control:
        assert len(rows) == 1 and rows[0]["id"] == identifier and rows[0]["status"] == "unknown"
    else:
        assert rows == []
    restarted = ActivityBuffer(directory)
    restarted.start()
    assert restarted.wait_ready()
    try:
        assert restarted.begin(ACTOR, "mcp.ping", [], []) > identifier
    finally:
        restarted.shutdown()
        assert restarted.wait_closed(3)
