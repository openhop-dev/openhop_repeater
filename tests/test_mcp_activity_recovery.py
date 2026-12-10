"""Finished MCP requests must not retain activity admission after recorder faults."""

import asyncio
import threading
import time

import pytest

from repeater.mcp.activity import ActivityStore
from repeater.mcp.store import StoreError
from tests.test_mcp_activity import RESOURCE, mutation_request, raw_http
from tests.test_mcp_controls import controls as controls

pytestmark = pytest.mark.parametrize("controls", [{"buffered": True}], indirect=True)


@pytest.mark.asyncio
async def test_failed_final_capture_releases_closed_control_admission(controls, monkeypatch):
    buffer = controls.app.activity_buffer
    buffer.max_records = 2
    finish = buffer.finish

    def unavailable(*args, **kwargs):
        raise StoreError("temporarily_unavailable")

    monkeypatch.setattr(buffer, "finish", unavailable)
    async with raw_http(controls) as http:
        for mode in ("monitor", "no_tx"):
            response = await http.post(RESOURCE, json=mutation_request(arguments={"mode": mode}))
            result = response.json()["result"]["structuredContent"]
            assert result["saved"] is True and result["activity_recorded"] is False
        monkeypatch.setattr(buffer, "finish", finish)
        assert buffer.flush(None, deadline=time.monotonic() + 2)
        response = await http.post(RESOURCE, json=mutation_request())
    body = response.json()["result"]
    assert body.get("isError") is not True, "recovered recording must admit the next control"
    assert body["structuredContent"]["saved"] is True
    rows = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert len(rows) == 3
    assert [row["status"] for row in rows] == ["applied", "unknown", "unknown"]
    assert not controls.retunes and not controls.adverts


@pytest.mark.asyncio
async def test_worker_overload_retains_final_result_and_recovers_admission(controls, monkeypatch):
    buffer, lane = controls.app.activity_buffer, controls.app.activity_lane
    buffer.max_records = 1
    lane.max_pending = 0
    original = controls.runtime.call
    entered = threading.Barrier(lane.max_workers + 1)
    release = threading.Event()
    workers = []

    def occupy(cancel, deadline):
        entered.wait(2)
        assert release.wait(3)

    async def overload_after_result(*args, **kwargs):
        result = await original(*args, **kwargs)
        workers.extend(asyncio.create_task(lane.run(occupy)) for _ in range(lane.max_workers))
        await asyncio.to_thread(entered.wait, 2)
        return result

    monkeypatch.setattr(controls.runtime, "call", overload_after_result)
    try:
        async with raw_http(controls) as http:
            response = await http.post(RESOURCE, json=mutation_request())
        body = response.json()["result"]["structuredContent"]
        assert body["status"] == "applied" and body["saved"] is True
        assert response.headers["x-openhop-mcp-activity-recorded"] == "false"
    finally:
        release.set()
        await asyncio.gather(*workers)
        monkeypatch.setattr(controls.runtime, "call", original)
    assert lane.active_count == lane.pending_count == 0
    assert buffer.flush(None, deadline=time.monotonic() + 2)
    rows = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert len(rows) == 1 and rows[0]["status"] == "applied"
    async with raw_http(controls) as http:
        recovered = await http.post(RESOURCE, json=mutation_request(arguments={"mode": "no_tx"}))
    assert recovered.json()["result"].get("isError") is not True
    assert not controls.retunes and not controls.adverts


@pytest.mark.asyncio
async def test_http_rejection_finishes_when_activity_workers_are_overloaded(controls, monkeypatch):
    buffer, lane = controls.app.activity_buffer, controls.app.activity_lane
    buffer.max_records = 1
    lane.max_pending = 0
    start = controls.app.start_request_activity
    entered = threading.Barrier(lane.max_workers + 1)
    release = threading.Event()
    workers = []

    def occupy(cancel, deadline):
        entered.wait(2)
        assert release.wait(3)

    async def start_then_overload(request):
        await start(request)
        workers.extend(asyncio.create_task(lane.run(occupy)) for _ in range(lane.max_workers))
        await asyncio.to_thread(entered.wait, 2)

    monkeypatch.setattr(controls.app, "start_request_activity", start_then_overload)
    try:
        async with raw_http(controls) as http:
            response = await http.get(RESOURCE + "/not-a-route")
        assert response.status_code == 404
    finally:
        release.set()
        await asyncio.gather(*workers)
        monkeypatch.setattr(controls.app, "start_request_activity", start)
    assert buffer.flush(None, deadline=time.monotonic() + 2)
    rows = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert len(rows) == 1 and rows[0]["status"] == "rejected"
    async with raw_http(controls) as http:
        response = await http.post(RESOURCE, json=mutation_request())
    assert response.json()["result"].get("isError") is not True
