"""The edge and redaction regressions again, through the buffered history writer."""

import asyncio
import json
import threading
import time

import pytest

from repeater.mcp.activity import ActivityStore
from repeater.mcp.buffer import ActivityBuffer
from repeater.mcp.controls import WRITE_TOOLS
from repeater.mcp.store import StoreError
from tests.test_mcp_activity import RESOURCE, mutation_request, raw_http
from tests.test_mcp_activity_regressions import SECRET, linked_root
from tests.test_mcp_activity_store import ACTOR, RESULT
from tests.test_mcp_controls import controls as controls
from tests.test_mcp_edge_regressions import drained, read_settings, shorten_request_timeout
from tests.test_mcp_traffic_boundary import edge_request

BUFFERED = pytest.mark.parametrize("controls", [{"buffered": True}], indirect=True)


def buffered_rows(controls):
    return controls.app.activity_buffer.page(limit=50)["entries"]


@BUFFERED
@pytest.mark.asyncio
@pytest.mark.parametrize("noise", [0, 96])
async def test_buffered_valid_tokens_survive_concurrency_and_wrong_host_flood(controls, noise):
    limits = controls.app.settings.limits
    admitted = limits.max_concurrent_calls + limits.max_pending_calls

    async def wrong_host():
        start, _ = await edge_request(controls, changes={"headers": [(b"host", b"PRIVATE_HOST")]})
        return start["status"]

    half = noise // 2
    results = await asyncio.gather(
        *(wrong_host() for _ in range(half)),
        *(
            read_settings(controls, "read_only" if index % 2 else "read_write")
            for index in range(admitted)
        ),
        *(wrong_host() for _ in range(noise - half)),
    )
    responses = results[half : half + admitted]
    assert results[:half] + results[half + admitted :] == [421] * noise
    assert [response.status_code for response in responses] == [200] * admitted
    assert all(response.json()["result"].get("isError") is not True for response in responses)
    if not noise:
        assert {response.headers["x-openhop-mcp-activity-state"] for response in responses} <= {
            "pending",
            "durable",
        }
        entries = buffered_rows(controls)
        assert len(entries) == admitted
        assert all(
            entry["tool"] == "get_repeater_settings" and entry["status"] == "completed"
            for entry in entries
        )
        assert controls.app.activity_health()["unconfirmed_requests"] == 0
    await drained(controls.app.auth_lane, controls.app.activity_lane)


@BUFFERED
@pytest.mark.asyncio
async def test_buffered_control_barrier_waits_on_the_history_lane_not_the_auth_lane(
    controls, monkeypatch
):
    """A control's durable barrier may block for storage; token decisions must not queue behind it."""
    buffer = controls.app.activity_buffer
    entered, release = threading.Event(), threading.Event()
    original = buffer.flush

    def slow_flush(identifier, **kwargs):
        entered.set()
        assert release.wait(4)
        return original(identifier, **kwargs)

    monkeypatch.setattr(buffer, "flush", slow_flush)
    async with raw_http(controls) as http:
        control = asyncio.create_task(http.post(RESOURCE, json=mutation_request()))
        try:
            assert await asyncio.to_thread(entered.wait, 3)
            assert controls.app.activity_lane.active_count == 1
            assert controls.app.auth_lane.active_count == 0
            began = time.monotonic()
            response = await read_settings(controls, "read_only")
            assert response.status_code == 200 and time.monotonic() - began < 1
        finally:
            release.set()
        applied = await control
    assert applied.status_code == 200 and applied.json()["result"].get("isError") is not True


@BUFFERED
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "access,name,arguments",
    [
        ("read_only", "get_repeater_settings", {}),
        ("read_write", "set_repeater_mode", {"mode": "monitor"}),
    ],
)
async def test_buffered_http_timeout_is_recorded_as_request_timeout(
    controls, monkeypatch, access, name, arguments
):
    shorten_request_timeout(controls)
    before = controls.path.read_bytes()

    async def hang(*args, **kwargs):
        await asyncio.sleep(30)

    monkeypatch.setattr(controls.runtime, "call", hang)
    async with raw_http(controls, access) as http:
        response = await http.post(
            RESOURCE, json=mutation_request(name, arguments), headers={"mcp-name": name}
        )
    assert response.status_code == 503 and response.json() == {"error": "request_timeout"}
    assert response.headers["x-openhop-mcp-activity-state"] in {"pending", "durable"}
    (entry,) = buffered_rows(controls)
    assert entry["tool"] == name and entry["error_code"] == "request_timeout"
    assert entry["status"] == ("unknown" if name in WRITE_TOOLS else "failed")
    assert all(entry[key] is None for key in ("saved", "applied", "scheduled"))
    health = controls.app.activity_health()
    assert health["available"] is True and health["unconfirmed_requests"] == 0
    assert controls.app.activity_buffer.flush(entry["id"], deadline=time.monotonic() + 2)
    (durable,) = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert durable["error_code"] == "request_timeout" and durable["status"] == entry["status"]
    assert controls.path.read_bytes() == before and not controls.reloads


@BUFFERED
@pytest.mark.asyncio
@pytest.mark.parametrize("access", ["read_only", "read_write"])
async def test_buffered_rejected_calls_never_keep_a_bearer_or_identifier_as_a_target(
    controls, access
):
    token = str(controls.tokens[access]["token"])
    calls = [
        ("update_radio_settings", {"radio_id": token, "settings": {"bandwidth": 125000}}),
        (
            "apply_radio_changes",
            {
                "operations": [{"action": "rename", "id": token, "new_id": SECRET}],
                "expected_revision": "synthetic",
            },
        ),
        (
            "apply_radio_changes",
            {
                "operations": [{"action": "update", "id": "PRIVATE-UNKNOWN-RADIO", "radio": 7}],
                "expected_revision": "synthetic",
            },
        ),
    ]
    async with controls.client(access) as session:
        for name, arguments in calls:
            assert (await session.call_tool(name, arguments)).is_error
    buffer = controls.app.activity_buffer
    assert buffer.flush(None, deadline=time.monotonic() + 3)
    for entries in (
        buffered_rows(controls),
        ActivityStore.existing_page(controls.store.directory / "activity", limit=50)["entries"],
    ):
        controls_only = [entry for entry in entries if entry["kind"] == "control"]
        assert len(controls_only) == len(calls)
        serialized = json.dumps(controls_only)
        for marker in (token, SECRET, "PRIVATE"):
            assert marker not in serialized
        assert {tuple(entry["targets"]) for entry in controls_only} <= {(), ("radios",)}
        assert all(entry["status"] in {"rejected", "unknown"} for entry in controls_only)
    directory = controls.store.directory / "activity"
    contents = b"".join(path.read_bytes() for path in directory.iterdir() if path.is_file())
    for marker in (token, SECRET):
        assert marker.encode() not in contents


def started(directory):
    buffer = ActivityBuffer(directory)
    buffer.start()
    assert buffer.wait_ready(2)
    return buffer


def test_buffer_finish_can_replace_targets_only_with_safe_bounded_values(tmp_path):
    buffer = started(tmp_path / "activity")
    try:
        identifier = buffer.begin(ACTOR, "apply_radio_changes", ["radio0"], ["action:update"])
        for unsafe in (["has space"], "radios", [1], ["x"] * 33):
            with pytest.raises(StoreError, match="invalid_request"):
                buffer.finish(identifier, RESULT, targets=unsafe)
        assert buffer.page()["entries"][0]["targets"] == ["radio0"]
        buffer.finish(identifier, RESULT, targets=["radios"])
        assert buffer.flush(identifier)
        # The same final result remains idempotent after it became durable.
        assert buffer.finish(identifier, RESULT) is True
        untouched = buffer.begin(ACTOR, "apply_radio_changes", ["radio1"], [])
        buffer.finish(untouched, RESULT)
        assert buffer.flush(untouched)
    finally:
        buffer.shutdown(timeout=2)
        assert buffer.wait_closed(3)
    kept, replaced = ActivityStore.existing_page(tmp_path / "activity")["entries"]
    assert replaced["targets"] == ["radios"] and replaced["summary"] == ["action:update"]
    assert replaced["status"] == RESULT["status"] and kept["targets"] == ["radio1"]


def test_buffered_writer_works_below_a_symlinked_storage_root(tmp_path):
    real, link = linked_root(tmp_path)
    buffer = started(link / "mcp" / "activity")
    try:
        identifier = buffer.begin(ACTOR, "set_repeater_mode", ["repeater"], ["mode:monitor"])
        buffer.finish(identifier, RESULT)
        assert buffer.flush(identifier)
        assert [entry["id"] for entry in buffer.page()["entries"]] == [identifier]
        assert buffer.health()["available"] is True and buffer.health()["failure_code"] is None
    finally:
        buffer.shutdown(timeout=2)
        assert buffer.wait_closed(3)
    assert (real / "mcp" / "activity" / ActivityStore.DB_NAME).is_file()


def test_buffered_owner_page_never_fails_while_the_writer_commits(tmp_path):
    buffer = started(tmp_path / "activity")
    stop, failures = threading.Event(), []

    def reader():
        while not stop.is_set():
            try:
                buffer.page(limit=5)
            except StoreError as error:
                # The buffer's own answer when it changed twice during one read
                # is retryable; invalid state from the writer's journal is not.
                if error.code != "temporarily_unavailable":
                    failures.append(repr(error))
                    return
            except Exception as error:  # noqa: BLE001 - reported to the test thread
                failures.append(repr(error))
                return

    threads = [threading.Thread(target=reader) for _ in range(3)]
    for thread in threads:
        thread.start()
    try:
        # Every forced flush is one rollback-journal commit by the writer thread.
        for _ in range(150):
            identifier = buffer.begin(ACTOR, "set_repeater_mode", ["repeater"], ["mode:monitor"])
            buffer.finish(identifier, RESULT)
            assert buffer.flush(identifier)
    finally:
        stop.set()
        for thread in threads:
            thread.join(10)
        try:
            # Once the writer is quiet, a read always succeeds.
            quiet = buffer.page(limit=5)
        finally:
            buffer.shutdown(timeout=2)
            assert buffer.wait_closed(3)
    assert failures == [] and len(quiet["entries"]) == 5
