"""HTTP edge availability, timeout, CORS and discovery regressions on the real SDK.

Synthetic state only: no sockets, hardware or live service.
"""

import asyncio
from dataclasses import replace
import json
import sqlite3
import threading
import time

import pytest

from repeater.mcp.activity import ActivityStore
from repeater.mcp.controls import WRITE_TOOLS
from repeater.mcp.http import HTTPEdge
from repeater.mcp.models import HTTP_RPC_DEADLINE
from repeater.mcp.store import StoreError
from repeater.mcp.traffic import RequestActivity
from tests.test_mcp_activity import RESOURCE, mutation_request, raw_http
from tests.test_mcp_controls import controls as controls
from tests.test_mcp_http_boundary import edge_with
from tests.test_mcp_traffic_boundary import edge_request, rows

HEALTHY = {"available": True, "unconfirmed_requests": 0, "basis": "current-listener"}


async def read_settings(controls, access="read_only"):
    async with raw_http(controls, access) as http:
        return await http.post(
            RESOURCE,
            json=mutation_request("get_repeater_settings", {}),
            headers={"mcp-name": "get_repeater_settings"},
        )


async def drained(*lanes):
    async def idle():
        while any(lane.active_count or lane.pending_count for lane in lanes):
            await asyncio.sleep(0.005)

    await asyncio.wait_for(idle(), 5)


def shorten_request_timeout(controls, seconds=1):
    settings = replace(
        controls.app.settings,
        limits=replace(controls.app.settings.limits, request_timeout_seconds=seconds),
    )
    controls.app.settings = controls.app.app.settings = controls.runtime.settings = settings


# 1. A valid token is never answered with 401 because a lane or storage was busy.


@pytest.mark.asyncio
@pytest.mark.parametrize("noise", [0, 96])
async def test_valid_tokens_survive_full_rpc_concurrency_and_wrong_host_flood(controls, noise):
    limits = controls.app.settings.limits
    admitted = limits.max_concurrent_calls + limits.max_pending_calls

    async def wrong_host():
        start, receives = await edge_request(
            controls, changes={"headers": [(b"host", b"PRIVATE_HOST")]}
        )
        assert receives == []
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
    # Not one 401 invalid_token (nor any other failure) for a valid token.
    assert [response.status_code for response in responses] == [200] * admitted
    assert all(response.json()["result"].get("isError") is not True for response in responses)
    if not noise:
        # Without noise, the history queue covers every admitted request too.
        assert all(
            response.headers["x-openhop-mcp-activity-recorded"] == "true" for response in responses
        )
        entries = rows(controls)
        assert len(entries) == admitted
        assert all(
            entry["tool"] == "get_repeater_settings"
            and entry["status"] == "completed"
            and entry["actor_verified"]
            for entry in entries
        )
        assert controls.app.activity_health() == HEALTHY
    await drained(controls.app.auth_lane, controls.app.activity_lane)


@pytest.mark.asyncio
async def test_exhausted_auth_lane_is_a_retryable_503_never_invalid_token(controls):
    lane = controls.app.auth_lane
    running, release = threading.Semaphore(0), threading.Event()

    def occupy(cancel, deadline):
        running.release()
        release.wait(4)

    tasks = [
        asyncio.create_task(lane.run(occupy)) for _ in range(lane.max_workers + lane.max_pending)
    ]
    try:
        for _ in range(lane.max_workers):
            assert await asyncio.to_thread(running.acquire, True, 3)
        async with raw_http(controls, "read_only") as http:
            responses = [
                await http.post(
                    RESOURCE,
                    json=mutation_request("get_repeater_settings", {}),
                    headers={"mcp-name": "get_repeater_settings"},
                ),
                await http.get(RESOURCE),
            ]
        for response in responses:
            assert response.status_code == 503
            assert response.json() == {"error": "temporarily_unavailable"}
            assert "www-authenticate" not in response.headers
            assert response.headers["cache-control"] == "no-store"
    finally:
        release.set()
        await asyncio.gather(*tasks, return_exceptions=True)
    await drained(lane)
    assert (await read_settings(controls)).status_code == 200
    completed, unavailable_get, unavailable_post = rows(controls)
    assert completed["status"] == "completed" and completed["actor_verified"] is True
    for entry in (unavailable_get, unavailable_post):
        assert entry["status"] == "failed" and entry["error_code"] == "temporarily_unavailable"
        assert entry["actor_verified"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "code,status",
    [
        ("temporarily_unavailable", 503),
        ("state_invalid", 503),
        ("store_locked", 503),
        ("store_closed", 503),
        ("credential_unavailable", 401),
        ("invalid_request", 401),
    ],
)
async def test_only_a_token_decision_is_401_and_a_storage_fault_is_503(
    controls, monkeypatch, code, status
):
    token = controls.tokens["read_only"]["token"]

    def faulty(*args):
        raise StoreError(code)

    monkeypatch.setattr(controls.store, "_verify", faulty)
    # The store keeps its simple None for callers which only need a denial.
    assert controls.store.verify(token, RESOURCE) is None
    if status == 503:
        with pytest.raises(StoreError, match=code):
            controls.store.verify(token, RESOURCE, strict=True)
    else:
        assert controls.store.verify(token, RESOURCE, strict=True) is None
    async with raw_http(controls, "read_only") as http:
        responses = [
            await http.post(
                RESOURCE,
                json=mutation_request("get_repeater_settings", {}),
                headers={"mcp-name": "get_repeater_settings"},
            ),
            await http.get(RESOURCE),
        ]
    for response in responses:
        assert response.status_code == status
        if status == 503:
            assert response.json() == {"error": "temporarily_unavailable"}
            assert "www-authenticate" not in response.headers
        else:
            assert response.headers["www-authenticate"] == controls.app.challenge
    assert token not in json.dumps(rows(controls))


@pytest.mark.asyncio
async def test_real_token_database_lock_is_503_and_denials_remain_401(controls):
    locked = sqlite3.connect(
        controls.store.directory / controls.store.DB_NAME, isolation_level=None
    )
    locked.execute("BEGIN EXCLUSIVE")
    try:
        response = await read_settings(controls)
    finally:
        locked.rollback()
        locked.close()
    assert response.status_code == 503
    assert response.json() == {"error": "temporarily_unavailable"}
    assert (await read_settings(controls)).status_code == 200
    async with raw_http(controls) as http:
        http.headers["Authorization"] = "Bearer ohmcp_agent_SYNTHETIC_UNKNOWN"
        unknown = await http.post(RESOURCE, json=mutation_request("get_repeater_settings", {}))
    assert controls.store.revoke(controls.tokens["read_only"]["token_info"]["id"])
    revoked = await read_settings(controls)
    for response in (unknown, revoked):
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == controls.app.challenge


def test_service_isolates_history_from_auth_and_queues_auth_to_rpc_capacity(tmp_path):
    from types import SimpleNamespace

    from repeater.mcp.config import parse_settings
    from repeater.mcp.service import MCPService

    config = {
        "http": {"enabled": False},
        "storage": {"storage_dir": str(tmp_path)},
        "mcp": {
            "enabled": True,
            "public_url": "http://127.0.0.1:48124/mcp",
            "port": 48124,
            "limits": {"max_concurrent_calls": 3, "max_pending_calls": 5},
        },
    }

    async def lanes():
        service = MCPService(
            SimpleNamespace(config=config, _stop_requested=False), parse_settings(config)
        )
        try:
            auth, activity = service.auth_lane, service.activity_lane
            assert auth is not activity
            assert (auth.max_workers, auth.max_pending) == (4, 8)
            assert (activity.max_workers, activity.max_pending) == (4, 16)
            service.stop_admission()
            with pytest.raises(Exception, match="unavailable"):
                await activity.run(lambda cancel, deadline: None)
        finally:
            await service.auth_lane.close()
            await service.activity_lane.close()
        assert not any(
            thread.name.startswith(("mcp-auth", "mcp-activity")) for thread in threading.enumerate()
        )

    asyncio.run(lanes())


# 2. A request which used its whole deadline is recorded as request_timeout.


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "stage,access,name,arguments,expected",
    [
        ("tool", "read_only", "get_repeater_settings", {}, "failed"),
        ("tool", "read_write", "set_repeater_mode", {"mode": "monitor"}, "unknown"),
        ("auth", "read_only", "get_repeater_settings", {}, "failed"),
    ],
)
async def test_http_timeout_finalizes_as_request_timeout_and_recording_stays_healthy(
    controls, monkeypatch, stage, access, name, arguments, expected
):
    shorten_request_timeout(controls)
    before = controls.path.read_bytes()

    async def hang(*args, **kwargs):
        await asyncio.sleep(30)

    if stage == "tool":
        monkeypatch.setattr(controls.runtime, "call", hang)
    else:
        monkeypatch.setattr(controls.app, "authenticate", hang)
    began = time.monotonic()
    async with raw_http(controls, access) as http:
        response = await http.post(
            RESOURCE, json=mutation_request(name, arguments), headers={"mcp-name": name}
        )
    assert time.monotonic() - began < 2.5
    assert response.status_code == 503 and response.json() == {"error": "request_timeout"}
    assert response.headers["x-openhop-mcp-activity-recorded"] == "true"
    (entry,) = rows(controls)
    assert entry["tool"] == name and entry["error_code"] == "request_timeout"
    # An interrupted control may have been applied; its effect is not claimed.
    assert entry["status"] == expected == ("unknown" if name in WRITE_TOOLS else "failed")
    assert all(entry[key] is None for key in ("saved", "applied", "scheduled"))
    assert entry["actor_verified"] is (stage == "tool")
    assert controls.app.activity_health() == HEALTHY
    assert controls.path.read_bytes() == before and not controls.reloads
    await drained(controls.app.auth_lane, controls.app.activity_lane)


@pytest.mark.asyncio
async def test_grace_is_only_for_the_final_record_and_is_bounded(controls, monkeypatch):
    request = RequestActivity.for_method("POST")
    await controls.app.start_request_activity(request)
    assert request.identifier is not None
    expired = HTTP_RPC_DEADLINE.set(time.monotonic() - 1)
    try:
        # Classification and tool history never run past the owner's deadline.
        assert await controls.app._traffic_work(lambda cancel, deadline: True) is None
        assert (
            await controls.app._finish_activity(request.identifier, request.timeout_outcome())
            is False
        )
        request.result = request.timeout_outcome()
        assert await controls.app.complete_request_activity(request, 503) is True
        (entry,) = rows(controls)
        assert entry["status"] == "failed" and entry["error_code"] == "request_timeout"

        slow = RequestActivity.for_method("POST")
        HTTP_RPC_DEADLINE.set(time.monotonic() + 5)
        await controls.app.start_request_activity(slow)
        HTTP_RPC_DEADLINE.set(time.monotonic() - 1)
        entered, release = threading.Event(), threading.Event()
        original = ActivityStore.finish

        def blocked(self, *args, **kwargs):
            entered.set()
            assert release.wait(4)
            return original(self, *args, **kwargs)

        monkeypatch.setattr(ActivityStore, "finish", blocked)
        began = time.monotonic()
        try:
            assert await controls.app.complete_request_activity(slow, 503) is False
            assert entered.is_set() and 0.4 < time.monotonic() - began < 1.5
        finally:
            release.set()
            await drained(controls.app.activity_lane)
        controls.app.report_request_activity(slow)
        assert controls.app.activity_health()["unconfirmed_requests"] == 1
    finally:
        HTTP_RPC_DEADLINE.reset(expired)


@pytest.mark.asyncio
async def test_completion_interrupted_before_any_response_can_record_the_fallback(
    controls, monkeypatch
):
    request = RequestActivity.for_method("POST")
    await controls.app.start_request_activity(request)
    entered, release = threading.Event(), threading.Event()
    original, calls = ActivityStore.finish, []

    def first_blocked(self, *args, **kwargs):
        calls.append(args[1]["error_code"])
        if len(calls) == 1:
            entered.set()
            assert release.wait(4)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(ActivityStore, "finish", first_blocked)
    pending = asyncio.create_task(controls.app.complete_request_activity(request, 200))
    try:
        assert await asyncio.to_thread(entered.wait, 3)
        pending.cancel()
        with pytest.raises(asyncio.CancelledError):
            await pending
        assert request.finalized is False and request.recorded is False
    finally:
        release.set()
    request.result = request.timeout_outcome()
    assert await controls.app.complete_request_activity(request, 503) is True
    assert request.finalized is True
    (entry,) = rows(controls)
    assert entry["status"] == "failed" and entry["error_code"] == "request_timeout"
    assert calls[-1] == "request_timeout"


# 3. One response per request: nothing is sent after a response has started.


async def drive(edge, send, *, body=b"{}"):
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "scheme": "http",
        "query_string": b"",
        "client": ("127.0.0.1", 1234),
        "headers": [(b"host", b"public.example")],
    }

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    await edge(scope, receive, send)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["error", "timeout"])
async def test_failure_after_response_start_never_emits_a_second_start(failure):
    async def inner(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    edge = edge_with(inner, limits={"request_timeout_seconds": 1})
    messages = []

    async def send(message):
        if message["type"] == "http.response.body":
            if failure == "error":
                raise RuntimeError("PRIVATE_TRANSPORT_FAILURE")
            await asyncio.sleep(30)
        messages.append(message)

    await drive(edge, send)
    assert [message["type"] for message in messages] == ["http.response.start"]
    assert messages[0]["status"] == 200
    assert edge.rpc_active == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure,error", [("error", "temporarily_unavailable"), ("timeout", "request_timeout")]
)
async def test_failure_before_response_start_still_gets_one_safe_503(failure, error):
    async def inner(scope, receive, send):
        if failure == "error":
            raise RuntimeError("PRIVATE_SDK_FAILURE")
        await asyncio.sleep(30)

    edge = edge_with(inner, limits={"request_timeout_seconds": 1})
    messages = []

    async def send(message):
        messages.append(message)

    await drive(edge, send)
    assert [message["type"] for message in messages] == [
        "http.response.start",
        "http.response.body",
    ]
    assert messages[0]["status"] == 503
    assert json.loads(messages[1]["body"]) == {"error": error}
    assert b"PRIVATE" not in messages[1]["body"]
    assert edge.rpc_active == 0


@pytest.mark.asyncio
async def test_response_start_interrupted_inside_the_owner_is_not_treated_as_sent():
    """The start only counts once the owner's send returned: the fallback is the response."""

    async def inner(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    edge = edge_with(inner, limits={"request_timeout_seconds": 1})
    messages, stalled = [], []

    async def send(message):
        if message["type"] == "http.response.start" and not stalled:
            stalled.append(True)
            await asyncio.sleep(30)  # e.g. the final history record in the outer owner
        messages.append(message)

    await drive(edge, send)
    assert [message["type"] for message in messages] == [
        "http.response.start",
        "http.response.body",
    ]
    assert messages[0]["status"] == 503
    assert json.loads(messages[1]["body"]) == {"error": "request_timeout"}


# 4. Browser preflights may name the two request headers which SDK 2.3.0 sends.

ORIGIN = "https://browser.example"


def test_cors_allows_exactly_the_request_headers_of_the_pinned_sdk_client():
    assert HTTPEdge.CORS_HEADERS == (
        "Authorization",
        "Content-Type",
        "MCP-Protocol-Version",
        "Mcp-Method",
        "Mcp-Name",
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "requested,status",
    [
        ("authorization, content-type, mcp-protocol-version, mcp-method, mcp-name", 204),
        ("Mcp-Method, Mcp-Name", 204),
        ("mcp-method", 204),
        ("mcp-name, mcp-name", 403),
        ("mcp-method, mcp-session-id", 403),
        ("mcp-method, x-api-key", 403),
    ],
)
async def test_preflight_accepts_mcp_method_and_name_headers_only_from_allowed_origin(
    requested, status
):
    calls = []

    async def inner(*args):
        calls.append("dispatch")

    edge = edge_with(inner, allowed_origins=[ORIGIN])

    async def preflight(origin):
        messages = []

        async def send(message):
            messages.append(message)

        scope = {
            "type": "http",
            "method": "OPTIONS",
            "path": "/mcp",
            "scheme": "https",
            "query_string": b"",
            "client": ("127.0.0.1", 1234),
            "headers": [
                (b"host", b"public.example"),
                (b"origin", origin.encode()),
                (b"access-control-request-method", b"POST"),
                (b"access-control-request-headers", requested.encode()),
            ],
        }

        async def receive():
            raise AssertionError("a preflight has no body to read")

        await edge(scope, receive, send)
        return messages[0]

    start = await preflight(ORIGIN)
    assert start["status"] == status
    headers = dict(start["headers"])
    assert headers[b"access-control-allow-origin"] == ORIGIN.encode()
    allowed = headers[b"access-control-allow-headers"].decode().split(", ")
    assert allowed == list(HTTPEdge.CORS_HEADERS)
    assert b"access-control-allow-credentials" not in headers
    rejected = await preflight("https://other.example")
    assert rejected["status"] == 403
    assert b"access-control-allow-headers" not in dict(rejected["headers"])
    assert not calls


@pytest.mark.asyncio
async def test_browser_request_with_mcp_headers_reaches_the_sdk_with_cors(controls):
    origin = controls.app.settings.origin
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("get_repeater_settings", {}),
            headers={"origin": origin, "mcp-name": "get_repeater_settings"},
        )
    assert response.status_code == 200 and response.json()["result"].get("isError") is not True
    assert response.headers["access-control-allow-origin"] == origin
    assert "Mcp-Method" in response.headers["access-control-allow-headers"]
    assert "Mcp-Name" in response.headers["access-control-allow-headers"]


# 8. Discovery fits a small response limit by following the MCP cursor.


async def list_page(http, cursor=None):
    request = mutation_request()
    request["method"] = "tools/list"
    request["params"] = {"_meta": request["params"]["_meta"]}
    if cursor is not None:
        request["params"]["cursor"] = cursor
    return await http.post(
        RESOURCE, json=request, headers={"mcp-method": "tools/list", "mcp-name": ""}
    )


async def discover(controls, access):
    names, sizes, cursor = [], [], None
    async with raw_http(controls, access) as http:
        while True:
            response = await list_page(http, cursor)
            assert response.status_code == 200, response.text
            assert len(response.content) <= controls.app.settings.limits.max_response_bytes
            result = response.json()["result"]
            assert result["tools"]
            names.extend(tool["name"] for tool in result["tools"])
            sizes.append(len(response.content))
            cursor = result.get("nextCursor")
            if cursor is None:
                return names, sizes


def limit_response_bytes(controls, size):
    settings = replace(
        controls.app.settings,
        limits=replace(controls.app.settings.limits, max_response_bytes=size),
    )
    controls.app.settings = controls.app.app.settings = controls.runtime.settings = settings


@pytest.mark.asyncio
@pytest.mark.parametrize("access", ["read_only", "read_write"])
async def test_default_limit_keeps_discovery_on_one_uncursored_page(controls, access):
    names, sizes = await discover(controls, access)
    assert len(sizes) == 1 and len(names) == len(set(names))
    # The measured reason for paging: one page is larger than a 16 KiB limit.
    assert sizes[0] > (32768 if access == "read_write" else 16384)
    assert bool(set(names) & WRITE_TOOLS) is (access == "read_write")
    async with controls.client(access) as session:
        listed = await session.list_tools()
    assert [tool.name for tool in listed.tools] == names and listed.next_cursor is None


@pytest.mark.asyncio
@pytest.mark.parametrize("access", ["read_only", "read_write"])
@pytest.mark.parametrize("size", [12288, 16384, 32768])
async def test_small_response_limit_pages_discovery_instead_of_503(controls, access, size):
    complete, (unpaged,) = await discover(controls, access)
    limit_response_bytes(controls, size)
    names, sizes = await discover(controls, access)
    assert (len(sizes) > 1) is (unpaged > size)
    assert len(sizes) > 1 or (access, size) == ("read_only", 32768)
    # Same definitions, same order, none repeated and none lost between pages.
    assert names == complete
    assert bool(set(names) & WRITE_TOOLS) is (access == "read_write")
    entries = rows(controls)
    assert len(entries) == len(sizes) + 1
    assert all(
        entry["tool"] == "mcp.tools_list" and entry["status"] == "completed" for entry in entries
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("cursor", ["0", "17", "9999", "-1", "1.0", " 1", "x", "", "١"])
async def test_invalid_discovery_cursor_is_a_protocol_error_not_a_page(controls, cursor):
    limit_response_bytes(controls, 16384)
    async with raw_http(controls, "read_write") as http:
        response = await list_page(http, cursor)
    body = response.json()
    assert "result" not in body and body["error"]["code"] == -32602
    assert body["error"]["message"] == "Invalid cursor"


@pytest.mark.asyncio
async def test_limit_below_one_definition_still_fails_closed(controls):
    limit_response_bytes(controls, 4096)
    async with raw_http(controls, "read_write") as http:
        cursor = None
        statuses = []
        for _ in range(32):
            response = await list_page(http, cursor)
            statuses.append(response.status_code)
            if response.status_code != 200:
                break
            assert len(response.content) <= 4096
            cursor = response.json()["result"].get("nextCursor")
            if cursor is None:
                break
    # Small definitions still page; the cap is never exceeded for a large one.
    assert statuses[-1] == 503 and response.json() == {"error": "response_too_large"}
