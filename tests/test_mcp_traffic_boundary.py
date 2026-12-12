"""Real outer-edge traffic observation; synthetic state, no hardware or sockets."""

import asyncio
import json
import threading
import time
from urllib.parse import urlsplit

import pytest

from repeater.mcp.activity import ActivityStore
from tests.test_mcp_controls import controls as controls
from tests.test_mcp_activity import RESOURCE, raw_http, mutation_request


def rows(controls):
    return ActivityStore.existing_page(controls.store.directory / "activity", limit=50)["entries"]


async def edge_request(controls, *, changes=None, extra_headers=(), body=b"PRIVATE_BODY_MARKER"):
    endpoint = urlsplit(RESOURCE)
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "scheme": "http",
        "method": "POST",
        "path": endpoint.path,
        "raw_path": endpoint.path.encode(),
        "query_string": b"",
        "server": (endpoint.hostname, endpoint.port),
        "client": ("192.168.1.5", 1234),
        "headers": [
            (b"host", endpoint.netloc.encode()),
            (b"content-type", b"application/json"),
            (b"authorization", b"Bearer PRIVATE_CREDENTIAL_MARKER"),
            *extra_headers,
        ],
    }
    scope.update(changes or {})
    receives, output = [], []

    async def receive():
        receives.append(True)
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        output.append(message)

    await controls.app.app(scope, receive, send)
    starts = [message for message in output if message["type"] == "http.response.start"]
    assert len(starts) == 1
    return starts[0], receives


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case,status,reason",
    [
        ("duplicate", 400, "invalid_request"),
        ("host", 421, "invalid_host"),
        ("peer", 403, "lan_peer_required"),
        ("path", 404, "not_found"),
        ("origin", 403, "invalid_origin"),
        ("framing", 400, "invalid_request"),
        ("size", 413, "request_too_large"),
        ("stopping", 503, "temporarily_unavailable"),
        ("overload", 503, "temporarily_unavailable"),
    ],
)
async def test_early_denials_are_individual_unverified_rows_without_body_or_token_reads(
    controls, monkeypatch, case, status, reason
):
    def forbidden_verification(*args):
        pytest.fail("an early denied request must not inspect token authority")

    monkeypatch.setattr(controls.app, "verify_access", forbidden_verification)
    changes, extra = {}, []
    if case == "duplicate":
        extra = [(b"host", b"PRIVATE_DUPLICATE_HOST")]
    elif case == "host":
        changes["headers"] = [(b"host", b"PRIVATE_HOST")]
    elif case == "peer":
        changes["client"] = ("203.0.113.10", 1234)
    elif case == "path":
        changes["path"] = "/PRIVATE_PATH"
    elif case == "origin":
        extra = [(b"origin", b"http://PRIVATE_ORIGIN.invalid")]
    elif case == "framing":
        extra = [(b"content-length", b"-1")]
    elif case == "size":
        extra = [
            (b"content-length", str(controls.app.settings.limits.max_request_bytes + 1).encode())
        ]
    elif case == "stopping":
        controls.daemon._stop_requested = True
    elif case == "overload":
        limits = controls.app.settings.limits
        controls.app.app.rpc_active = limits.max_concurrent_calls + limits.max_pending_calls
    try:
        start, receives = await edge_request(controls, changes=changes, extra_headers=extra)
    finally:
        controls.daemon._stop_requested = False
        controls.app.app.rpc_active = 0
    assert start["status"] == status and receives == []
    assert dict(start["headers"])[b"x-openhop-mcp-activity-recorded"] == b"true"
    (entry,) = rows(controls)
    assert entry["kind"] == "transport" and entry["tool"] == "http.post"
    assert entry["actor_verified"] is False and entry["actor_name"] == "Unverified client"
    assert entry["error_code"] == reason
    assert entry["status"] == ("rejected" if status < 500 else "failed")
    assert all(entry[key] is None for key in ("saved", "applied", "scheduled"))
    contents = b"".join(
        path.read_bytes()
        for path in (controls.store.directory / "activity").iterdir()
        if path.is_file()
    )
    assert b"PRIVATE_" not in contents


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method,operation,expected",
    [
        ("initialize", "mcp.initialize", "completed"),
        ("ping", "mcp.ping", "completed"),
        ("notifications/initialized", "mcp.initialized", "accepted"),
    ],
)
async def test_legacy_initialize_ping_and_notification_are_observed(
    controls, method, operation, expected
):
    request = {"jsonrpc": "2.0", "method": method, "params": {}}
    if method != "notifications/initialized":
        request["id"] = 20
    if method == "initialize":
        request["params"] = {
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": {"name": "PRIVATE_CLIENT_INFO", "version": "1"},
        }
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE,
            json=request,
            headers={"mcp-method": method, "mcp-name": "", "MCP-Protocol-Version": "2025-11-25"},
        )
    assert response.status_code == (202 if expected == "accepted" else 200)
    (entry,) = rows(controls)
    assert entry["tool"] == operation and entry["status"] == expected
    assert entry["actor_verified"] is True
    assert "PRIVATE_CLIENT_INFO" not in json.dumps(entry)


@pytest.mark.asyncio
async def test_modern_notification_is_only_acknowledged_not_claimed_completed(controls):
    request = mutation_request()
    request.pop("id")
    request["method"] = "notifications/cancelled"
    request["params"].update({"requestId": "PRIVATE_REQUEST_ID", "reason": "PRIVATE_REASON"})
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE, json=request, headers={"mcp-method": request["method"], "mcp-name": ""}
        )
    assert response.status_code == 202
    (entry,) = rows(controls)
    assert entry["tool"] == "mcp.cancelled" and entry["status"] == "accepted"
    assert all(entry[key] is None for key in ("saved", "applied", "scheduled"))
    assert "PRIVATE_" not in json.dumps(entry)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method,name,operation",
    [
        ("PRIVATE_METHOD_MARKER", None, "mcp.unknown_method"),
        ("tools/call", "PRIVATE_TOOL_MARKER", "mcp.unknown_tool"),
    ],
)
async def test_unknown_input_names_are_fixed_labels_not_persisted(
    controls, method, name, operation
):
    request = mutation_request(
        name or "PRIVATE_TOOL_MARKER", {"private_filter": "PRIVATE_ARGUMENT_MARKER"}
    )
    request["method"] = method
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE, json=request, headers={"mcp-method": method, "mcp-name": name or ""}
        )
    assert response.status_code >= 400 or response.json()["result"]["isError"] is True
    (entry,) = rows(controls)
    assert entry["tool"] == operation and entry["kind"] == "protocol"
    assert entry["status"] in {"rejected", "failed"}
    assert "PRIVATE_" not in json.dumps(entry)


@pytest.mark.asyncio
async def test_authenticated_nonpost_preserves_agent_attribution(controls):
    async with raw_http(controls, "read_only") as http:
        response = await http.get(RESOURCE)
    assert response.status_code == 405
    (entry,) = rows(controls)
    assert entry["tool"] == "http.get" and entry["status"] == "rejected"
    assert entry["actor_id"] == controls.tokens["read_only"]["token_info"]["id"]
    assert entry["actor_verified"] is True


@pytest.mark.asyncio
async def test_concurrent_agents_share_neither_identity_nor_domain_outcomes(controls, monkeypatch):
    original, together, arrived = controls.app.begin_activity, asyncio.Event(), []

    async def synchronized(*args):
        arrived.append(True)
        if len(arrived) == 2:
            together.set()
        await asyncio.wait_for(together.wait(), 3)
        return await original(*args)

    monkeypatch.setattr(controls.app, "begin_activity", synchronized)

    async def request(access, name, arguments):
        async with raw_http(controls, access) as http:
            return await http.post(
                RESOURCE, json=mutation_request(name, arguments), headers={"mcp-name": name}
            )

    responses = await asyncio.gather(
        request("read_only", "get_repeater_settings", {}),
        request("read_write", "set_repeater_mode", {"mode": "monitor"}),
    )
    assert all(
        response.status_code == 200 and response.json()["result"].get("isError") is not True
        for response in responses
    )
    entries = rows(controls)
    assert len(entries) == 2 and len({entry["id"] for entry in entries}) == 2
    by_tool = {entry["tool"]: entry for entry in entries}
    assert (
        by_tool["get_repeater_settings"]["actor_id"]
        == controls.tokens["read_only"]["token_info"]["id"]
    )
    assert by_tool["get_repeater_settings"]["status"] == "completed"
    assert (
        by_tool["set_repeater_mode"]["actor_id"]
        == controls.tokens["read_write"]["token_info"]["id"]
    )
    assert by_tool["set_repeater_mode"]["status"] == "applied"


@pytest.mark.asyncio
async def test_missing_same_row_refinement_denies_control_handoff(controls, monkeypatch):
    original = ActivityStore.refine

    def lost_row(self, identifier, actor, tool, targets, summary):
        return (
            False
            if tool == "set_repeater_mode"
            else original(self, identifier, actor, tool, targets, summary)
        )

    monkeypatch.setattr(ActivityStore, "refine", lost_row)
    before = controls.path.read_bytes()
    async with raw_http(controls) as http:
        response = await http.post(RESOURCE, json=mutation_request())
    assert response.json()["result"]["isError"] is True
    assert response.json()["result"]["content"][0]["text"] == "activity_unavailable"
    assert response.headers["x-openhop-mcp-activity-recorded"] == "false"
    assert controls.path.read_bytes() == before and not controls.reloads


@pytest.mark.asyncio
async def test_full_worker_admission_is_bounded_and_reports_unconfirmed_history(controls):
    lane, auth = controls.app.activity_lane, controls.app.auth_lane
    assert lane is not auth
    entered, release = threading.Event(), threading.Event()

    def occupy(cancel, deadline):
        entered.set()
        assert release.wait(4)

    tasks = [
        asyncio.create_task(lane.run(occupy)) for _ in range(lane.max_workers + lane.max_pending)
    ]
    try:
        await asyncio.to_thread(entered.wait, 3)
        began = time.monotonic()
        start, receives = await edge_request(controls, changes={"path": "/PRIVATE_PATH"})
        assert time.monotonic() - began < 1
        assert start["status"] == 404 and receives == []
        assert dict(start["headers"])[b"x-openhop-mcp-activity-recorded"] == b"false"
        assert lane.active_count == lane.max_workers and lane.pending_count == lane.max_pending
        # A full history queue never spends a token decision's capacity.
        assert auth.active_count == 0 and auth.pending_count == 0
        assert controls.app.activity_health()["unconfirmed_requests"] == 1
    finally:
        release.set()
        await asyncio.gather(*tasks, return_exceptions=True)
