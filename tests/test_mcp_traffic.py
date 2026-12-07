"""Every real native MCP request is visible without retaining private payloads."""

import json

import pytest
import yaml

from tests.test_mcp_admin_endpoints import admin_http as admin_http
from tests.test_mcp_controls import controls as controls, public_result
from tests.test_mcp_activity import RESOURCE, raw_http, mutation_request


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method,operation,http_status,outcome",
    [("tools/list", "mcp.tools_list", 200, "completed"), ("ping", "mcp.ping", 404, "rejected")],
)
async def test_protocol_requests_are_recorded_once_with_verified_agent(
    controls, method, operation, http_status, outcome
):
    request = mutation_request()
    request["method"] = method
    request["params"].pop("name")
    request["params"].pop("arguments")
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE, json=request, headers={"mcp-method": method, "mcp-name": ""}
        )
    assert response.status_code == http_status
    if http_status == 200:
        assert "result" in response.json()
    from repeater.mcp.activity import ActivityStore

    entries = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert len(entries) == 1, "each real protocol request needs exactly one history entry"
    entry = entries[0]
    assert entry["tool"] == operation and entry["kind"] == "protocol"
    assert entry["status"] == outcome and entry["actor_verified"] is True
    assert entry["actor_id"] == controls.tokens["read_only"]["token_info"]["id"]
    assert all(entry[field] is None for field in ("saved", "applied", "scheduled"))


@pytest.mark.asyncio
async def test_basic_read_is_recorded_through_sdk_storage_and_owner_http(controls, admin_http):
    # These fixtures share config.yaml; restore the actual native configuration
    # before invoking the producer, and point owner reads at the same storage.
    controls.path.write_text(yaml.safe_dump(controls.config))
    admin_http.config["storage"] = {"storage_dir": str(controls.store.directory.parent)}
    original = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        response = public_result(await session.call_tool("get_repeater_settings"))
        assert response["data"]["repeater"]["mode"] == "no_tx"
    status, headers, page = admin_http.request("activity", query="?limit=20")
    assert status == 200 and page["success"] is True
    assert headers["Cache-Control"] == "no-store"
    reads = [entry for entry in page["data"]["entries"] if entry["tool"] == "get_repeater_settings"]
    assert len(reads) == 1, "an ordinary MCP read must appear in owner activity history"
    entry = reads[0]
    assert entry["kind"] == "read" and entry["actor_verified"] is True
    assert entry["actor_id"] == controls.tokens["read_only"]["token_info"]["id"]
    assert entry["actor_name"] == "read_only"
    assert entry["status"] == "completed" and entry["error_code"] is None
    assert all(entry[field] is None for field in ("saved", "applied", "scheduled"))
    assert entry["restart_required"] is False
    assert controls.path.read_bytes() == original
    assert not controls.reloads and not controls.adverts and not controls.retunes
    serialized = json.dumps(page)
    assert "synthetic-only-secret" not in serialized
    for issued in controls.tokens.values():
        assert issued["token"] not in serialized


@pytest.mark.asyncio
async def test_rejected_read_has_no_configuration_effect_claims(controls):
    from repeater.mcp.activity import ActivityStore

    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("get_repeater_settings", {"unexpected": "PRIVATE_FILTER"}),
            headers={"mcp-name": "get_repeater_settings"},
        )
    assert response.status_code == 200 and response.json()["result"]["isError"] is True
    (entry,) = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert entry["kind"] == "read" and entry["status"] == "rejected"
    assert entry["error_code"] == "invalid_arguments"
    assert all(entry[key] is None for key in ("saved", "applied", "scheduled"))
    assert "PRIVATE_FILTER" not in json.dumps(entry)


@pytest.mark.asyncio
async def test_sdk_session_records_client_requests_without_internal_dispatch_duplicates(
    controls, monkeypatch
):
    from repeater.mcp.activity import ActivityStore

    received = []
    original = controls.app.app

    async def observed(scope, receive, send):
        body = bytearray()

        async def counted():
            message = await receive()
            if message["type"] == "http.request":
                body.extend(message.get("body", b""))
                if not message.get("more_body", False):
                    value = json.loads(body)
                    received.append((value["method"], value.get("params", {}).get("name")))
            return message

        await original(scope, counted, send)

    monkeypatch.setattr(controls.app, "app", observed)
    async with controls.client("read_only") as session:
        public_result(await session.call_tool("get_repeater_settings"))
    assert received == [
        ("server/discover", None),
        ("tools/call", "get_repeater_settings"),
        ("tools/list", None),
    ]
    entries = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert [entry["tool"] for entry in entries] == [
        "mcp.tools_list",
        "get_repeater_settings",
        "mcp.discover",
    ]
    assert all(entry["status"] == "completed" and entry["actor_verified"] for entry in entries)


@pytest.mark.asyncio
async def test_storage_failure_keeps_read_usable_but_owner_history_reports_gap(
    controls, admin_http, monkeypatch
):
    from types import SimpleNamespace
    from repeater.mcp.activity import ActivityStore
    from repeater.mcp.store import StoreError

    controls.path.write_text(yaml.safe_dump(controls.config))
    admin_http.config["storage"] = {"storage_dir": str(controls.store.directory.parent)}
    admin_http.daemon.mcp_service.service = SimpleNamespace(
        application=controls.app, store=controls.store
    )

    def fail_begin(self, *args):
        raise StoreError("temporarily_unavailable")

    monkeypatch.setattr(ActivityStore, "begin", fail_begin)
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("get_repeater_settings", {}),
            headers={"mcp-name": "get_repeater_settings"},
        )
    assert response.status_code == 200 and response.json()["result"].get("isError") is not True
    assert response.headers["x-openhop-mcp-activity-recorded"] == "false"
    status, _, response = admin_http.request("activity")
    assert status == 200 and response["data"]["entries"] == []
    assert response["data"]["recording"] == {
        "available": False,
        "unconfirmed_requests": 1,
        "basis": "current-listener",
    }


@pytest.mark.asyncio
async def test_sdk_error_result_is_not_a_completed_read(controls, monkeypatch):
    from repeater.mcp.activity import ActivityStore
    from repeater.mcp.workers import WorkerError

    async def unavailable(*args, **kwargs):
        raise WorkerError("unavailable")

    monkeypatch.setattr(controls.runtime, "call", unavailable)
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("get_repeater_settings", {}),
            headers={"mcp-name": "get_repeater_settings"},
        )
    assert response.status_code == 200 and response.json()["result"]["isError"] is True
    (entry,) = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert entry["status"] == "failed" and entry["error_code"] == "unavailable"
    assert all(entry[key] is None for key in ("saved", "applied", "scheduled"))


@pytest.mark.asyncio
async def test_closed_request_refuses_late_sdk_refinement_and_completion(controls, monkeypatch):
    from repeater.mcp.activity import ActivityStore
    from repeater.mcp.traffic import REQUEST_ACTIVITY, outcome
    from repeater.mcp.store import StoreError

    captured = []
    original = controls.app.start_request_activity

    async def capture(request):
        captured.append(request)
        await original(request)

    monkeypatch.setattr(controls.app, "start_request_activity", capture)
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("get_repeater_settings", {}),
            headers={"mcp-name": "get_repeater_settings"},
        )
    assert response.status_code == 200
    (request,) = captured
    assert request.closed
    before = ActivityStore.existing_page(controls.store.directory / "activity")
    token = REQUEST_ACTIVITY.set(request)
    try:
        assert (
            await controls.app.finish_activity(request.identifier, outcome("failed", "unavailable"))
            is False
        )
        with pytest.raises(StoreError, match="temporarily_unavailable"):
            await controls.app.begin_activity(
                controls.tokens["read_write"]["token"], "set_repeater_mode", {"mode": "monitor"}
            )
    finally:
        REQUEST_ACTIVITY.reset(token)
    assert ActivityStore.existing_page(controls.store.directory / "activity") == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "access,name,arguments,denied",
    [
        ("read_only", "get_repeater_settings", {}, False),
        ("read_write", "set_repeater_mode", {"mode": "monitor"}, True),
    ],
)
async def test_uncertain_outer_begin_never_creates_another_row_or_confirms_recording(
    controls, monkeypatch, access, name, arguments, denied
):
    import time
    from repeater.mcp.activity import ActivityStore

    original, inserted = ActivityStore.begin, []
    controls.app.activity_lane.timeout = 0.3

    def delayed_receipt(self, *args):
        identifier = original(self, *args)
        inserted.append(identifier)
        if len(inserted) == 1:
            time.sleep(0.42)  # real commit is durable; only its receipt is late
        return identifier

    monkeypatch.setattr(ActivityStore, "begin", delayed_receipt)
    before = controls.path.read_bytes()
    async with raw_http(controls, access) as http:
        response = await http.post(
            RESOURCE, json=mutation_request(name, arguments), headers={"mcp-name": name}
        )
    assert response.status_code == 200
    assert bool(response.json()["result"].get("isError")) is denied
    if denied:
        assert response.json()["result"]["content"][0]["text"] == "activity_unavailable"
    assert response.headers["x-openhop-mcp-activity-recorded"] == "false"
    (entry,) = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert inserted == [entry["id"]]
    assert entry["tool"] == "http.post" and entry["status"] == "unknown"
    assert entry["actor_verified"] is False
    assert controls.app.activity_health() == {
        "available": False,
        "unconfirmed_requests": 1,
        "basis": "current-listener",
    }
    assert controls.path.read_bytes() == before
    assert not controls.reloads and not controls.adverts and not controls.retunes


def test_classification_cap_is_unknown_not_a_false_invalid_request():
    from repeater.mcp.traffic import CLASSIFICATION_BYTES, request_metadata

    assert (
        request_metadata(b" " * CLASSIFICATION_BYTES + b'{"jsonrpc":"2.0","method":"ping","id":1}')
        is None
    )


@pytest.mark.parametrize(
    "value",
    [
        {"jsonrpc": "2.0", "result": {}},
        {"jsonrpc": "2.0", "id": 1, "result": {}, "error": None},
        {"jsonrpc": "2.0", "id": True, "result": {}},
    ],
)
def test_malformed_response_envelope_is_not_classified_as_success(value):
    from repeater.mcp.traffic import response_kind

    assert response_kind(json.dumps(value).encode()) == "unknown"
