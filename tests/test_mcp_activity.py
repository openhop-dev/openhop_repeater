"""Activity producer acceptance via the actual SDK, temporary state and actuators."""

import asyncio
from dataclasses import replace
import threading

import httpx2
import pytest

from repeater.mcp.activity import ActivityStore
from repeater.mcp.controls import WRITE_TOOLS
from tests.test_mcp_controls import controls as controls, public_result

RESOURCE = "http://192.168.1.10:8001/mcp"


def raw_http(controls, access="read_write"):
    return httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=controls.app.app, client=("192.168.1.5", 1234)),
        base_url=RESOURCE,
        headers={
            "Authorization": f"Bearer {controls.tokens[access]['token']}",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2026-07-28",
            "mcp-method": "tools/call",
            "mcp-name": "set_repeater_mode",
        },
    )


def mutation_request(name="set_repeater_mode", arguments=None):
    return {
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
            },
            "name": name,
            "arguments": {"mode": "monitor"} if arguments is None else arguments,
        },
    }


def read_history(controls, *, controls_only=True):
    directory = controls.store.directory / "activity"
    if not directory.exists():
        return []
    history = ActivityStore.open_existing(directory)
    try:
        entries = history.page()["entries"]
        return (
            [entry for entry in entries if entry["kind"] == "control"] if controls_only else entries
        )
    finally:
        history.close()


ARGUMENTS = {
    "set_repeater_mode": {"mode": "monitor"},
    "update_repeater_settings": {
        "settings": {"owner_info": "PRIVATE_OWNER_MARKER", "latitude": 42.123456}
    },
    "update_radio_settings": {"settings": {"bandwidth": 125000}},
    "set_duty_cycle": {"settings": {"enforcement_enabled": True}},
    "send_advert": {"mode": "direct"},
    "restart_repeater": {},
    "apply_radio_changes": {
        "operations": [{"action": "update", "id": "radio0", "radio": {"bandwidth": 125000}}]
    },
}


async def arguments_for(session, name):
    args = dict(ARGUMENTS[name])
    if name == "apply_radio_changes":
        preview = public_result(await session.call_tool("preview_radio_changes", args))["data"]
        args["expected_revision"] = preview["revision"]
    return args


@pytest.mark.asyncio
async def test_sdk_mode_mutation_has_durable_verified_actor_history(controls):
    async with controls.client() as session:
        result = public_result(await session.call_tool("set_repeater_mode", {"mode": "monitor"}))
    assert result["status"] == "applied"
    directory = controls.store.directory / "activity"
    assert (directory / "activity.sqlite3").is_file(), "successful mutator must persist activity"
    from repeater.mcp.activity import ActivityStore

    history = ActivityStore.open_existing(directory)
    try:
        page = history.page()
    finally:
        history.close()
    assert page["has_more"] is False and page["next_before_id"] is None
    (entry,) = [entry for entry in page["entries"] if entry["kind"] == "control"]
    assert entry["actor_id"] == controls.tokens["read_write"]["token_info"]["id"]
    assert entry["actor_name"] == "read_write"
    assert entry["tool"] == "set_repeater_mode"
    assert entry["targets"] == ["repeater"]
    assert entry["summary"] == ["mode:monitor"]
    assert entry["status"] == "applied"
    assert entry["saved"] is True and entry["applied"] is True
    assert entry["scheduled"] is False and entry["restart_required"] is False
    assert entry["error_code"] is None
    assert type(entry["id"]) is int
    assert type(entry["created_at"]) is float and type(entry["updated_at"]) is float
    assert entry["created_at"] <= entry["updated_at"]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(ARGUMENTS))
async def test_every_mutator_records_actual_domain_outcome(controls, monkeypatch, name):
    import json
    import repeater.service_utils as services

    assert set(ARGUMENTS) == WRITE_TOOLS
    controls.config["repeater"]["mode"] = "monitor"
    monkeypatch.setattr(services, "restart_service", lambda: (True, "Service restart initiated"))
    async with controls.client() as session:
        args = await arguments_for(session, name)
        result = public_result(await session.call_tool(name, args))
    (entry,) = read_history(controls)
    for field in ("status", "saved", "applied", "scheduled", "restart_required", "error_code"):
        assert entry[field] == result[field]
    assert entry["tool"] == name
    assert entry["actor_id"] == controls.tokens["read_write"]["token_info"]["id"]
    serialized = json.dumps(entry)
    assert "PRIVATE_OWNER_MARKER" not in serialized and "42.123456" not in serialized
    assert "synthetic-only-secret" not in serialized
    assert entry["summary"]


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(ARGUMENTS))
async def test_valid_readonly_direct_denial_is_recorded_without_mutation(controls, name):
    before = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        args = await arguments_for(session, name)
        result = await session.call_tool(name, args)
    assert result.is_error and result.content[0].text == "forbidden"
    (entry,) = read_history(controls)
    assert entry["actor_id"] == controls.tokens["read_only"]["token_info"]["id"]
    assert entry["actor_name"] == "read_only"
    assert entry["tool"] == name
    assert entry["status"] == "rejected" and entry["error_code"] == "forbidden"
    assert entry["saved"] is False and entry["applied"] is False
    assert controls.path.read_bytes() == before
    assert not controls.reloads and not controls.adverts and not controls.retunes


@pytest.mark.asyncio
async def test_invalid_actor_fields_are_never_used_as_activity_authority(controls):
    async with controls.client() as session:
        result = await session.call_tool(
            "set_repeater_mode",
            {"mode": "monitor", "actor_id": "SPOOF_MARKER", "actor_name": "SPOOF_MARKER"},
        )
    assert result.is_error and result.content[0].text == "invalid_arguments"
    (entry,) = read_history(controls)
    assert entry["status"] == "rejected" and entry["error_code"] == "invalid_arguments"
    assert entry["actor_id"] == controls.tokens["read_write"]["token_info"]["id"]
    assert "SPOOF_MARKER" not in str(entry)


@pytest.mark.asyncio
async def test_initial_activity_fsync_failure_rejects_write_before_handoff_but_not_reads(
    controls, monkeypatch
):
    def fail_sync(self):
        raise OSError("PRIVATE_AUDIT_FAILURE_MARKER")

    monkeypatch.setattr(ActivityStore, "_sync_directory", fail_sync)
    before = controls.path.read_bytes()
    async with controls.client() as session:
        result = await session.call_tool("set_repeater_mode", {"mode": "monitor"})
        read = public_result(await session.call_tool("get_repeater_settings"))
    assert result.is_error and result.content[0].text == "activity_unavailable"
    assert read["data"]["repeater"]["mode"] == "no_tx"
    assert controls.path.read_bytes() == before and not controls.reloads
    assert "PRIVATE_AUDIT_FAILURE_MARKER" not in str(result)


@pytest.mark.asyncio
@pytest.mark.parametrize("tool", ["set_repeater_mode", "apply_radio_changes"])
async def test_failed_final_history_update_preserves_known_mutation_and_exposes_receipt(
    controls, monkeypatch, tool
):
    from repeater.mcp.store import StoreError

    def fail_finish(self, identifier, result):
        raise StoreError("PRIVATE_FINAL_FAILURE_MARKER")

    monkeypatch.setattr(ActivityStore, "finish", fail_finish)
    async with controls.client() as session:
        args = await arguments_for(session, tool)
        result = public_result(await session.call_tool(tool, args))
    assert result["saved"] is True
    assert result["status"] == ("applied" if tool == "set_repeater_mode" else "saved")
    assert result["error_code"] is None
    assert result["activity_recorded"] is False and type(result["activity_id"]) is int
    (entry,) = read_history(controls)
    assert entry["id"] == result["activity_id"] and entry["status"] == "unknown"
    assert entry["saved"] is None and entry["applied"] is None
    assert "PRIVATE_FINAL_FAILURE_MARKER" not in str(result)


@pytest.mark.asyncio
async def test_failed_final_history_update_on_read_omits_control_receipt_fields(
    controls, monkeypatch
):
    import json

    from repeater.mcp.store import StoreError
    from repeater.mcp.tools import MonitoringOutput

    def fail_finish(self, identifier, result):
        raise StoreError("PRIVATE_FINAL_FAILURE_MARKER")

    monkeypatch.setattr(ActivityStore, "finish", fail_finish)
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("get_repeater_settings", {}),
            headers={"mcp-name": "get_repeater_settings"},
        )
    body = response.json()["result"]
    assert response.status_code == 200 and body.get("isError") is not True
    assert set(body["structuredContent"]) == set(MonitoringOutput.model_fields)
    assert set(json.loads(body["content"][0]["text"])) == set(MonitoringOutput.model_fields)
    assert response.headers["x-openhop-mcp-activity-recorded"] == "false"
    assert "PRIVATE_FINAL_FAILURE_MARKER" not in response.text


@pytest.mark.asyncio
async def test_initial_uncertain_attempt_is_durable_before_domain_callback(controls, monkeypatch):
    import threading

    seen = []
    main_thread = threading.get_ident()

    def reload():
        (entry,) = read_history(controls)
        assert entry["status"] == "unknown" and entry["saved"] is None
        seen.append(threading.get_ident())

    monkeypatch.setattr(controls.daemon.repeater_handler, "reload_runtime_config", reload)
    async with controls.client() as session:
        result = public_result(await session.call_tool("set_repeater_mode", {"mode": "monitor"}))
    assert result["saved"] is True and result["applied"] is True
    assert len(seen) == 1 and seen[0] != main_thread
    assert read_history(controls)[0]["status"] == "applied"


@pytest.mark.asyncio
async def test_slow_final_activity_write_cannot_hide_known_result_behind_http_deadline(
    controls, monkeypatch
):
    settings = replace(
        controls.app.settings,
        limits=replace(controls.app.settings.limits, request_timeout_seconds=1),
    )
    controls.app.settings = controls.app.app.settings = controls.runtime.settings = settings
    entered, release = threading.Event(), threading.Event()
    original = ActivityStore.finish

    def blocked_finish(self, identifier, result):
        if result.get("status") == "completed":
            return original(self, identifier, result)
        entered.set()
        assert release.wait(4)
        return original(self, identifier, result)

    monkeypatch.setattr(ActivityStore, "finish", blocked_finish)
    try:
        async with controls.client() as session:
            # Cache schemas before blocking writes: call_tool otherwise sends
            # tools/list to validate its result, adding a second activity worker.
            await session.list_tools()
            result = public_result(
                await session.call_tool("set_repeater_mode", {"mode": "monitor"})
            )
        assert entered.is_set()
        assert result["status"] == "applied" and result["saved"] is True
        assert result["activity_recorded"] is False
        assert controls.app.activity_lane.active_count == 1
        with pytest.raises(Exception, match="store_locked"):
            ActivityStore(controls.store.directory / "activity")
    finally:
        release.set()

        async def drained():
            while controls.app.activity_lane.active_count:
                await asyncio.sleep(0.005)

        await asyncio.wait_for(drained(), 3)
    # The timeout cancelled the database budget, not the real owning worker.
    assert read_history(controls)[0]["status"] == "unknown"


@pytest.mark.asyncio
async def test_cancelled_asgi_request_during_durable_initial_attempt_never_hands_off(
    controls, monkeypatch
):
    entered, release = threading.Event(), threading.Event()
    original = ActivityStore.begin
    before = controls.path.read_bytes()

    def paused_begin(self, *args):
        identifier = original(self, *args)
        entered.set()
        assert release.wait(4)
        return identifier

    monkeypatch.setattr(ActivityStore, "begin", paused_begin)
    try:
        async with raw_http(controls) as http:
            pending = asyncio.create_task(http.post(RESOURCE, json=mutation_request()))
            await asyncio.sleep(0.05)
            assert not pending.done(), pending.result().text
            assert await asyncio.to_thread(entered.wait, 2)
            pending.cancel()
            with pytest.raises(asyncio.CancelledError):
                await pending
            assert controls.app.activity_lane.active_count == 1
    finally:
        release.set()

        async def drained():
            while controls.app.activity_lane.active_count:
                await asyncio.sleep(0.005)

        await asyncio.wait_for(drained(), 3)
    assert controls.path.read_bytes() == before and not controls.reloads
    (entry,) = read_history(controls, controls_only=False)
    assert entry["tool"] == "http.post" and entry["actor_verified"] is False
    assert entry["status"] == "unknown" and entry["saved"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("invalidate", ["cancel", "revoke"])
async def test_cancelled_or_revoked_queued_mutation_never_runs_after_audit(controls, invalidate):
    entered, release = threading.Barrier(5), threading.Event()

    def occupy(cancel, deadline):
        entered.wait(3)
        assert release.wait(5)

    workers = [asyncio.create_task(controls.runtime.lane.run(occupy)) for _ in range(4)]
    before = controls.path.read_bytes()
    try:
        await asyncio.to_thread(entered.wait, 3)
        async with raw_http(controls) as http:
            pending = asyncio.create_task(http.post(RESOURCE, json=mutation_request()))

            async def queued():
                while controls.runtime.lane.pending_count != 1:
                    await asyncio.sleep(0.005)

            await asyncio.wait_for(queued(), 2)
            assert read_history(controls)[0]["status"] == "unknown"
            if invalidate == "cancel":
                pending.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await pending
            else:
                assert controls.store.revoke(controls.tokens["read_write"]["token_info"]["id"])
            release.set()
            if invalidate == "revoke":
                response = await asyncio.wait_for(pending, 3)
                assert response.json()["result"]["content"][0]["text"] == "forbidden"
    finally:
        release.set()
        await asyncio.gather(*workers)

        async def drained():
            while controls.runtime.lane.active_count or controls.runtime.lane.pending_count:
                await asyncio.sleep(0.005)

        await asyncio.wait_for(drained(), 3)
    assert controls.path.read_bytes() == before and not controls.reloads
    (entry,) = read_history(controls)
    assert entry["status"] == ("unknown" if invalidate == "cancel" else "rejected")


@pytest.mark.asyncio
async def test_reads_unknown_tools_and_unauthenticated_noise_have_private_individual_history(
    controls,
):
    async with controls.client() as session:
        public_result(await session.call_tool("get_repeater_settings"))
        assert (await session.call_tool("arbitrary_unknown_tool", {})).is_error
    async with raw_http(controls) as http:
        http.headers["Authorization"] = "Bearer SYNTHETIC_INVALID_SECRET"
        response = await http.post(RESOURCE, json=mutation_request())
        assert response.status_code == 401
    entries = read_history(controls, controls_only=False)
    assert (
        len(entries) == 5
    )  # discovery, read, client validation list, unknown tool, invalid credential
    assert {entry["tool"] for entry in entries} == {
        "mcp.discover",
        "get_repeater_settings",
        "mcp.tools_list",
        "mcp.unknown_tool",
        "set_repeater_mode",
    }
    assert entries[0]["actor_verified"] is False and entries[0]["status"] == "rejected"
    assert all(entry["actor_verified"] for entry in entries[1:])
    assert "arbitrary_unknown_tool" not in str(entries)
    assert "SYNTHETIC_INVALID_SECRET" not in str(entries)


@pytest.mark.asyncio
async def test_radio_connection_owner_location_and_credential_markers_never_reach_activity_files(
    controls,
):
    operations = [
        {
            "action": "add",
            "id": "backhaul",
            "radio_type": "modem_tcp",
            "modem_tcp": {"host": "private-endpoint-marker.invalid", "port": 5055},
        },
        {"action": "configure_fabric", "settings": {"tx_mode": "bridge"}},
    ]
    async with controls.client() as session:
        preview = public_result(
            await session.call_tool("preview_radio_changes", {"operations": operations})
        )["data"]
        result = public_result(
            await session.call_tool(
                "apply_radio_changes",
                {"operations": operations, "expected_revision": preview["revision"]},
            )
        )
        assert result["saved"] is True and result["applied"] is False
        result = await session.call_tool(
            "apply_radio_changes",
            {
                "operations": [{"action": [], "token": "PRIVATE_ARG_MARKER"}],
                "expected_revision": "PRIVATE_REVISION_MARKER",
            },
        )
        assert result.is_error and result.content[0].text == "invalid_arguments"
    entry = read_history(controls)[1]
    assert entry["targets"] == ["backhaul"]
    assert entry["summary"] == ["action:add", "action:configure_fabric", "field:tx_mode"]
    directory = controls.store.directory / "activity"
    contents = b"".join(path.read_bytes() for path in directory.iterdir() if path.is_file())
    for marker in (
        "private-endpoint-marker.invalid",
        "PRIVATE_ARG_MARKER",
        "PRIVATE_REVISION_MARKER",
        "synthetic-only-secret",
        controls.tokens["read_write"]["token"],
    ):
        assert marker.encode() not in contents


@pytest.mark.asyncio
async def test_saved_but_unconfirmed_radio_state_remains_unknown_in_history(controls, monkeypatch):
    from repeater.radio_configuration import RadioConfigurationError

    topology = controls.runtime.radio_configuration
    original_saved = topology._saved
    original_persist = topology.manager._persist_config
    committed = []

    def persist(*args, **kwargs):
        ok = original_persist(*args, **kwargs)
        committed.append(ok)
        return ok

    def saved():
        if committed:
            raise RadioConfigurationError("configuration_unavailable")
        return original_saved()

    monkeypatch.setattr(topology.manager, "_persist_config", persist)
    monkeypatch.setattr(topology, "_saved", saved)
    async with controls.client() as session:
        result = public_result(
            await session.call_tool("update_radio_settings", {"settings": {"tx_power": 18}})
        )
    assert committed == [True]
    assert result["status"] == "unknown" and result["saved"] is True
    (entry,) = read_history(controls)
    assert entry["status"] == "unknown" and entry["saved"] is True
    assert entry["applied"] is False and entry["restart_required"] is True
    assert entry["error_code"] == "save_unconfirmed"


@pytest.mark.asyncio
async def test_domain_no_tx_failure_is_recorded_without_advert_handoff(controls):
    async with controls.client() as session:
        result = public_result(await session.call_tool("send_advert", {"mode": "direct"}))
    (entry,) = read_history(controls)
    assert result["status"] == entry["status"] == "failed"
    assert entry["error_code"] == "no_tx"
    assert not controls.adverts
