"""Explicit MCP controls through the real SDK, token authority and ConfigManager.

Only hardware, advert transmission and service scheduling are simulated. Nothing
in these fixtures starts the daemon, transmits a packet or invokes a service.
"""

import asyncio
import copy
import json
import time
import threading
from contextlib import asynccontextmanager
from dataclasses import replace
from types import SimpleNamespace

import httpx2
import pytest
import pytest_asyncio
import yaml
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from openhop_core.rf_fabric import FabricRadio

from repeater.config_manager import ConfigManager
from repeater.mcp.config import parse_settings
from repeater.mcp.runtime import MCPRuntime
from repeater.mcp.server import MCPApplication
from repeater.mcp.tokens import MCPTokenStore
from repeater.mcp.workers import WorkerLane
from repeater.radio_configuration import RadioTopologyService

RESOURCE = "http://192.168.1.10:8001/mcp"
WRITE_TOOLS = {
    "set_repeater_mode",
    "update_repeater_settings",
    "update_radio_settings",
    "set_duty_cycle",
    "send_advert",
    "restart_repeater",
    "apply_radio_changes",
}


@pytest_asyncio.fixture
async def controls(tmp_path, monkeypatch, request):
    import repeater.service_utils as services

    def no_real_restart():
        raise AssertionError("Real service scheduler is forbidden in these fixtures")

    monkeypatch.setattr(services, "restart_service", no_real_restart)
    config = {
        "http": {"enabled": False},
        "radio_type": "sx1262",
        "sx1262": {
            "bus_id": 0,
            "cs_id": 0,
            "cs_pin": 8,
            "reset_pin": 25,
            "busy_pin": 24,
            "irq_pin": 26,
            "txen_pin": -1,
            "rxen_pin": -1,
        },
        "radio": {
            "frequency": 869618000,
            "bandwidth": 62500,
            "spreading_factor": 8,
            "coding_rate": 8,
            "tx_power": 14,
            "preamble_length": 16,
        },
        "repeater": {
            "mode": "no_tx",
            "node_name": "Synthetic",
            "owner_info": "Public owner",
            "security": {"admin_password": "synthetic-only-secret"},
        },
        "duty_cycle": {"enforcement_enabled": True, "max_airtime_per_minute": 3600},
        "mcp": {"enabled": True, "public_url": RESOURCE},
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config))
    reloads, adverts, retunes = [], [], []

    def reload_runtime_config():
        reloads.append(True)

    def configure_radio(**fields):
        retunes.append(fields)
        return True

    async def send_advert(*, advert_kind):
        adverts.append(advert_kind)
        return True

    daemon = SimpleNamespace(
        config=config,
        config_path=str(path),
        _stop_requested=False,
        repeater_handler=SimpleNamespace(reload_runtime_config=reload_runtime_config),
        radio=SimpleNamespace(configure_radio=configure_radio, preamble_length=16),
        send_advert=send_advert,
    )
    manager = ConfigManager(str(path), config, daemon)
    daemon.config_manager = manager
    settings = parse_settings(config)
    now = [time.time()]
    store = MCPTokenStore(tmp_path / "mcp", lambda: "synthetic-only-secret", clock=lambda: now[0])
    tokens = {
        access: store.issue(access, RESOURCE, access=access)
        for access in ("read_only", "read_write")
    }
    runtime = MCPRuntime(daemon, settings)
    # Same shape as MCPService: token decisions queue up to RPC capacity, and
    # history has its own lane.
    capacity = settings.limits.max_concurrent_calls + settings.limits.max_pending_calls
    lane = WorkerLane(4, capacity, 2, "synthetic-control-auth")
    activity_lane = WorkerLane(4, 2 * capacity, 2, "synthetic-control-activity")
    app = MCPApplication(daemon, settings, store, lane, runtime, activity_lane=activity_lane)
    activity_buffer = None
    if getattr(request, "param", {}).get("buffered"):
        from repeater.mcp.buffer import ActivityBuffer

        activity_buffer = ActivityBuffer(store.directory / "activity")
        activity_buffer.start()
        assert await asyncio.to_thread(activity_buffer.wait_ready, 2)
        app.activity_buffer = activity_buffer

    @asynccontextmanager
    async def client(access="read_write"):
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app.app, client=("192.168.1.5", 1234)),
            base_url=RESOURCE,
            headers={"Authorization": f"Bearer {tokens[access]['token']}"},
        ) as http:
            async with streamable_http_client(RESOURCE, http_client=http) as (read, write):
                async with ClientSession(read, write, read_timeout_seconds=3) as session:
                    await session.discover()
                    yield session

    ready, stop = asyncio.Event(), asyncio.Event()

    async def lifespan():
        async with app.sdk_app.router.lifespan_context(app.sdk_app):
            ready.set()
            await stop.wait()

    lifecycle = asyncio.create_task(lifespan())
    try:
        await asyncio.wait_for(ready.wait(), 3)
        yield SimpleNamespace(
            client=client,
            config=config,
            path=path,
            manager=manager,
            daemon=daemon,
            reloads=reloads,
            adverts=adverts,
            retunes=retunes,
            store=store,
            runtime=runtime,
            tokens=tokens,
            now=now,
            app=app,
        )
    finally:
        stop.set()
        await lifecycle
        await runtime.close()
        await lane.close()
        await activity_lane.close()
        if activity_buffer is not None:
            activity_buffer.shutdown(timeout=2)
            assert await asyncio.to_thread(activity_buffer.wait_closed, 3)
        store.close()


def public_result(result):
    assert not result.is_error, result.content
    return result.structured_content


@pytest.mark.asyncio
async def test_mode_is_persisted_and_applied_through_real_manager(controls):
    async with controls.client() as session:
        result = public_result(await session.call_tool("set_repeater_mode", {"mode": "monitor"}))
    assert result["status"] == "applied"
    assert result["saved"] is True and result["applied"] is True
    assert result["restart_required"] is False
    assert yaml.safe_load(controls.path.read_text())["repeater"]["mode"] == "monitor"
    assert controls.config["repeater"]["mode"] == "monitor"
    assert controls.reloads == [True]


@pytest.mark.asyncio
async def test_read_only_client_can_inspect_settings_but_cannot_set_mode(controls):
    before = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        data = public_result(await session.call_tool("get_repeater_settings"))["data"]
        assert data["repeater"]["node_name"] == "Synthetic"
        assert data["repeater"]["mode"] == "no_tx"
        assert data["default_radio_id"] == "radio0"
        assert data["radios"][0]["id"] == "radio0"
        assert "synthetic-only-secret" not in json.dumps(data)
        assert "security" not in json.dumps(data)
        denied = await session.call_tool("set_repeater_mode", {"mode": "forward"})
        assert denied.is_error
        assert denied.content[0].text == "forbidden"
        assert "set_repeater_mode" not in {t.name for t in (await session.list_tools()).tools}
    assert controls.path.read_bytes() == before
    assert not controls.reloads


@pytest.mark.asyncio
async def test_public_repeater_patch_saves_all_fields_together(controls):
    patch = {
        "node_name": "Radio é",
        "owner_info": "Public owner\nSecond line",
        "latitude": 42.5,
        "longitude": -71.25,
        "max_flood_hops": 3,
        "send_advert_interval_hours": 3,
        "advert_interval_minutes": 0,
        "direct_advert_interval_hours": 24,
    }
    async with controls.client() as session:
        result = public_result(
            await session.call_tool("update_repeater_settings", {"settings": patch})
        )
    assert result["saved"] is True and result["applied"] is True
    persisted = yaml.safe_load(controls.path.read_text())
    assert all(persisted["repeater"][key] == value for key, value in patch.items())
    assert persisted["repeater"]["security"] == controls.config["repeater"]["security"]
    assert controls.reloads == [True]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "patch",
    [
        {},
        {"admin_password": "unaccepted"},
        {"security": {}},
        {"mode": "forward"},
        {"node_name": "é" * 16},
        {"node_name": "x\u200by"},
        {"node_name": "bad\nname"},
        {"node_name": ""},
        {"node_name": None},
        {"node_name": 3},
        {"latitude": True},
        {"latitude": 90.01},
        {"longitude": -181},
        {"max_flood_hops": True},
        {"max_flood_hops": 65},
        {"max_flood_hops": 1.1},
        {"send_advert_interval_hours": 2},
        {"advert_interval_minutes": -1},
        {"direct_advert_interval_hours": 169},
        {"owner_info": "x" * 1025},
        {"node_name": "Valid", "latitude": "42"},
    ],
)
async def test_invalid_repeater_patch_is_atomic_and_sanitized(controls, patch):
    before, memory = controls.path.read_bytes(), copy.deepcopy(controls.config)
    async with controls.client() as session:
        result = await session.call_tool("update_repeater_settings", {"settings": patch})
    assert result.is_error
    assert result.content[0].text == "invalid_arguments"
    assert controls.path.read_bytes() == before
    assert controls.config == memory
    assert not controls.reloads


@pytest.mark.asyncio
async def test_unknown_top_level_argument_is_not_silently_ignored(controls):
    before = controls.path.read_bytes()
    async with controls.client() as session:
        result = await session.call_tool(
            "set_repeater_mode", {"mode": "forward", "admin_password": "ignored?"}
        )
    assert result.is_error
    assert result.content[0].text == "invalid_arguments"
    assert controls.path.read_bytes() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("boundary", ["replace", "fsync", "serialize"])
async def test_failed_config_save_keeps_memory_disk_and_runtime_unchanged(
    controls, monkeypatch, boundary
):
    import repeater.config_manager as module
    from repeater.mcp.activity import ActivityStore

    # This regression injects a configuration-writer fault. Initialize the
    # independent history before patching process-global os functions; initial
    # audit durability has its own pre-handoff failure regression.
    ActivityStore(controls.store.directory / "activity").close()
    before, memory = controls.path.read_bytes(), copy.deepcopy(controls.config)

    def failed_replace(*args):
        raise OSError("synthetic save failure with private details")

    if boundary == "serialize":
        monkeypatch.setattr(module.yaml, "safe_dump", failed_replace)
    else:
        monkeypatch.setattr(module.os, boundary, failed_replace)
    async with controls.client() as session:
        result = public_result(await session.call_tool("set_repeater_mode", {"mode": "forward"}))
    assert result == {
        "status": "failed",
        "saved": False,
        "applied": False,
        "restart_required": False,
        "scheduled": False,
        "error_code": "save_failed",
    }
    assert controls.path.read_bytes() == before
    assert controls.config == memory
    assert not controls.reloads
    assert not list(controls.path.parent.glob(".config-*"))


@pytest.mark.asyncio
async def test_default_radio_patch_persists_without_claiming_unverified_live_rf(controls):
    original_radio = copy.deepcopy(controls.config["radio"])
    patch = {
        "frequency": 915000000,
        "bandwidth": 125000,
        "spreading_factor": 7,
        "coding_rate": 5,
        "tx_power": 20,
    }
    async with controls.client() as session:
        result = public_result(
            await session.call_tool("update_radio_settings", {"settings": patch})
        )
    assert result["status"] == "saved" and result["restart_required"] is True
    assert result["applied"] is False
    assert yaml.safe_load(controls.path.read_text())["radio"] == {**original_radio, **patch}
    assert not controls.retunes


def set_fabric(controls):
    controls.config["radios"] = [
        {"id": "local", "radio_type": "sx1262", "radio": {"frequency": 869618000}},
        {
            "id": "backhaul",
            "radio_type": "sx1262",
            "radio": {"frequency": 915000000},
            "sx1262": {"cs_id": 1, "cs_pin": 7},
        },
    ]
    controls.config["fabric"] = {"default_radio": "backhaul"}
    controls.daemon.radio = FabricRadio(
        radios=[
            (SimpleNamespace(set_rx_callback=lambda callback: None), identifier)
            for identifier in ("local", "backhaul")
        ],
        default_radio_id="backhaul",
    )
    controls.path.write_text(yaml.safe_dump(controls.config))

    # This helper constructs a new simulated boot topology after runtime setup.
    controls.runtime.radio_configuration = RadioTopologyService(controls.daemon)


@pytest.mark.asyncio
async def test_named_nondefault_radio_is_saved_restart_only_and_no_other_radio_changes(controls):
    set_fabric(controls)
    original_default = copy.deepcopy(controls.config["radios"][1])
    async with controls.client() as session:
        snapshot = public_result(await session.call_tool("get_repeater_settings"))["data"]
        assert snapshot["default_radio_id"] == "backhaul"
        assert [row["id"] for row in snapshot["radios"]] == ["local", "backhaul"]
        assert snapshot["radios"][0]["settings"]["bandwidth"] == 62500
        result = public_result(
            await session.call_tool(
                "update_radio_settings", {"radio_id": "local", "settings": {"bandwidth": 125000}}
            )
        )
    assert result["saved"] is True and result["applied"] is False
    assert result["restart_required"] is True and result["status"] == "saved"
    persisted = yaml.safe_load(controls.path.read_text())
    assert persisted["radios"][0]["radio"]["bandwidth"] == 125000
    assert persisted["radios"][1] == original_default
    assert persisted["radio"]["bandwidth"] == 62500
    assert not controls.retunes


@pytest.mark.asyncio
async def test_omitted_radio_id_uses_real_fabric_default_without_inheritance_leak(controls):
    set_fabric(controls)
    async with controls.client() as session:
        result = public_result(
            await session.call_tool("update_radio_settings", {"settings": {"bandwidth": 125000}})
        )
        snapshot = public_result(await session.call_tool("get_repeater_settings"))["data"]
    assert result["saved"] is True
    saved = yaml.safe_load(controls.path.read_text())
    assert saved["radios"][1]["radio"]["bandwidth"] == 125000
    assert saved["radio"]["bandwidth"] == 125000
    assert saved["radios"][0]["radio"]["bandwidth"] == 62500
    assert controls.config["radio"]["bandwidth"] == 62500
    assert snapshot["radios"][0]["settings"]["bandwidth"] == 62500
    assert not controls.retunes


@pytest.mark.asyncio
async def test_single_fabric_custom_default_id_maps_to_top_level_rf(controls):
    controls.config["fabric"] = {"use_fabric": True, "default_radio": "uplink"}
    controls.daemon.radio = FabricRadio(
        radio=SimpleNamespace(set_rx_callback=lambda callback: None),
        radio_id="uplink",
        default_radio_id="uplink",
    )
    controls.path.write_text(yaml.safe_dump(controls.config))
    controls.runtime.radio_configuration = RadioTopologyService(controls.daemon)
    async with controls.client() as session:
        snapshot = public_result(await session.call_tool("get_repeater_settings"))["data"]
        assert snapshot["default_radio_id"] == "uplink"
        assert [row["id"] for row in snapshot["radios"]] == ["uplink"]
        result = public_result(
            await session.call_tool(
                "update_radio_settings", {"radio_id": "uplink", "settings": {"bandwidth": 125000}}
            )
        )
    assert result["saved"] is True and result["restart_required"] is True
    assert yaml.safe_load(controls.path.read_text())["radio"]["bandwidth"] == 125000


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "patch",
    [
        {},
        {"frequency": True},
        {"frequency": "915000000"},
        {"frequency": 915000000.5},
        {"frequency": 99999999},
        {"frequency": 1000000001},
        {"bandwidth": 63000},
        {"spreading_factor": True},
        {"spreading_factor": 4},
        {"spreading_factor": 13},
        {"coding_rate": 4},
        {"coding_rate": 9},
        {"tx_power": -10},
        {"tx_power": 31},
        {"sync_word": 52},
        {"radio_type": "null"},
        {"modem_tcp": {"token": "no"}},
        {"bandwidth": 125000, "private_key": "no"},
        {"tx_power": None},
    ],
)
async def test_invalid_radio_patch_changes_nothing(controls, patch):
    before, memory = controls.path.read_bytes(), copy.deepcopy(controls.config)
    async with controls.client() as session:
        result = await session.call_tool("update_radio_settings", {"settings": patch})
    assert result.is_error and result.content[0].text == "invalid_arguments"
    assert controls.path.read_bytes() == before
    assert controls.config == memory
    assert not controls.retunes


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case", ["unknown", "empty", "duplicate", "pending_default", "runtime_missing"]
)
async def test_ambiguous_or_unknown_radio_never_falls_back_to_default(controls, case):
    set_fabric(controls)
    arguments = {"settings": {"bandwidth": 125000}}
    if case in ("unknown", "empty"):
        arguments["radio_id"] = "unknown" if case == "unknown" else ""
    elif case == "duplicate":
        controls.config["radios"][1]["id"] = "local"
    elif case == "pending_default":
        controls.config["fabric"]["default_radio"] = "local"
    else:
        controls.daemon.radio = FabricRadio(
            radio=SimpleNamespace(set_rx_callback=lambda callback: None),
            radio_id="backhaul",
            default_radio_id="backhaul",
        )
    before, memory = controls.path.read_bytes(), copy.deepcopy(controls.config)
    async with controls.client() as session:
        result = await session.call_tool("update_radio_settings", arguments)
    assert result.is_error
    assert result.content[0].text in {"invalid_arguments", "unavailable"}
    assert controls.path.read_bytes() == before
    assert controls.config == memory
    assert not controls.retunes


@pytest.mark.asyncio
async def test_duty_cycle_is_persisted_in_existing_section_and_reloaded(controls):
    refreshes = []
    controls.daemon.repeater_handler.airtime_mgr = SimpleNamespace(
        refresh_radio_params=lambda settings: refreshes.append(dict(settings))
    )
    async with controls.client() as session:
        result = public_result(
            await session.call_tool(
                "set_duty_cycle",
                {"settings": {"enforcement_enabled": False, "max_airtime_percent": 2.5}},
            )
        )
    assert result["saved"] is True and result["applied"] is True
    assert controls.config["duty_cycle"] == {
        "enforcement_enabled": False,
        "max_airtime_per_minute": 1500,
    }
    assert yaml.safe_load(controls.path.read_text())["duty_cycle"] == controls.config["duty_cycle"]
    assert len(refreshes) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "settings",
    [
        {},
        {"enabled": False},
        {"enforcement_enabled": 1},
        {"enforcement_enabled": "false"},
        {"enforcement_enabled": None},
        {"max_airtime_percent": True},
        {"max_airtime_percent": 0},
        {"max_airtime_percent": 100.1},
        {"max_airtime_per_minute": 1000},
        {"enforcement_enabled": False, "max_airtime_percent": -1},
    ],
)
async def test_invalid_duty_cycle_patch_is_not_partially_applied(controls, settings):
    before, memory = controls.path.read_bytes(), copy.deepcopy(controls.config)
    async with controls.client() as session:
        result = await session.call_tool("set_duty_cycle", {"settings": settings})
    assert result.is_error and result.content[0].text == "invalid_arguments"
    assert controls.path.read_bytes() == before
    assert controls.config == memory


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["direct", "flood"])
async def test_advert_uses_existing_callback_and_reports_local_acceptance_only(controls, mode):
    controls.config["repeater"]["mode"] = "monitor"
    async with controls.client() as session:
        result = public_result(await session.call_tool("send_advert", {"mode": mode}))
    assert result["status"] == "accepted"
    assert result["applied"] is None and result["saved"] is None
    assert controls.adverts == [mode]


@pytest.mark.asyncio
async def test_advert_rejected_in_no_tx_before_callback(controls):
    async with controls.client() as session:
        result = public_result(await session.call_tool("send_advert", {"mode": "direct"}))
    assert result["status"] == "failed" and result["error_code"] == "no_tx"
    assert not controls.adverts


@pytest.mark.asyncio
@pytest.mark.parametrize("result_value,status", [(False, "failed"), (None, "unknown")])
async def test_advert_callback_failure_is_not_delivery(controls, result_value, status):
    controls.config["repeater"]["mode"] = "monitor"

    async def send_advert(*, advert_kind):
        controls.adverts.append(advert_kind)
        return result_value

    controls.daemon.send_advert = send_advert
    async with controls.client() as session:
        result = public_result(await session.call_tool("send_advert", {"mode": "flood"}))
    assert result["status"] == status
    assert controls.adverts == ["flood"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "arguments", [{}, {"mode": "DIRECT"}, {"mode": "flood", "radio_id": "x"}, {"mode": True}]
)
async def test_invalid_advert_never_reaches_callback(controls, arguments):
    async with controls.client() as session:
        result = await session.call_tool("send_advert", arguments)
    assert result.is_error and result.content[0].text == "invalid_arguments"
    assert not controls.adverts


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ok,message,status,scheduled",
    [
        (True, "Service restart initiated (scheduled in 2 seconds)", "scheduled", True),
        (True, "Service restart initiated (legacy fallback)", "scheduled", True),
        (False, "Restart failed: synthetic unavailable", "failed", False),
        (
            False,
            "Restart unconfirmed: submission timeout; check service status before retrying",
            "unknown",
            None,
        ),
        (
            True,
            "Service restart likely initiated (legacy fallback interrupted by signal)",
            "unknown",
            None,
        ),
        (
            True,
            "Service restart initiated (legacy fallback timeout - likely restarting)",
            "unknown",
            None,
        ),
    ],
)
async def test_restart_reports_scheduling_not_completion(
    controls, monkeypatch, ok, message, status, scheduled
):
    import repeater.service_utils as services

    calls = []

    def schedule():
        calls.append(True)
        return ok, message

    monkeypatch.setattr(services, "restart_service", schedule)
    before = controls.path.read_bytes()
    async with controls.client() as session:
        result = public_result(await session.call_tool("restart_repeater"))
    assert result["status"] == status
    assert result["scheduled"] is scheduled
    assert result["applied"] is None
    assert result["saved"] is None
    assert calls == [True]
    assert controls.path.read_bytes() == before
    from repeater.mcp.activity import ActivityStore

    activity = ActivityStore.open_existing(controls.store.directory / "activity")
    try:
        entries = [entry for entry in activity.page()["entries"] if entry["kind"] == "control"]
    finally:
        activity.close()
    assert len(entries) == 1
    assert entries[0]["tool"] == "restart_repeater"
    assert entries[0]["status"] == status
    assert entries[0]["scheduled"] is scheduled


@pytest.mark.asyncio
async def test_restart_exception_is_unknown_and_never_retried(controls, monkeypatch):
    import repeater.service_utils as services

    calls = []

    def schedule():
        calls.append(True)
        raise OSError("private scheduler diagnostics")

    monkeypatch.setattr(services, "restart_service", schedule)
    async with controls.client() as session:
        result = public_result(await session.call_tool("restart_repeater"))
    assert result["status"] == "unknown" and result["scheduled"] is None
    assert result["error_code"] == "outcome_unknown"
    assert calls == [True]


CONTROL_ARGUMENTS = [
    ("set_repeater_mode", {"mode": "forward"}),
    ("update_repeater_settings", {"settings": {"node_name": "Changed"}}),
    ("update_radio_settings", {"settings": {"bandwidth": 125000}}),
    ("set_duty_cycle", {"settings": {"enforcement_enabled": False}}),
    ("send_advert", {"mode": "direct"}),
    ("restart_repeater", {}),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("name,arguments", CONTROL_ARGUMENTS)
async def test_read_only_cannot_call_any_known_control_directly(controls, name, arguments):
    before, memory = controls.path.read_bytes(), copy.deepcopy(controls.config)
    async with controls.client("read_only") as session:
        result = await session.call_tool(name, arguments)
        names = {t.name for t in (await session.list_tools()).tools}
    assert not names & WRITE_TOOLS
    assert result.is_error and result.content[0].text == "forbidden"
    assert controls.path.read_bytes() == before and controls.config == memory
    assert not controls.adverts and not controls.reloads and not controls.retunes


@pytest.mark.asyncio
async def test_write_discovery_annotations_are_truthful(controls):
    async with controls.client() as session:
        tools = {t.name: t for t in (await session.list_tools()).tools}
    assert WRITE_TOOLS <= set(tools)
    for name, tool in tools.items():
        assert tool.annotations.read_only_hint is (name not in WRITE_TOOLS)
        if name in WRITE_TOOLS:
            assert tool.annotations.destructive_hint is True
            assert tool.annotations.idempotent_hint is (
                name not in {"send_advert", "restart_repeater", "apply_radio_changes"}
            )


@pytest.mark.asyncio
@pytest.mark.parametrize("name,arguments", CONTROL_ARGUMENTS)
@pytest.mark.parametrize("invalidated", ["revoke", "expire"])
async def test_persisted_authority_is_rechecked_after_real_worker_queue(
    controls, name, arguments, invalidated
):
    entered, release = threading.Barrier(5), threading.Event()

    def occupy(cancel, deadline):
        entered.wait(timeout=3)
        assert release.wait(timeout=5)

    workers = [asyncio.create_task(controls.runtime.lane.run(occupy)) for _ in range(4)]
    try:
        await asyncio.to_thread(entered.wait, 3)
        before = controls.path.read_bytes()
        async with controls.client() as session:
            queued = asyncio.create_task(session.call_tool(name, arguments))

            async def wait_queued():
                while controls.runtime.lane.pending_count != 1:
                    await asyncio.sleep(0.005)

            await asyncio.wait_for(wait_queued(), 2)
            if invalidated == "revoke":
                manager = MCPTokenStore.open_existing(
                    controls.store.directory, lambda: "synthetic-only-secret"
                )
                try:
                    assert manager.revoke(controls.tokens["read_write"]["token_info"]["id"])
                finally:
                    manager.close()
            else:
                controls.now[0] = controls.tokens["read_write"]["token_info"]["expires_at"]
            release.set()
            result = await asyncio.wait_for(queued, 3)
        assert result.is_error and result.content[0].text == "forbidden"
        assert controls.path.read_bytes() == before
        assert not controls.adverts and not controls.reloads and not controls.retunes
        assert (
            controls.store.verify(controls.tokens["read_only"]["token"], RESOURCE)
            if invalidated == "revoke"
            else True
        )
    finally:
        release.set()
        await asyncio.gather(*workers)


@pytest.mark.asyncio
async def test_domain_write_cannot_bypass_authorization_callback(controls):
    from repeater.mcp.models import RuntimeReadError

    before = controls.path.read_bytes()
    with pytest.raises(RuntimeReadError, match="forbidden"):
        await controls.runtime.call("set_repeater_mode", {"mode": "forward"})
    assert controls.path.read_bytes() == before


@pytest.mark.asyncio
async def test_advert_timeout_is_unknown_and_worker_keeps_ownership_without_retry(controls):
    entered, release = asyncio.Event(), asyncio.Event()
    controls.config["repeater"]["mode"] = "monitor"
    controls.runtime.lane.timeout = 0.1

    async def send_advert(*, advert_kind):
        controls.adverts.append(advert_kind)
        entered.set()
        await release.wait()
        return True

    async def authorize():
        record = await controls.app.db(
            lambda: controls.app.verify_access(controls.tokens["read_write"]["token"])
        )
        return bool(record and "openhop:write" in record["scopes"])

    controls.daemon.send_advert = send_advert

    def admit(cancel, deadline):
        with controls.store.bounded(cancel, deadline):
            record = controls.app.verify_access(controls.tokens["read_write"]["token"])
        assert record and "openhop:write" in record["scopes"]

    task = asyncio.create_task(
        controls.runtime.call("send_advert", {"mode": "direct"}, authorize=authorize, admit=admit)
    )
    try:
        await asyncio.wait_for(entered.wait(), 2)
        result = await asyncio.wait_for(task, 2)
        assert result["status"] == "unknown" and result["error_code"] == "outcome_unknown"
        assert controls.runtime.lane.active_count == 1
        assert controls.adverts == ["direct"]
    finally:
        release.set()
        await asyncio.gather(task, return_exceptions=True)

        async def drained():
            while controls.runtime.lane.active_count:
                await asyncio.sleep(0.005)

        await asyncio.wait_for(drained(), 2)
    assert controls.adverts == ["direct"]


@pytest.mark.asyncio
async def test_async_only_guard_is_insufficient_for_write_handoff(controls):
    from repeater.mcp.models import RuntimeReadError

    async def authorize():
        return True

    before = controls.path.read_bytes()
    with pytest.raises(RuntimeReadError, match="forbidden"):
        await controls.runtime.call("set_repeater_mode", {"mode": "forward"}, authorize=authorize)
    assert controls.path.read_bytes() == before


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "field,value",
    [
        ("latitude", float("nan")),
        ("longitude", float("inf")),
        ("latitude", -float("inf")),
        ("node_name", "bad\ud800"),
    ],
)
async def test_domain_validation_rejects_nonfinite_or_invalid_utf8_before_saving(
    controls, field, value
):
    from repeater.mcp.models import RuntimeReadError

    async def authorize():
        return True

    before = controls.path.read_bytes()
    with pytest.raises(RuntimeReadError, match="invalid_arguments"):
        await controls.runtime.call(
            "update_repeater_settings",
            {"settings": {field: value}},
            authorize=authorize,
            admit=lambda cancel, deadline: None,
        )
    assert controls.path.read_bytes() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("name,arguments", CONTROL_ARGUMENTS)
async def test_false_worker_guard_rejects_before_save(controls, name, arguments):
    from repeater.mcp.models import RuntimeReadError

    async def authorize():
        return True

    before = controls.path.read_bytes()
    with pytest.raises(RuntimeReadError, match="forbidden"):
        await controls.runtime.call(
            name, arguments, authorize=authorize, admit=lambda cancel, deadline: False
        )
    assert controls.path.read_bytes() == before


@pytest.mark.asyncio
async def test_revocation_after_config_lock_wait_is_rechecked_before_save(controls, monkeypatch):
    from repeater.config_manager import _CONFIG_WRITE_LOCK

    held, release = threading.Event(), threading.Event()
    verified = asyncio.Event()
    loop = asyncio.get_running_loop()
    original = controls.store.verify
    count = [0]

    def observe_verify(*args, **kwargs):
        result = original(*args, **kwargs)
        count[0] += 1
        if count[0] >= 3:
            loop.call_soon_threadsafe(verified.set)
        return result

    monkeypatch.setattr(controls.store, "verify", observe_verify)

    def holder():
        with _CONFIG_WRITE_LOCK:
            held.set()
            assert release.wait(timeout=5)

    thread = threading.Thread(target=holder)
    thread.start()
    try:
        assert await asyncio.to_thread(held.wait, 2)
        before = controls.path.read_bytes()
        async with controls.client() as session:
            count[0] = 0
            verified.clear()
            pending = asyncio.create_task(
                session.call_tool("set_repeater_mode", {"mode": "forward"})
            )
            await asyncio.wait_for(verified.wait(), 2)
            assert controls.store.revoke(controls.tokens["read_write"]["token_info"]["id"])
            release.set()
            result = await asyncio.wait_for(pending, 3)
        assert result.is_error and result.content[0].text == "forbidden"
        assert controls.path.read_bytes() == before and not controls.reloads
    finally:
        release.set()
        await asyncio.to_thread(thread.join, 3)
        assert not thread.is_alive()


@pytest.mark.asyncio
async def test_patch_schemas_do_not_advertise_rejected_null_values(controls):
    async with controls.client() as session:
        tools = {tool.name: tool for tool in (await session.list_tools()).tools}
    for name in ("update_repeater_settings", "update_radio_settings", "set_duty_cycle"):
        schema = tools[name].input_schema
        settings = schema["properties"]["settings"]
        if "$ref" in settings:
            settings = schema["$defs"][settings["$ref"].rsplit("/", 1)[1]]
        assert settings["additionalProperties"] is False
        for field in settings["properties"].values():
            assert '"type": "null"' not in json.dumps(field)
            assert "default" not in field


@pytest.mark.asyncio
async def test_both_token_types_execute_through_actual_loopback_http_socket(controls):
    import socket
    from repeater.mcp.service import EmbeddedServer
    import uvicorn

    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.setblocking(False)
    port = listener.getsockname()[1]
    resource = f"http://127.0.0.1:{port}/mcp"
    configuration = copy.deepcopy(controls.config)
    configuration["mcp"].update(host="127.0.0.1", port=port, public_url=resource)
    settings = parse_settings(configuration)
    application = MCPApplication(
        controls.daemon, settings, controls.store, controls.app.auth_lane, controls.runtime
    )
    server = EmbeddedServer(
        uvicorn.Config(
            application.app,
            access_log=False,
            log_config=None,
            log_level="critical",
            proxy_headers=False,
            timeout_graceful_shutdown=1,
        )
    )
    serving = asyncio.create_task(server.serve(sockets=[listener]))
    tokens = {
        access: controls.store.issue(access, resource, access=access)
        for access in ("read_only", "read_write")
    }
    try:

        async def ready():
            while not server.started:
                assert not serving.done()
                await asyncio.sleep(0.005)

        await asyncio.wait_for(ready(), 3)
        for access, issued in tokens.items():
            async with httpx2.AsyncClient(
                headers={"Authorization": f"Bearer {issued['token']}"}
            ) as http:
                async with streamable_http_client(resource, http_client=http) as (read, write):
                    async with ClientSession(read, write, read_timeout_seconds=3) as session:
                        await session.discover()
                        listed = {tool.name for tool in (await session.list_tools()).tools}
                        assert bool(listed & WRITE_TOOLS) is (access == "read_write")
                        result = await session.call_tool("set_repeater_mode", {"mode": "monitor"})
                        assert result.is_error is (access == "read_only")
        assert yaml.safe_load(controls.path.read_text())["repeater"]["mode"] == "monitor"
        assert controls.store.revoke(tokens["read_write"]["token_info"]["id"])
        async with httpx2.AsyncClient() as http:
            denied = await http.post(
                resource,
                headers={"Authorization": f"Bearer {tokens['read_write']['token']}"},
                json={},
            )
            assert denied.status_code == 401
            controls.now[0] = tokens["read_only"]["token_info"]["expires_at"]
            expired = await http.post(
                resource,
                headers={"Authorization": f"Bearer {tokens['read_only']['token']}"},
                json={},
            )
            assert expired.status_code == 401
    finally:
        server.should_exit = True
        await asyncio.wait_for(serving, 3)
        listener.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("auth_delay", [0, 0.4])
async def test_http_write_deadline_preserves_unknown_outcome(controls, monkeypatch, auth_delay):
    """Include HTTP authentication time, not just the later runtime budget."""
    settings = replace(
        controls.app.settings,
        limits=replace(controls.app.settings.limits, request_timeout_seconds=1),
    )
    controls.app.settings = controls.app.app.settings = controls.runtime.settings = settings
    controls.runtime.lane.timeout = 1
    controls.config["repeater"]["mode"] = "monitor"
    entered, release = asyncio.Event(), asyncio.Event()
    calls = []

    async def send_advert(*, advert_kind):
        calls.append(advert_kind)
        entered.set()
        await release.wait()
        return True

    controls.daemon.send_advert = send_advert
    original_verify = controls.store.verify
    delay_next = threading.Event()

    def verify(*args, **kwargs):
        if delay_next.is_set():
            delay_next.clear()
            time.sleep(auth_delay)
        return original_verify(*args, **kwargs)

    monkeypatch.setattr(controls.store, "verify", verify)
    try:
        async with controls.client() as session:
            delay_next.set()
            result = public_result(await session.call_tool("send_advert", {"mode": "direct"}))
            assert entered.is_set()
            assert result["status"] == "unknown"
            assert result["error_code"] == "outcome_unknown"
            assert controls.runtime.lane.active_count == 1
            assert calls == ["direct"]
    finally:
        release.set()

        async def drained():
            while controls.runtime.lane.active_count or controls.runtime.lane.pending_count:
                await asyncio.sleep(0.005)

        await asyncio.wait_for(drained(), 3)


@pytest.mark.asyncio
async def test_shutdown_reclaims_store_after_tool_admission_without_blocking_loop(
    controls, monkeypatch
):
    from repeater.mcp.service import MCPService
    from repeater.mcp.workers import WorkerError

    entered, release = threading.Event(), threading.Event()
    original = controls.store._check_anchors
    controls.runtime.lane.timeout = 1
    before = controls.path.read_bytes()

    def pause_store():
        if threading.current_thread().name.startswith("mcp-monitoring"):
            entered.set()
            assert release.wait(4)
        return original()

    monkeypatch.setattr(controls.store, "_check_anchors", pause_store)
    service = MCPService(controls.daemon, controls.app.settings)
    service.store, service.runtime = controls.store, controls.runtime
    watchdog = threading.Timer(2.2, release.set)
    ticks = []

    async def pulse():
        while True:
            ticks.append(time.monotonic())
            await asyncio.sleep(0.01)

    heartbeat = asyncio.create_task(pulse())
    try:
        async with controls.client() as session:
            pending = asyncio.create_task(
                session.call_tool("set_repeater_mode", {"mode": "forward"})
            )
            assert await asyncio.to_thread(entered.wait, 2)
            watchdog.start()
            await asyncio.sleep(0.03)
            with pytest.raises(WorkerError, match="shutdown_timeout"):
                await service.stop()
            await asyncio.gather(pending, return_exceptions=True)

            async def reclaimed():
                while controls.runtime.lane.active_count or not controls.store._closed:
                    await asyncio.sleep(0.005)

            await asyncio.wait_for(reclaimed(), 3)
        gaps = [end - start for start, end in zip(ticks, ticks[1:])]
        assert max(gaps, default=0) < 0.15
        assert controls.store._closed
        assert controls.path.read_bytes() == before
        assert not controls.reloads
        # Reopen the actual lifetime owner, not merely its metadata-only handle.
        replacement = MCPTokenStore(controls.store.directory, lambda: "synthetic-only-secret")
        replacement.close()
    finally:
        release.set()
        watchdog.cancel()
        if watchdog.ident is not None:
            await asyncio.to_thread(watchdog.join, 2)
        heartbeat.cancel()
        await asyncio.gather(heartbeat, return_exceptions=True)

        async def settled_close():
            try:
                await controls.runtime.lane.close()
            except WorkerError as error:
                assert error.code == "shutdown_timeout"
                assert controls.runtime.lane.active_count == 0
                controls.runtime.lane._executor.shutdown(wait=True)

        monkeypatch.setattr(controls.runtime, "close", settled_close)
