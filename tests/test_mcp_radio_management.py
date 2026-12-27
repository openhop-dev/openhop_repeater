"""Native radio administration: real SDK/authority/persistence, no hardware I/O."""

import copy
import json
from types import SimpleNamespace

import cherrypy
import pytest
import pytest_asyncio
import yaml

from repeater.radio_configuration import RadioTopologyService
from repeater.config_manager import ConfigManager
from tests.test_mcp_controls import controls as controls, public_result
from tests.test_mcp_radio_diagnostics import CacheOnlyRadio
from repeater.web.api_endpoints import APIEndpoints


@pytest_asyncio.fixture
async def tcp_controls(controls):
    controls.config["radio_type"] = "modem_tcp"
    controls.config["modem_tcp"] = {
        "host": "192.0.2.10",
        "port": 5055,
        "token": "private-radio-auth-marker",
    }
    controls.path.write_text(yaml.safe_dump(controls.config))
    controls.runtime.radio_configuration = RadioTopologyService(controls.daemon)
    return controls


async def apply_changes(session, operations):
    preview = public_result(
        await session.call_tool(
            "preview_radio_changes",
            {
                "operations": operations,
            },
        )
    )["data"]
    return public_result(
        await session.call_tool(
            "apply_radio_changes",
            {
                "expected_revision": preview["revision"],
                "operations": operations,
            },
        )
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("settings", "expected"),
    [
        ({"en_pin": 26}, {"en_pin": 26}),
        ({"en_pins": [0]}, {"en_pins": [0]}),
        ({"en_pin": 26, "en_pins": [0]}, {"en_pins": [0]}),
        ({"en_pin": 26, "en_pins": []}, {"en_pin": 26}),
    ],
)
async def test_add_sx1262_radio_writes_one_enable_pin_setting(controls, settings, expected):
    async with controls.client() as session:
        result = await apply_changes(
            session,
            [
                {
                    "action": "add",
                    "id": "second",
                    "radio_type": "sx1262",
                    "sx1262": {"cs_id": 1, **settings},
                },
            ],
        )
        assert result["saved"] is True

    saved = yaml.safe_load(controls.path.read_text())
    assert saved["radios"][1]["sx1262"] == {"cs_id": 1, **expected}


@pytest.mark.asyncio
async def test_read_only_inspects_saved_and_loaded_radios_without_secrets(controls):
    before = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        result = public_result(await session.call_tool("get_radio_configuration"))
    data = result["data"]
    assert result["data_source"] == "configuration"
    assert data["revision"].startswith("radio-config-")
    assert data["saved"]["default_radio_id"] == "radio0"
    assert data["saved"]["radios"][0]["id"] == "radio0"
    assert data["loaded"] == data["saved"]
    assert data["restart_required"] is False
    assert data["loaded_basis"] == "daemon-configuration-not-hardware-readback"
    assert "synthetic-only-secret" not in json.dumps(result)
    assert "security" not in json.dumps(result)
    assert controls.path.read_bytes() == before
    assert not controls.retunes and not controls.reloads and not controls.adverts


@pytest.mark.asyncio
async def test_read_only_previews_complete_bridge_change_without_mutation(tcp_controls):
    fixture = tcp_controls
    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)
    operations = [
        {
            "action": "add",
            "id": "backhaul",
            "radio_type": "modem_tcp",
            "modem_tcp": {"host": "192.0.2.20", "port": 5055},
        },
        {"action": "set_default", "id": "backhaul"},
        {
            "action": "configure_fabric",
            "settings": {
                "tx_mode": "bridge",
                "repeat_on_ingress": True,
                "origin_tx": "all",
            },
        },
    ]
    async with fixture.client("read_only") as session:
        initial = public_result(await session.call_tool("get_radio_configuration"))["data"]
        result = public_result(
            await session.call_tool(
                "preview_radio_changes",
                {"operations": operations},
            )
        )["data"]
    assert result["revision"] == initial["revision"]
    assert result["proposed"]["default_radio_id"] == "backhaul"
    assert [row["id"] for row in result["proposed"]["radios"]] == ["radio0", "backhaul"]
    assert result["proposed"]["fabric"]["origin_tx"] == "all"
    assert result["restart_required"] is True
    assert "private-radio-auth-marker" not in json.dumps(result)
    assert fixture.path.read_bytes() == before and fixture.config == memory
    assert not fixture.retunes and not fixture.reloads and not fixture.adverts


@pytest.mark.asyncio
async def test_apply_stages_radios_without_live_changes_and_survives_unrelated_saves(tcp_controls):
    fixture = tcp_controls
    loaded = copy.deepcopy(fixture.config)
    operations = [
        {
            "action": "add",
            "id": "backhaul",
            "radio_type": "modem_tcp",
            "modem_tcp": {"host": "192.0.2.20", "port": 5055},
        },
        {"action": "configure_fabric", "settings": {"tx_mode": "bridge"}},
    ]
    async with fixture.client() as session:
        preview = public_result(
            await session.call_tool(
                "preview_radio_changes",
                {"operations": operations},
            )
        )["data"]
        result = public_result(
            await session.call_tool(
                "apply_radio_changes",
                {
                    "expected_revision": preview["revision"],
                    "operations": operations,
                },
            )
        )
        assert result["status"] == "saved" and result["saved"] is True
        assert result["applied"] is False and result["restart_required"] is True
        assert result["revision"] != preview["revision"]
        assert fixture.config == loaded
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert len(state["saved"]["radios"]) == 2 and len(state["loaded"]["radios"]) == 1
        assert state["restart_required"] is True
        duty = public_result(
            await session.call_tool(
                "set_duty_cycle",
                {
                    "settings": {"enforcement_enabled": False},
                },
            )
        )
        assert duty["saved"] is True
        stale = await session.call_tool(
            "apply_radio_changes",
            {
                "expected_revision": preview["revision"],
                "operations": operations,
            },
        )
        assert stale.is_error and stale.content[0].text == "configuration_changed"
    peer = ConfigManager(str(fixture.path), fixture.config, fixture.daemon)
    assert peer.update_and_save({"repeater": {"owner_info": "Updated public owner"}})["saved"]
    saved = yaml.safe_load(fixture.path.read_text())
    assert [row["id"] for row in saved["radios"]] == ["radio0", "backhaul"]
    assert saved["fabric"]["tx_mode"] == "bridge"
    assert saved["duty_cycle"]["enforcement_enabled"] is False
    assert saved["radios"][0]["modem_tcp"]["token"] == "private-radio-auth-marker"
    assert saved["radios"][1]["modem_tcp"]["token"] == ""
    assert "radios" not in fixture.config and fixture.config.get("fabric") == loaded.get("fabric")
    assert not fixture.retunes and not fixture.adverts


@pytest.mark.asyncio
async def test_rename_updates_default_aliases_but_not_unrelated_yaml_anchors(tcp_controls):
    fixture = tcp_controls
    original = {
        "id": "edge",
        "radio_id": "edge",
        "radio_type": "modem_tcp",
        "modem_tcp": {"host": "192.0.2.10", "token": "private-radio-auth-marker"},
    }
    fixture.config["radios"] = [original]
    fixture.config["unrelated_anchor"] = original
    fixture.config["fabric"] = {"default_radio": "edge", "default_radio_id": "edge"}
    fixture.path.write_text(yaml.safe_dump(fixture.config))
    fixture.runtime.radio_configuration = RadioTopologyService(fixture.daemon)
    operations = [{"action": "rename", "id": "edge", "new_id": "downlink"}]
    async with fixture.client() as session:
        preview = public_result(
            await session.call_tool(
                "preview_radio_changes",
                {
                    "operations": operations,
                },
            )
        )["data"]
        result = public_result(
            await session.call_tool(
                "apply_radio_changes",
                {
                    "expected_revision": preview["revision"],
                    "operations": operations,
                },
            )
        )
    assert result["saved"] is True and result["configuration"]["default_radio_id"] == "downlink"
    saved = yaml.safe_load(fixture.path.read_text())
    assert saved["radios"][0]["id"] == saved["radios"][0]["radio_id"] == "downlink"
    assert saved["fabric"]["default_radio"] == saved["fabric"]["default_radio_id"] == "downlink"
    assert saved["unrelated_anchor"]["id"] == "edge"
    assert fixture.config["radios"][0]["id"] == "edge"
    assert saved["radios"][0]["modem_tcp"]["token"] == "private-radio-auth-marker"


@pytest.mark.asyncio
async def test_remove_radio_validates_final_default_and_refuses_last_radio(tcp_controls):
    fixture = tcp_controls
    async with fixture.client() as session:
        await apply_changes(
            session,
            [
                {
                    "action": "add",
                    "id": "backhaul",
                    "radio_type": "modem_tcp",
                    "modem_tcp": {"host": "192.0.2.20"},
                },
            ],
        )
        before = fixture.path.read_bytes()
        invalid = await session.call_tool(
            "preview_radio_changes",
            {
                "operations": [{"action": "remove", "id": "radio0"}],
            },
        )
        assert invalid.is_error
        assert fixture.path.read_bytes() == before
        result = await apply_changes(
            session,
            [
                {"action": "remove", "id": "radio0"},
                {"action": "set_default", "id": "backhaul"},
            ],
        )
        assert [row["id"] for row in result["configuration"]["radios"]] == ["backhaul"]
        before = fixture.path.read_bytes()
        invalid = await session.call_tool(
            "preview_radio_changes",
            {
                "operations": [{"action": "remove", "id": "backhaul"}],
            },
        )
        assert invalid.is_error
        assert fixture.path.read_bytes() == before


@pytest.mark.asyncio
async def test_restore_loaded_discards_only_pending_radio_changes(tcp_controls):
    fixture = tcp_controls
    async with fixture.client() as session:
        await apply_changes(
            session,
            [
                {
                    "action": "add",
                    "id": "backhaul",
                    "radio_type": "modem_tcp",
                    "modem_tcp": {"host": "192.0.2.20"},
                },
            ],
        )
        assert fixture.manager.update_and_save({"repeater": {"node_name": "New public name"}})[
            "saved"
        ]
        result = await apply_changes(session, [{"action": "restore_loaded"}])
        assert result["saved"] is True and result["restart_required"] is False
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert state["loaded"] == state["saved"]
    saved = yaml.safe_load(fixture.path.read_text())
    assert "radios" not in saved and saved["repeater"]["node_name"] == "New public name"
    assert saved["modem_tcp"]["token"] == "private-radio-auth-marker"
    # A discard must clear the guard before normal radio edits can resume.
    assert fixture.manager.update_and_save({"radio": {"tx_power": 12}}, live_update=False)["saved"]


@pytest.mark.asyncio
async def test_reuse_stored_tcp_connection_by_reference_without_secret_readback(controls):
    fixture = controls
    fixture.config["sx1262"] = {
        "bus_id": 0,
        "cs_id": 0,
        "cs_pin": 8,
        "reset_pin": 25,
        "busy_pin": 24,
        "irq_pin": 26,
        "txen_pin": -1,
        "rxen_pin": -1,
    }
    fixture.config["modem_tcp"] = {
        "host": "192.0.2.20",
        "port": 5055,
        "token": "stored-tcp-auth-marker",
    }
    fixture.config["sensors"] = {
        "definitions": [
            {
                "type": "openhop_modem",
                "name": "HTTP statistics",
                "settings": {"url": "http://192.0.2.30/api/stats", "password": "http-basic-marker"},
            }
        ]
    }
    fixture.path.write_text(yaml.safe_dump(fixture.config))
    fixture.runtime.radio_configuration = RadioTopologyService(fixture.daemon)
    async with fixture.client() as session:
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert len(state["connections"]) == 1
        connection = state["connections"][0]
        assert connection["radio_type"] == "modem_tcp" and connection["credential_present"] is True
        assert connection["host"] == "192.0.2.20" and connection["port"] == 5055
        assert all(
            value not in json.dumps(state)
            for value in (
                "stored-tcp-auth-marker",
                "http-basic-marker",
                "synthetic-only-secret",
            )
        )
        result = await apply_changes(
            session,
            [
                {
                    "action": "add",
                    "id": "backhaul",
                    "radio_type": "modem_tcp",
                    "connection_ref": connection["ref"],
                }
            ],
        )
        assert result["saved"] is True
        before = fixture.path.read_bytes()
        mismatch = await session.call_tool(
            "preview_radio_changes",
            {
                "operations": [
                    {
                        "action": "add",
                        "id": "wrong-device",
                        "radio_type": "modem_tcp",
                        "connection_ref": connection["ref"],
                        "modem_tcp": {"host": "192.0.2.99"},
                    }
                ]
            },
        )
        assert mismatch.is_error and mismatch.content[0].text == "credential_endpoint_mismatch"
        assert fixture.path.read_bytes() == before
    saved = yaml.safe_load(fixture.path.read_text())
    assert saved["radios"][1]["modem_tcp"]["token"] == "stored-tcp-auth-marker"
    assert "stored-tcp-auth-marker" not in json.dumps(result)


@pytest.mark.asyncio
async def test_native_rf_changes_remain_saved_only_without_promoting_legacy_layout(tcp_controls):
    fixture = tcp_controls
    async with fixture.client() as session:
        result = public_result(
            await session.call_tool(
                "update_radio_settings",
                {
                    "settings": {"tx_power": 18},
                },
            )
        )
        assert result["saved"] is True and result["applied"] is False
        assert fixture.config["radio"]["tx_power"] == 14
        assert "radios" not in yaml.safe_load(fixture.path.read_text())
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert state["saved"]["radios"][0]["radio"]["tx_power"] == 18
        assert state["loaded"]["radios"][0]["radio"]["tx_power"] == 14
        await apply_changes(
            session,
            [
                {
                    "action": "update",
                    "id": "radio0",
                    "radio": {"tx_power": 17},
                }
            ],
        )
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert state["saved"]["radios"][0]["radio"]["tx_power"] == 17
        assert state["loaded"]["radios"][0]["radio"]["tx_power"] == 14
    assert not fixture.retunes


@pytest.mark.asyncio
async def test_credential_only_saved_change_requires_restart_without_disclosing_it(tcp_controls):
    fixture = tcp_controls
    changed = yaml.safe_load(fixture.path.read_text())
    changed["modem_tcp"]["token"] = "rotated-private-device-token"
    fixture.path.write_text(yaml.safe_dump(changed))
    async with fixture.client("read_only") as session:
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
    assert state["restart_required"] is True
    assert "rotated-private-device-token" not in json.dumps(state)
    assert "private-radio-auth-marker" not in json.dumps(state)


@pytest.mark.asyncio
async def test_native_read_only_diagnostics_discovers_and_reads_loaded_cache(controls):
    controls.daemon.dispatcher = SimpleNamespace(radio=CacheOnlyRadio())
    before = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        tools = {tool.name: tool for tool in (await session.list_tools()).tools}
        assert "get_radio_diagnostics" in tools
        assert tools["get_radio_diagnostics"].annotations.read_only_hint is True
        result = public_result(
            await session.call_tool(
                "get_radio_diagnostics",
                {
                    "radio_id": "radio0",
                    "limit": 1,
                },
            )
        )
        assert result["data_source"] == "runtime-cache+sqlite"
        assert result["data"]["radios"][0]["radio_id"] == "radio0"
        assert result["data"]["radios"][0]["runtime"]["counters"]["driver_crc_errors"] == 7
        invalid = await session.call_tool("get_radio_diagnostics", {"radio_id": "pending"})
        assert invalid.is_error and invalid.content[0].text == "invalid_arguments"
    assert controls.path.read_bytes() == before
    assert not controls.retunes and not controls.adverts and not controls.reloads


@pytest.mark.asyncio
async def test_topology_preview_rejects_unsupported_rf_bandwidth(tcp_controls):
    before = tcp_controls.path.read_bytes()
    async with tcp_controls.client("read_only") as session:
        result = await session.call_tool(
            "preview_radio_changes",
            {
                "operations": [
                    {
                        "action": "update",
                        "id": "radio0",
                        "radio": {"bandwidth": 63000},
                    }
                ]
            },
        )
    assert result.is_error
    assert result.content[0].text == "invalid_radio_configuration"
    assert tcp_controls.path.read_bytes() == before


def owner_api(fixture, monkeypatch, body):
    api = APIEndpoints.__new__(APIEndpoints)
    api.config = fixture.config
    api.config_manager = fixture.manager
    api._config_path = str(fixture.path)
    api.daemon_instance = fixture.daemon
    api._set_cors_headers = lambda: None
    api._require_post = lambda: None
    api._resolve_optional_request_user = lambda: {"username": "synthetic-owner"}
    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="POST", json=body))
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(status=200))
    return api


@pytest.mark.asyncio
async def test_owner_rf_update_cannot_modify_loaded_state_while_native_change_pending(
    tcp_controls, monkeypatch
):
    fixture = tcp_controls
    async with fixture.client() as session:
        await apply_changes(
            session, [{"action": "update", "id": "radio0", "radio": {"tx_power": 18}}]
        )
    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)
    api = owner_api(fixture, monkeypatch, {"tx_power": 17})
    result = api.update_radio_config()
    assert result["success"] is False and result["error_code"] == "pending_radio_configuration"
    assert cherrypy.response.status == 409
    assert fixture.config == memory and fixture.path.read_bytes() == before
    assert not fixture.retunes


@pytest.mark.asyncio
async def test_owner_duty_save_preserves_pending_topology_and_persists_its_own_edit(
    tcp_controls, monkeypatch
):
    fixture = tcp_controls
    async with fixture.client() as session:
        await apply_changes(
            session, [{"action": "update", "id": "radio0", "radio": {"tx_power": 18}}]
        )
    api = owner_api(
        fixture, monkeypatch, {"enforcement_enabled": False, "max_airtime_percent": 2.5}
    )
    result = api.update_duty_cycle_config()
    assert result["success"] is True
    saved = yaml.safe_load(fixture.path.read_text())
    assert saved["duty_cycle"]["enforcement_enabled"] is False
    assert saved["duty_cycle"]["max_airtime_per_minute"] == 1500
    assert saved["radio"]["tx_power"] == 18 and fixture.config["radio"]["tx_power"] == 14


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "body"),
    [
        ("config_import", {"config": {"fabric": {"tx_mode": "sticky"}}}),
        ("radio_frontend", {"fem_rx_gain": True}),
    ],
)
async def test_owner_radio_mutations_reject_pending_changes_before_handoff(
    tcp_controls, monkeypatch, method, body
):
    fixture = tcp_controls
    async with fixture.client() as session:
        await apply_changes(
            session, [{"action": "update", "id": "radio0", "radio": {"tx_power": 18}}]
        )
    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)
    api = owner_api(fixture, monkeypatch, body)
    result = getattr(api, method)()
    assert result.get("error_code") == "pending_radio_configuration"
    assert result["success"] is False and cherrypy.response.status == 409
    assert fixture.config == memory and fixture.path.read_bytes() == before
    assert not fixture.retunes


@pytest.mark.asyncio
async def test_discovery_exposes_only_implemented_action_specific_radio_fields(controls):
    async with controls.client("read_only") as session:
        tools = {tool.name: tool for tool in (await session.list_tools()).tools}
    schema = tools["preview_radio_changes"].input_schema
    assert "copy_from" not in json.dumps(schema)
    definitions = schema.get("$defs", {})
    rename = [
        item
        for item in definitions.values()
        if item.get("properties", {}).get("action", {}).get("const") == "rename"
    ]
    assert len(rename) == 1
    assert set(rename[0]["required"]) == {"action", "id", "new_id"}
    assert rename[0]["additionalProperties"] is False


@pytest.mark.asyncio
async def test_conflicting_persisted_id_aliases_are_rejected_without_mutation(tcp_controls):
    fixture = tcp_controls
    fixture.config["radios"] = [
        {
            "id": "edge",
            "radio_id": "different",
            "radio_type": "modem_tcp",
        }
    ]
    fixture.path.write_text(yaml.safe_dump(fixture.config))
    before = fixture.path.read_bytes()
    async with fixture.client("read_only") as session:
        result = await session.call_tool(
            "preview_radio_changes",
            {
                "operations": [{"action": "set_default", "id": "edge"}],
            },
        )
    assert result.is_error and result.content[0].text == "invalid_radio_configuration"
    assert fixture.path.read_bytes() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("encoding", ["decimal", "hex"])
async def test_duplicate_spi_identity_uses_factory_numeric_values_not_yaml_spelling(
    controls, encoding
):
    hardware = copy.deepcopy(controls.config["sx1262"])
    controls.config["sx1262"] = {
        key: hex(value) if encoding == "hex" and value >= 0 else str(value)
        for key, value in hardware.items()
    }
    controls.path.write_text(yaml.safe_dump(controls.config))
    before = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        result = await session.call_tool(
            "preview_radio_changes",
            {
                "operations": [
                    {
                        "action": "add",
                        "id": "same-hardware",
                        "radio_type": "sx1262",
                        "sx1262": hardware,
                    }
                ]
            },
        )
    assert result.is_error and result.content[0].text == "duplicate_radio_endpoint"
    assert controls.path.read_bytes() == before


@pytest.mark.asyncio
async def test_ch341_endpoint_identity_resolves_factory_aliases_and_hex(controls):
    controls.config["radio_type"] = "sx1262_ch341"
    controls.config["ch341"] = {
        "vid": "0x1a86",
        "pid": "0x5512",
        "device_address": "2",
        "serial": " fake ",
    }
    controls.path.write_text(yaml.safe_dump(controls.config))
    before = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        result = await session.call_tool(
            "preview_radio_changes",
            {
                "operations": [
                    {
                        "action": "add",
                        "id": "same-adapter",
                        "radio_type": "sx1262_ch341",
                        "ch341": {
                            "vid": 0x1A86,
                            "pid": 0x5512,
                            "address": 2,
                            "serial_number": "fake",
                        },
                    }
                ]
            },
        )
    assert result.is_error and result.content[0].text == "duplicate_radio_endpoint"
    assert controls.path.read_bytes() == before


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [0x08B5, 0x08A3, "none", None])
async def test_add_sx1262_radio_preserves_register_patch(controls, value):
    async with controls.client() as session:
        result = await apply_changes(
            session,
            [
                {
                    "action": "add",
                    "id": "second",
                    "radio_type": "sx1262",
                    "sx1262": {"cs_id": 1, "register_patch": value},
                }
            ],
        )
    assert result["saved"] is True
    saved = yaml.safe_load(controls.path.read_text())
    assert saved["radios"][1]["sx1262"]["register_patch"] == value


@pytest.mark.parametrize("value", [2211.0, 2229.0, True, 0x08A4])
def test_topology_rejects_invalid_register_patch_before_hardware(value):
    from repeater.radio_configuration import RadioConfigurationError

    with pytest.raises(RadioConfigurationError, match="invalid_radio_configuration"):
        RadioTopologyService._validate({"sx1262": {"register_patch": value}})
