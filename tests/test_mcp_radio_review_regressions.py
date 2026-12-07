"""Review regressions through native SDK and owner paths; synthetic radios only."""

import copy
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import cherrypy
import pytest
import yaml
from openhop_core.rf_fabric import FabricRadio

from repeater.config import _merge_radio_entry, get_radio_for_board
from repeater.data_acquisition.glass_handler import GlassHandler
from repeater.handler_helpers.mesh_cli import MeshCLI
from repeater.main import RepeaterDaemon
from repeater.radio_configuration import MAX_CONFIG_BYTES, RadioTopologyService

from tests.test_mcp_activity import read_history
from tests.test_mcp_controls import controls as controls, public_result
from tests.test_mcp_radio_diagnostics import CacheOnlyRadio
from tests.test_mcp_radio_management import (
    apply_changes,
    owner_api,
    tcp_controls as tcp_controls,
)


@pytest.mark.asyncio
async def test_supported_owner_rf_edit_is_the_loaded_basis_for_native_stage_and_restore(
    tcp_controls,
):
    fixture = tcp_controls
    update = fixture.manager.update_and_save({"radio": {"bandwidth": 125000}})
    assert update["saved"] and update["live_updated"]
    assert len(fixture.retunes) == 1
    loaded = copy.deepcopy(fixture.config)

    async with fixture.client() as session:
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert state["loaded"]["radios"][0]["radio"]["bandwidth"] == 125000
        assert state["restart_required"] is False
        saved = await apply_changes(
            session,
            [
                {
                    "action": "add",
                    "id": "second",
                    "radio_type": "modem_tcp",
                    "modem_tcp": {"host": "192.0.2.20"},
                }
            ],
        )
        assert saved["saved"] and saved["restart_required"]
        fixture.config["mesh"] = {"default_region": "synthetic-only"}
        assert fixture.manager.save_to_file() is True
        assert len(yaml.safe_load(fixture.path.read_text())["radios"]) == 2
        restored = await apply_changes(session, [{"action": "restore_loaded"}])
        assert restored["saved"] and restored["restart_required"] is False
        fresh = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert fresh["loaded"] == fresh["saved"]

    disk = yaml.safe_load(fixture.path.read_text())
    assert disk["radio"]["bandwidth"] == 125000
    assert fixture.config["radio"] == loaded["radio"]
    assert disk["mesh"]["default_region"] == "synthetic-only"
    assert len(fixture.retunes) == 1  # Only the initial, explicitly requested owner edit.
    assert not fixture.adverts and not fixture.reloads


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "missing",
    [
        "radio",
        "frequency",
        "tx_power",
        "spreading_factor",
        "bandwidth",
        "coding_rate",
        "preamble_length",
    ],
)
async def test_sx1262_requires_complete_effective_rf_before_preview_or_save(tcp_controls, missing):
    fixture = tcp_controls
    if missing == "radio":
        fixture.config.pop("radio")
    else:
        fixture.config["radio"].pop(missing)
    fixture.path.write_text(yaml.safe_dump(fixture.config))
    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)
    operations = [
        {
            "action": "add",
            "id": "native",
            "radio_type": "sx1262",
            "sx1262": copy.deepcopy(fixture.config["sx1262"]),
        }
    ]
    async with fixture.client() as session:
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        for name, arguments in (
            ("preview_radio_changes", {"operations": operations}),
            (
                "apply_radio_changes",
                {"operations": operations, "expected_revision": state["revision"]},
            ),
        ):
            result = await session.call_tool(name, arguments)
            assert result.is_error and result.content[0].text == "invalid_radio_configuration"
    assert fixture.path.read_bytes() == before and fixture.config == memory
    assert not fixture.retunes and not fixture.reloads and not fixture.adverts


@pytest.mark.asyncio
async def test_sx1262_explicit_complete_rf_survives_real_factory_argument_projection(
    tcp_controls, monkeypatch
):
    fixture = tcp_controls
    air = copy.deepcopy(fixture.config.pop("radio"))
    fixture.path.write_text(yaml.safe_dump(fixture.config))
    constructed = []

    def fake_hardware(**fields):
        constructed.append(fields)
        return SimpleNamespace()  # Never instantiate the actual driver or begin RF.

    monkeypatch.setitem(
        sys.modules,
        "openhop_core.hardware.sx1262_wrapper",
        SimpleNamespace(SX1262Radio=fake_hardware),
    )
    async with fixture.client() as session:
        result = await apply_changes(
            session,
            [
                {
                    "action": "add",
                    "id": "native",
                    "radio_type": "sx1262",
                    "sx1262": copy.deepcopy(fixture.config["sx1262"]),
                    "radio": air,
                }
            ],
        )
    assert result["saved"] and result["restart_required"] and result["applied"] is False
    assert constructed == []  # Inspection, preview and save did not touch hardware.
    saved = yaml.safe_load(fixture.path.read_text())
    get_radio_for_board(_merge_radio_entry(saved, saved["radios"][1]))
    assert len(constructed) == 1
    assert all(constructed[0][key] == value for key, value in air.items())
    assert not fixture.retunes and not fixture.reloads and not fixture.adverts


@pytest.mark.asyncio
async def test_owner_cad_rejects_pending_native_changes_before_hardware_or_config_mutation(
    tcp_controls, monkeypatch
):
    fixture = tcp_controls
    calls = []
    fixture.daemon.radio.set_custom_cad_thresholds = lambda **fields: calls.append(
        ("thresholds", fields)
    )
    fixture.daemon.radio.set_custom_cad_symbol_num = lambda value: calls.append(("symbols", value))
    async with fixture.client() as session:
        result = await apply_changes(
            session,
            [
                {
                    "action": "update",
                    "id": "radio0",
                    "radio": {"tx_power": 18},
                }
            ],
        )
        assert result["saved"] and result["restart_required"]
    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)
    api = owner_api(fixture, monkeypatch, {"peak": 25, "min_val": 10, "cad_symbol_num": 4})
    rejected = api.save_cad_settings()
    assert rejected.get("error_code") == "pending_radio_configuration"
    assert rejected["success"] is False and cherrypy.response.status == 409
    assert calls == []
    assert fixture.config == memory and fixture.path.read_bytes() == before
    fixture.config["mesh"] = {"default_region": "synthetic-only"}
    assert fixture.manager.save_to_file() is True
    assert yaml.safe_load(fixture.path.read_text())["radio"]["tx_power"] == 18


@pytest.mark.asyncio
async def test_owner_cad_remains_available_without_pending_native_change(tcp_controls, monkeypatch):
    fixture = tcp_controls
    calls = []
    fixture.daemon.radio.set_custom_cad_thresholds = lambda **fields: calls.append(
        ("thresholds", fields)
    )
    fixture.daemon.radio.set_custom_cad_symbol_num = lambda value: calls.append(("symbols", value))
    api = owner_api(fixture, monkeypatch, {"peak": 25, "min_val": 10, "cad_symbol_num": 4})
    result = api.save_cad_settings()
    assert result["success"] is True
    assert calls == [("thresholds", {"peak": 25, "min_val": 10}), ("symbols", 4)]
    assert yaml.safe_load(fixture.path.read_text())["radio"]["cad"] == {
        "peak_threshold": 25,
        "min_threshold": 10,
        "symbol_num": 4,
    }


@pytest.mark.asyncio
async def test_explicit_string_null_radio_id_is_never_coerced_to_default(tcp_controls):
    fixture = tcp_controls
    fixture.daemon.dispatcher = SimpleNamespace(radio=CacheOnlyRadio())
    fixture.daemon.radio_stack_meta = {"radio_ids": ["radio0"], "default_radio": "radio0"}
    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)

    async with fixture.client() as session:
        rejected_update = await session.call_tool(
            "update_radio_settings",
            {"radio_id": "null", "settings": {"tx_power": 18}},
        )
        assert rejected_update.is_error and rejected_update.content[0].text == "invalid_arguments"

        rejected_diag = await session.call_tool("get_radio_diagnostics", {"radio_id": "null"})
        assert rejected_diag.is_error and rejected_diag.content[0].text == "invalid_arguments"

        rejected_caps = await session.call_tool("get_radio_capabilities", {"radio_id": "null"})
        assert rejected_caps.is_error and rejected_caps.content[0].text == "invalid_arguments"

        assert fixture.path.read_bytes() == before and fixture.config == memory

        # Explicit JSON null and omitted radio_id still select default / all radios.
        diag_null = public_result(
            await session.call_tool("get_radio_diagnostics", {"radio_id": None})
        )["data"]
        assert diag_null["requested_radio_id"] is None
        assert [row["radio_id"] for row in diag_null["radios"]] == ["radio0"]

        caps_omitted = public_result(await session.call_tool("get_radio_capabilities", {}))["data"]
        assert caps_omitted["requested_radio_id"] is None
        assert [row["radio_id"] for row in caps_omitted["radios"]] == ["radio0"]

        updated_null = public_result(
            await session.call_tool(
                "update_radio_settings",
                {"radio_id": None, "settings": {"tx_power": 18}},
            )
        )
        assert updated_null["status"] == "saved" and updated_null["saved"] is True

    entries = read_history(fixture)
    assert len(entries) == 2
    assert entries[0]["tool"] == "update_radio_settings"
    assert entries[0]["targets"] == ["radio0"] and entries[0]["status"] == "saved"
    assert entries[1]["tool"] == "update_radio_settings"
    # A literal ID is preserved for validation, but a rejected ID is not a target.
    assert entries[1]["targets"] == []
    assert entries[1]["status"] == "rejected"
    assert entries[1]["saved"] is False
    assert entries[1]["applied"] is False
    assert entries[1]["scheduled"] is False
    assert entries[1]["error_code"] == "invalid_arguments"


@pytest.mark.asyncio
async def test_explicit_string_null_radio_id_targets_literal_null_radio_when_configured(
    tcp_controls,
):
    fixture = tcp_controls
    fixture.config["radios"] = [
        {
            "id": "primary",
            "radio_type": "modem_tcp",
            "radio": {"frequency": 915000000, "bandwidth": 62500, "tx_power": 14},
            "modem_tcp": {"host": "192.0.2.10", "port": 5055},
        },
        {
            "id": "null",
            "radio_type": "modem_tcp",
            "radio": {"frequency": 906875000, "bandwidth": 125000, "tx_power": 15},
            "modem_tcp": {"host": "192.0.2.20", "port": 5055},
        },
    ]
    fixture.config["fabric"] = {"default_radio": "primary"}
    fabric_radio = FabricRadio(
        radios=[(CacheOnlyRadio(), "primary"), (CacheOnlyRadio(), "null")],
        default_radio_id="primary",
    )
    fixture.daemon.radio = fabric_radio
    fixture.daemon.dispatcher = SimpleNamespace(radio=fabric_radio)
    fixture.daemon.radio_stack_meta = {
        "radio_ids": ["primary", "null"],
        "default_radio": "primary",
    }
    fixture.path.write_text(yaml.safe_dump(fixture.config))
    fixture.runtime.radio_configuration = RadioTopologyService(fixture.daemon)

    async with fixture.client() as session:
        diag = public_result(
            await session.call_tool("get_radio_diagnostics", {"radio_id": "null"})
        )["data"]
        assert diag["requested_radio_id"] == "null"
        assert [row["radio_id"] for row in diag["radios"]] == ["null"]

        caps = public_result(
            await session.call_tool("get_radio_capabilities", {"radio_id": "null"})
        )["data"]
        assert caps["requested_radio_id"] == "null"
        assert [row["radio_id"] for row in caps["radios"]] == ["null"]

        saved = public_result(
            await session.call_tool(
                "update_radio_settings",
                {"radio_id": "null", "settings": {"tx_power": 19}},
            )
        )
        assert saved["status"] == "saved" and saved["saved"] is True

    disk = yaml.safe_load(fixture.path.read_text())
    by_id = {entry["id"]: entry for entry in disk["radios"]}
    assert by_id["null"]["radio"]["tx_power"] == 19
    assert by_id["primary"]["radio"]["tx_power"] == 14


@pytest.mark.asyncio
@pytest.mark.parametrize("with_manager", [True, False])
async def test_companion_name_sync_preserves_pending_mcp_radio_configuration(
    tcp_controls, with_manager
):
    fixture = tcp_controls
    fixture.config["identities"] = {
        "companions": [{"name": "field", "settings": {"node_name": "OldCompanion"}}],
        "room_servers": [{"name": "lobby"}],
    }
    fixture.path.write_text(yaml.safe_dump(fixture.config))
    fixture.runtime.radio_configuration = RadioTopologyService(fixture.daemon)

    async with fixture.client() as session:
        staged = await apply_changes(
            session,
            [
                {
                    "action": "add",
                    "id": "second",
                    "radio_type": "modem_tcp",
                    "modem_tcp": {"host": "192.0.2.20", "port": 5055},
                }
            ],
        )
        assert staged["saved"] and staged["restart_required"]

    daemon = RepeaterDaemon.__new__(RepeaterDaemon)
    daemon.config = fixture.config
    daemon.config_path = str(fixture.path)
    daemon.config_manager = fixture.manager if with_manager else None

    assert daemon._sync_companion_node_name_to_config("field", "NewCompanion") is True

    disk = yaml.safe_load(fixture.path.read_text())
    assert [entry["id"] for entry in disk["radios"]] == ["radio0", "second"]
    assert disk["identities"]["companions"][0]["settings"]["node_name"] == "NewCompanion"
    assert disk["identities"]["room_servers"] == [{"name": "lobby"}]
    assert fixture.config["identities"]["companions"][0]["settings"]["node_name"] == "NewCompanion"
    assert "radios" not in fixture.config

    async with fixture.client() as session:
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert state["restart_required"] is True
        assert [row["id"] for row in state["saved"]["radios"]] == ["radio0", "second"]


@pytest.mark.asyncio
@pytest.mark.parametrize("command", ["radio 906.875 250 11 5", "freq 906.875", "tx 20"])
async def test_mesh_cli_radio_edits_reject_pending_mcp_without_breaking_subsequent_saves(
    tcp_controls, command
):
    fixture = tcp_controls
    async with fixture.client() as session:
        staged = await apply_changes(
            session,
            [{"action": "update", "id": "radio0", "radio": {"tx_power": 18}}],
        )
        assert staged["saved"] and staged["restart_required"]

    cli = MeshCLI(str(fixture.path), fixture.config, fixture.manager)
    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)
    reply = cli._cmd_set(command)
    assert reply.startswith("Error:")
    assert fixture.config == memory
    assert fixture.path.read_bytes() == before

    # Subsequent unrelated saves (password, identity, CLI node name) must still succeed.
    fixture.config["repeater"]["security"]["admin_password"] = "rotated-secret"
    assert fixture.manager.save_to_file() is True
    fixture.config["identities"] = {
        "companions": [{"name": "c1", "settings": {"node_name": "Updated"}}]
    }
    assert fixture.manager.save_to_file() is True
    assert cli._cmd_set("name RenamedNode") == "OK"

    disk = yaml.safe_load(fixture.path.read_text())
    assert disk["radio"]["tx_power"] == 18
    assert disk["repeater"]["security"]["admin_password"] == "rotated-secret"
    assert disk["identities"]["companions"][0]["settings"]["node_name"] == "Updated"
    assert disk["repeater"]["node_name"] == "RenamedNode"
    assert fixture.config["radio"]["tx_power"] == 14


@pytest.mark.parametrize("command", ["radio 906.875 250 11 5", "freq 906.875", "tx 20"])
def test_mesh_cli_radio_edits_roll_back_in_memory_on_save_failure(tmp_path, command):
    cfg = {
        "repeater": {"node_name": "node"},
        "radio": {
            "frequency": 915000000,
            "bandwidth": 125000,
            "spreading_factor": 7,
            "coding_rate": 5,
            "tx_power": 14,
        },
        "mesh": {},
    }
    before_radio = copy.deepcopy(cfg["radio"])
    mgr = SimpleNamespace(
        config_path=str(tmp_path / "config.yaml"),
        save_to_file=MagicMock(return_value=False),
        live_update_daemon=MagicMock(),
    )
    cli = MeshCLI(str(tmp_path / "config.yaml"), cfg, mgr)
    assert cli._cmd_set(command) == "Error: Failed to save config"
    assert cfg["radio"] == before_radio


@pytest.mark.asyncio
async def test_glass_replace_radio_edit_rejects_pending_mcp_without_breaking_subsequent_saves(
    tcp_controls,
):
    fixture = tcp_controls
    async with fixture.client() as session:
        staged = await apply_changes(
            session,
            [{"action": "update", "id": "radio0", "radio": {"tx_power": 18}}],
        )
        assert staged["saved"] and staged["restart_required"]

    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)
    handler = GlassHandler(
        fixture.config, daemon_instance=fixture.daemon, config_manager=fixture.manager
    )
    ok, message = handler._apply_config_update(
        {"radio": {"frequency": 869525000, "tx_power": 20}}, merge_mode="replace"
    )
    assert ok is False
    assert "pending radio configuration" in message.lower()
    assert fixture.config == memory
    assert fixture.path.read_bytes() == before
    assert not fixture.retunes

    # Unrelated saves via save_to_file and Glass non-radio replace still succeed.
    fixture.config["repeater"]["security"]["admin_password"] = "glass-safe-pw"
    assert fixture.manager.save_to_file() is True

    ok_non_radio, _ = handler._apply_config_update(
        {"delays": {"tx_delay_factor": 1.75}}, merge_mode="replace"
    )
    assert ok_non_radio is True

    disk = yaml.safe_load(fixture.path.read_text())
    assert disk["radio"]["tx_power"] == 18
    assert disk["repeater"]["security"]["admin_password"] == "glass-safe-pw"
    assert disk["delays"]["tx_delay_factor"] == 1.75
    assert fixture.config["radio"]["tx_power"] == 14


def test_glass_replace_rolls_back_and_skips_live_update_on_save_failure(tmp_path):
    cfg = {"repeater": {"node_name": "Original"}}
    mgr = SimpleNamespace(
        config_path=str(tmp_path / "config.yaml"),
        save_to_file=MagicMock(return_value=False),
        live_update_daemon=MagicMock(return_value=True),
    )
    handler = GlassHandler(cfg, config_manager=mgr)
    ok, _ = handler._apply_config_update(
        {"repeater": {"node_name": "Mutated"}, "delays": {"tx_delay_factor": 2.0}},
        merge_mode="replace",
    )
    assert ok is False
    assert cfg == {"repeater": {"node_name": "Original"}}
    mgr.live_update_daemon.assert_not_called()


@pytest.mark.asyncio
async def test_config_export_overlays_pending_saved_radio_topology_and_redacts_secrets(
    tcp_controls, monkeypatch
):
    fixture = tcp_controls
    async with fixture.client() as session:
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        ref = state["connections"][0]["ref"]
        staged = await apply_changes(
            session,
            [
                {
                    "action": "update",
                    "id": "radio0",
                    "radio": {"tx_power": 18},
                },
                {
                    "action": "add",
                    "id": "second",
                    "radio_type": "modem_tcp",
                    "modem_tcp": {"host": "192.0.2.20", "port": 5055},
                },
            ],
        )
        assert staged["saved"] and staged["restart_required"]
        assert ref  # sanity check existing token source

    memory = copy.deepcopy(fixture.config)
    api = owner_api(fixture, monkeypatch, {})
    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="GET"))

    redacted_export = api.config_export()
    assert redacted_export["success"] is True
    exported_cfg = redacted_export["data"]["config"]
    assert [entry["id"] for entry in exported_cfg["radios"]] == ["radio0", "second"]
    assert exported_cfg["radios"][0]["radio"]["tx_power"] == 18
    assert exported_cfg["modem_tcp"]["token"] == "*** REDACTED ***"
    assert exported_cfg["radios"][0]["modem_tcp"]["token"] == "*** REDACTED ***"
    assert fixture.config == memory  # Loaded config in memory untouched.

    denied_export = api.config_export(include_secrets="true")
    assert denied_export["success"] is False
    assert denied_export["error_code"] == "owner_session_required"
    assert cherrypy.response.status == 403
    monkeypatch.setattr(
        cherrypy,
        "request",
        SimpleNamespace(
            method="GET",
            user={"auth_type": "jwt"},
            headers={"Authorization": "Bearer synthetic-owner-session"},
            params={},
        ),
    )
    cherrypy.response.status = 200
    full_export = api.config_export(include_secrets="true")
    assert full_export["success"] is True
    full_cfg = full_export["data"]["config"]
    assert [entry["id"] for entry in full_cfg["radios"]] == ["radio0", "second"]
    assert full_cfg["modem_tcp"]["token"] == "private-radio-auth-marker"
    assert full_cfg["radios"][0]["modem_tcp"]["token"] == "private-radio-auth-marker"

    # Once restored to loaded, export reflects loaded topology again.
    async with fixture.client() as session:
        restored = await apply_changes(session, [{"action": "restore_loaded"}])
        assert restored["saved"] and restored["restart_required"] is False
    after_restore = api.config_export()
    assert after_restore["success"] is True
    assert "radios" not in after_restore["data"]["config"]
    assert after_restore["data"]["config"]["radio"]["tx_power"] == 14


@pytest.mark.asyncio
async def test_kiss_modem_alias_works_for_inspection_preview_apply_and_rf_update(tcp_controls):
    fixture = tcp_controls
    fixture.config["radio_type"] = "kiss-modem"
    fixture.config.pop("modem_tcp", None)
    fixture.config["kiss"] = {"port": "/dev/ttyUSB0", "baud_rate": 115200}
    fixture.path.write_text(yaml.safe_dump(fixture.config))
    fixture.runtime.radio_configuration = RadioTopologyService(fixture.daemon)

    async with fixture.client() as session:
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert state["saved"]["radios"][0]["radio_type"] == "kiss"
        assert state["saved"]["radios"][0]["kiss"] == {
            "port": "/dev/ttyUSB0",
            "baud_rate": 115200,
        }
        assert state["loaded"] == state["saved"]

        preview = public_result(
            await session.call_tool(
                "preview_radio_changes",
                {
                    "operations": [
                        {
                            "action": "add",
                            "id": "tcp2",
                            "radio_type": "modem_tcp",
                            "modem_tcp": {"host": "192.0.2.30", "port": 5055},
                        }
                    ]
                },
            )
        )["data"]
        assert preview["proposed"]["radios"][0]["radio_type"] == "kiss"
        assert preview["proposed"]["radios"][0]["kiss"]["port"] == "/dev/ttyUSB0"

        rf_saved = public_result(
            await session.call_tool("update_radio_settings", {"settings": {"tx_power": 18}})
        )
        assert rf_saved["status"] == "saved" and rf_saved["saved"] is True

        applied = await apply_changes(
            session,
            [
                {
                    "action": "add",
                    "id": "tcp2",
                    "radio_type": "modem_tcp",
                    "modem_tcp": {"host": "192.0.2.30", "port": 5055},
                }
            ],
        )
        assert applied["status"] == "saved" and applied["saved"] is True
        assert applied["configuration"]["radios"][0]["radio_type"] == "kiss"


@pytest.mark.asyncio
async def test_fabric_null_in_multi_radio_config_supports_rename_set_default_and_configure_fabric(
    tcp_controls,
):
    fixture = tcp_controls
    fixture.config["radios"] = [
        {
            "id": "alpha",
            "radio_type": "modem_tcp",
            "radio": {"frequency": 915000000, "bandwidth": 62500, "tx_power": 14},
            "modem_tcp": {"host": "192.0.2.10", "port": 5055},
        },
        {
            "id": "beta",
            "radio_type": "modem_tcp",
            "radio": {"frequency": 906875000, "bandwidth": 125000, "tx_power": 14},
            "modem_tcp": {"host": "192.0.2.20", "port": 5055},
        },
    ]
    fixture.config["fabric"] = None
    fixture.path.write_text(yaml.safe_dump(fixture.config))
    fixture.runtime.radio_configuration = RadioTopologyService(fixture.daemon)

    async with fixture.client() as session:
        renamed = await apply_changes(
            session, [{"action": "rename", "id": "alpha", "new_id": "alpha2"}]
        )
        assert renamed["status"] == "saved" and renamed["saved"] is True
        assert [row["id"] for row in renamed["configuration"]["radios"]] == ["alpha2", "beta"]

        # Reset fabric back to null on disk to test set_default directly from fabric: null.
        disk = yaml.safe_load(fixture.path.read_text())
        disk["fabric"] = None
        fixture.path.write_text(yaml.safe_dump(disk))

        defaulted = await apply_changes(session, [{"action": "set_default", "id": "beta"}])
        assert defaulted["status"] == "saved" and defaulted["saved"] is True
        assert defaulted["configuration"]["default_radio_id"] == "beta"

        # Reset fabric back to null on disk to test configure_fabric directly from fabric: null.
        disk = yaml.safe_load(fixture.path.read_text())
        disk["fabric"] = None
        fixture.path.write_text(yaml.safe_dump(disk))

        configured = await apply_changes(
            session,
            [
                {
                    "action": "configure_fabric",
                    "settings": {"tx_mode": "bridge", "repeat_on_ingress": True},
                }
            ],
        )
        assert configured["status"] == "saved" and configured["saved"] is True
        assert configured["configuration"]["fabric"]["tx_mode"] == "bridge"
        assert configured["configuration"]["fabric"]["repeat_on_ingress"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "expected_code",
    [
        "invalid_radio_configuration",
        "invalid_fabric_configuration",
        "too_many_radios",
        "duplicate_radio_endpoint",
        "invalid_connection_reference",
        "credential_endpoint_mismatch",
        "configuration_too_large",
        "configuration_unavailable",
    ],
)
async def test_pre_commit_radio_validation_failures_record_rejected_in_activity_history(
    tcp_controls, expected_code
):
    fixture = tcp_controls
    async with fixture.client() as session:
        state = public_result(await session.call_tool("get_radio_configuration"))["data"]
        revision = state["revision"]
        connection_ref = state["connections"][0]["ref"]

        if expected_code == "invalid_radio_configuration":
            operations = [{"action": "update", "id": "radio0", "radio": {"bandwidth": 12345}}]
        elif expected_code == "invalid_fabric_configuration":
            operations = [{"action": "configure_fabric", "settings": {"repeat_on_ingress": True}}]
        elif expected_code == "duplicate_radio_endpoint":
            operations = [
                {
                    "action": "add",
                    "id": "dup",
                    "radio_type": "modem_tcp",
                    "modem_tcp": {"host": "192.0.2.10", "port": 5055},
                }
            ]
        elif expected_code == "invalid_connection_reference":
            operations = [
                {
                    "action": "add",
                    "id": "badref",
                    "radio_type": "modem_tcp",
                    "connection_ref": "tcp-connection-nonexistent",
                    "modem_tcp": {"host": "192.0.2.30", "port": 5055},
                }
            ]
        elif expected_code == "credential_endpoint_mismatch":
            operations = [
                {
                    "action": "add",
                    "id": "mismatch",
                    "radio_type": "modem_tcp",
                    "connection_ref": connection_ref,
                    "modem_tcp": {"host": "192.0.2.99", "port": 5055},
                }
            ]
        elif expected_code == "too_many_radios":
            disk = copy.deepcopy(fixture.config)
            disk["radios"] = [
                {
                    "id": f"r{i}",
                    "radio_type": "modem_tcp",
                    "modem_tcp": {"host": f"192.0.2.{i + 10}", "port": 5055},
                }
                for i in range(33)
            ]
            raw = yaml.safe_dump(disk).encode()
            fixture.path.write_bytes(raw)
            revision = fixture.runtime.radio_configuration.revision(raw)
            operations = [{"action": "update", "id": "r0", "radio": {"tx_power": 18}}]
        elif expected_code == "configuration_too_large":
            fixture.path.write_bytes(b"a" * (MAX_CONFIG_BYTES + 1))
            operations = [{"action": "update", "id": "radio0", "radio": {"tx_power": 18}}]
        elif expected_code == "configuration_unavailable":
            fixture.path.write_text("[]")
            operations = [{"action": "update", "id": "radio0", "radio": {"tx_power": 18}}]

        result = await session.call_tool(
            "apply_radio_changes",
            {"expected_revision": revision, "operations": operations},
        )

    assert result.is_error and result.content[0].text == expected_code
    (entry,) = read_history(fixture)
    assert entry["tool"] == "apply_radio_changes"
    assert entry["status"] == "rejected"
    assert entry["saved"] is False
    assert entry["applied"] is False
    assert entry["scheduled"] is False
    assert entry["restart_required"] is False
    assert entry["error_code"] == expected_code


@pytest.mark.asyncio
async def test_config_manager_pending_radio_guards_reject_radio_saves_and_preserve_non_radio_saves(
    tcp_controls,
):
    fixture = tcp_controls
    async with fixture.client() as session:
        staged = await apply_changes(
            session,
            [{"action": "update", "id": "radio0", "radio": {"tx_power": 18}}],
        )
        assert staged["saved"] and staged["restart_required"]

    memory = copy.deepcopy(fixture.config)
    assert fixture.manager.save_to_file(sections=["radio"]) is False
    assert fixture.manager.persist_default_kiss_settings({"rx_boosted_gain": True}) is False
    assert fixture.config == memory

    fixture.config["repeater"]["node_name"] = "SectionSafe"
    assert fixture.manager.save_to_file(sections=["repeater"]) is True
    disk = yaml.safe_load(fixture.path.read_text())
    assert disk["repeater"]["node_name"] == "SectionSafe"
    assert disk["radio"]["tx_power"] == 18
    assert fixture.config["radio"]["tx_power"] == 14
