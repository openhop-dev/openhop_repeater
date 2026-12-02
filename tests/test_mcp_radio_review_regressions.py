"""Review regressions through native SDK and owner paths; synthetic radios only."""

import copy
import sys
from types import SimpleNamespace

import pytest
import yaml
import cherrypy

from repeater.config import _merge_radio_entry, get_radio_for_board

from tests.test_mcp_controls import controls as controls, public_result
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
