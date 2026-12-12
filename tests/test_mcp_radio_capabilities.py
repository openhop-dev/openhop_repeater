"""Capability discovery must describe loaded drivers without probing devices."""

import json
import importlib
from pathlib import Path
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest
from tests.test_mcp_controls import controls as controls, public_result


def test_tcp_capabilities_use_loaded_driver_not_pending_config():
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio
    from repeater.mcp.capabilities import snapshot

    endpoint = object.__new__(TCPLoRaRadio)
    endpoint.__dict__.update(_sock=object(), token="private-capability-marker")
    daemon = SimpleNamespace(
        dispatcher=SimpleNamespace(radio=endpoint),
        config={"radio_type": "sx1262_ch341", "radios": [{"id": "pending"}]},
        radio_stack_meta={"radio_ids": ["uplink"], "default_radio": "uplink"},
    )
    before = dict(endpoint.__dict__)
    result = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)
    assert result["topology_source"] == "dispatcher-single"
    assert result["default_radio_id"] == "uplink"
    row = result["radios"][0]
    assert row["radio_id"] == "uplink" and row["radio_type"] == "modem_tcp"
    assert row["identity_basis"] == "loaded-driver-type"
    assert row["rf_settings"]["save_requires_restart"] is True
    assert row["rf_settings"]["live_apply"] is False
    assert row["rf_settings"]["fields"] == [
        "bandwidth",
        "coding_rate",
        "frequency",
        "preamble_length",
        "spreading_factor",
        "sync_word",
        "tx_power",
    ]
    assert row["configuration_limits"]["frequency"] == {
        "type": "integer",
        "minimum": 100000000,
        "maximum": 1000000000,
        "unit": "Hz",
    }
    assert row["hardware_limits"]["driver_max_tx_power_dbm"] is None
    assert row["hardware_limits"]["frequency_range_hz"] is None
    assert row["hardware_limits"]["basis"] == "not-reported"
    assert row["observations"]["hardware_rf_readback"] is None
    assert "pending" not in json.dumps(result) and "private-capability-marker" not in json.dumps(
        result
    )
    assert endpoint.__dict__ == before


@pytest.mark.parametrize(
    "module,class_name,kind,configuration_only",
    [
        ("usb_radio", "USBLoRaRadio", "modem_usb", []),
        ("kiss_modem_wrapper", "KissModemWrapper", "kiss", ["sync_word"]),
        ("kiss_serial_wrapper", "KissSerialWrapper", "kiss", ["preamble_length", "tx_power"]),
        ("sx1262_wrapper", "SX1262Radio", "sx1262", ["sync_word"]),
    ],
)
def test_each_supported_loaded_backend_has_truthful_fields(
    module, class_name, kind, configuration_only
):
    from repeater.mcp.capabilities import snapshot

    cls = getattr(importlib.import_module("openhop_core.hardware." + module), class_name)
    endpoint = object.__new__(cls)
    daemon = SimpleNamespace(dispatcher=SimpleNamespace(radio=endpoint), config={})
    result = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)
    row = result["radios"][0]
    assert row["radio_type"] == kind
    from repeater.radio_configuration import RF_FIELDS

    assert row["rf_settings"]["fields"] == sorted(RF_FIELDS - set(configuration_only))
    assert row["rf_settings"]["configuration_only_fields"] == configuration_only
    assert row["rf_settings"]["legacy_update_fields"] == [
        "bandwidth",
        "coding_rate",
        "frequency",
        "spreading_factor",
        "tx_power",
    ]
    expected_sections = ["sx1262"] if kind == "sx1262" else [kind]
    assert sorted(row["add_definition_fields"]) == expected_sections
    assert row["existing_hardware_edit"] == "replace-definition-required"
    if kind == "sx1262":
        assert row["hardware_limits"]["driver_max_tx_power_dbm"] == 22
        assert row["hardware_limits"]["basis"] == "driver-declared-chip-limit"
        assert row["hardware_limits"]["radiated_power_dbm"] is None


def test_ch341_identity_uses_loaded_transport_not_desired_type():
    from openhop_core.hardware.sx1262_wrapper import SX1262Radio
    from openhop_core.hardware.transports.ch341_spi_transport import CH341SPITransport
    from repeater.mcp.capabilities import snapshot

    endpoint = object.__new__(SX1262Radio)
    endpoint._spi_transport = object.__new__(CH341SPITransport)
    endpoint._spi_transport._is_open = False
    daemon = SimpleNamespace(
        dispatcher=SimpleNamespace(radio=endpoint), config={"radio_type": "modem_tcp"}
    )
    row = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)["radios"][
        0
    ]
    assert row["radio_type"] == "sx1262_ch341"
    assert sorted(row["add_definition_fields"]) == ["ch341", "sx1262"]
    assert row["hardware_limits"]["driver_max_tx_power_dbm"] == 22


def test_unknown_and_null_drivers_never_advertise_working_rf_controls():
    from repeater.config import NullRadio
    from repeater.mcp.capabilities import snapshot

    for endpoint, expected in [(object(), None), (object.__new__(NullRadio), "none")]:
        daemon = SimpleNamespace(
            dispatcher=SimpleNamespace(radio=endpoint), config={"radio_type": "modem_tcp"}
        )
        row = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)[
            "radios"
        ][0]
        assert row["radio_type"] == expected
        assert row["rf_settings"]["fields"] == []
        assert row["add_definition_fields"] == {}
        assert row["configuration_limits"] == {}
        assert row["hardware_limits"]["driver_max_tx_power_dbm"] is None


def test_all_configuration_bounds_match_the_actual_native_input_schema():
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio
    from pydantic import TypeAdapter
    from repeater.mcp.capabilities import snapshot
    from repeater.mcp.radio_schemas import RadioAirSettings

    daemon = SimpleNamespace(
        dispatcher=SimpleNamespace(radio=object.__new__(TCPLoRaRadio)), config={}
    )
    row = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)["radios"][
        0
    ]
    actual_schema = TypeAdapter(RadioAirSettings).json_schema()["properties"]
    assert set(row["configuration_limits"]) == set(actual_schema)
    for field, definition in actual_schema.items():
        assert {
            key: row["configuration_limits"][field][key] for key in ("type", "minimum", "maximum")
        } == {key: definition[key] for key in ("type", "minimum", "maximum")}
    assert row["configuration_limits"]["bandwidth"]["enum"] == [
        7800,
        10400,
        15600,
        20800,
        31250,
        41700,
        62500,
        125000,
        250000,
        500000,
    ]
    assert row["limits_basis"] == "mcp-input-validation-not-hardware-or-regulatory-approval"
    row["configuration_limits"]["bandwidth"]["enum"].clear()
    again = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)[
        "radios"
    ][0]
    assert len(again["configuration_limits"]["bandwidth"]["enum"]) == 10


@pytest.mark.asyncio
async def test_runtime_capabilities_are_bounded_read_only_cached_data():
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio
    from openhop_core.rf_fabric import FabricRadio
    from repeater.mcp.config import parse_settings
    from repeater.mcp.runtime import MCPRuntime

    endpoints = [(object.__new__(TCPLoRaRadio), "radio-" + str(index)) for index in range(64)]
    fabric = FabricRadio(radios=endpoints, default_radio_id="radio-63")
    daemon = SimpleNamespace(
        config={"mcp": {"enabled": True, "public_url": "http://192.168.1.10:8001/mcp"}},
        dispatcher=SimpleNamespace(radio=fabric),
        _stop_requested=False,
        radio_stack_meta={},
    )

    runtime = MCPRuntime(daemon, parse_settings(daemon.config))
    try:
        result = await runtime.call("get_radio_capabilities", {"limit": 200})
        assert result["availability"] == "available"
        assert result["data_source"] == "runtime-cache"
        assert result["observed_at"] is None
        assert result["data"]["default_radio_id"] == "radio-63"
        assert result["truncated"] is True
        assert 0 < len(result["data"]["radios"]) < 64
        assert len(json.dumps(result).encode()) < runtime.settings.limits.max_response_bytes // 3
        selected = await runtime.call(
            "get_radio_capabilities", {"radio_id": "radio-63", "limit": 1}
        )
        assert [row["radio_id"] for row in selected["data"]["radios"]] == ["radio-63"]
        assert selected["truncated"] is False
    finally:
        await runtime.close()


@pytest.mark.parametrize(
    "module,class_name,cache",
    [
        ("tcp_radio", "TCPLoRaRadio", "_rf_caps"),
        ("usb_radio", "USBLoRaRadio", "_rf_caps"),
        ("kiss_modem_wrapper", "KissModemWrapper", "modem_capabilities"),
    ],
)
@pytest.mark.parametrize(
    "mask,states",
    [
        (None, ["unknown"] * 4),
        (0, ["not_advertised"] * 4),
        (5, ["supported", "not_advertised", "supported", "not_advertised"]),
        (15, ["supported"] * 4),
        (True, ["unknown"] * 4),
        (-1, ["unknown"] * 4),
        (2**32, ["unknown"] * 4),
        ("private-mask-marker", ["unknown"] * 4),
    ],
)
def test_cached_modem_features_do_not_probe_or_claim_current_link(
    module, class_name, cache, mask, states
):
    from repeater.mcp.capabilities import snapshot

    cls = getattr(importlib.import_module("openhop_core.hardware." + module), class_name)
    endpoint = object.__new__(cls)
    endpoint.__dict__.update({cache: mask, "is_connected": False, "_sock": None})

    def forbidden(*args, **kwargs):
        raise AssertionError("capability helpers may perform hardware I/O")

    endpoint.get_rf_caps = endpoint.get_hardware_capabilities = forbidden
    endpoint.supports_agc_reset_control = endpoint.supports_fem_rx_gain = forbidden
    daemon = SimpleNamespace(dispatcher=SimpleNamespace(radio=endpoint), config={})
    row = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)["radios"][
        0
    ]
    features = row["device_features"]
    names = ["agc_reset_interval", "fem_rx_gain", "fem_tx_gain", "rx_boosted_gain"]
    assert [features[name]["support"] for name in names] == states
    for feature in features.values():
        assert feature["observed_at"] is None
        assert feature["current_link_verified"] is False
        assert feature["mcp_write_exposed"] is False
    assert features["agc_reset_interval"]["configuration_limits"] == {
        "minimum": 0,
        "maximum": 1020 if module.startswith("kiss") else 3600,
        "step": 4 if module.startswith("kiss") else 1,
        "unit": "seconds",
    }
    assert "private-mask-marker" not in json.dumps(row)


def test_loaded_driver_subclass_and_class_properties_are_not_probed():
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio
    from repeater.mcp.capabilities import snapshot

    class RecordingTCP(TCPLoRaRadio):
        @property
        def max_tx_power_dbm(self):
            raise AssertionError("do not invoke driver properties")

    endpoint = object.__new__(RecordingTCP)
    endpoint.__dict__.update(_rf_caps=1)
    daemon = SimpleNamespace(dispatcher=SimpleNamespace(radio=endpoint), config={})
    row = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)["radios"][
        0
    ]
    assert row["radio_type"] == "modem_tcp"
    assert row["hardware_limits"]["driver_max_tx_power_dbm"] is None
    assert row["device_features"]["agc_reset_interval"]["support"] == "supported"


@pytest.mark.asyncio
async def test_native_read_only_client_discovers_and_executes_capabilities(controls):
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio

    endpoint = object.__new__(TCPLoRaRadio)
    endpoint.__dict__.update(_rf_caps=5, _sock=None, token="capability-private-marker")
    controls.daemon.dispatcher = SimpleNamespace(radio=endpoint)
    before = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        tools = {tool.name: tool for tool in (await session.list_tools()).tools}
        assert "get_radio_capabilities" in tools
        assert tools["get_radio_capabilities"].annotations.read_only_hint is True
        result = public_result(await session.call_tool("get_radio_capabilities", {"limit": 1}))
    row = result["data"]["radios"][0]
    assert row["radio_type"] == "modem_tcp"
    assert row["device_features"]["fem_tx_gain"]["support"] == "supported"
    assert row["device_features"]["fem_tx_gain"]["mcp_write_exposed"] is False
    assert "capability-private-marker" not in json.dumps(result)
    assert controls.path.read_bytes() == before
    assert not controls.retunes and not controls.reloads and not controls.adverts


@pytest.mark.parametrize(
    "module,class_name",
    [
        ("kiss_serial_wrapper", "KissSerialWrapper"),
        (None, None),
    ],
)
def test_null_and_legacy_serial_do_not_claim_frontend_control_implementation(module, class_name):
    from repeater.config import NullRadio
    from repeater.mcp.capabilities import snapshot

    cls = (
        getattr(importlib.import_module("openhop_core.hardware." + module), class_name)
        if module
        else NullRadio
    )
    endpoint = object.__new__(cls)
    endpoint.__dict__.update(modem_capabilities=15, _rf_caps=15)
    daemon = SimpleNamespace(dispatcher=SimpleNamespace(radio=endpoint), config={})
    row = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)["radios"][
        0
    ]
    assert all(
        feature["support"] == "not_implemented" for feature in row["device_features"].values()
    )


@pytest.mark.parametrize(
    "arguments",
    [
        {"limit": True},
        {"limit": 0},
        {"limit": 65},
        {"limit": 1.5},
        {"radio_id": ""},
        {"radio_id": "not-loaded"},
        {"radio_id": False},
    ],
)
def test_capability_selection_rejects_invalid_bounds_and_unknown_ids(arguments):
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio
    from repeater.mcp.capabilities import snapshot
    from repeater.mcp.models import RuntimeReadError

    daemon = SimpleNamespace(
        dispatcher=SimpleNamespace(radio=object.__new__(TCPLoRaRadio)), config={}
    )
    with pytest.raises(RuntimeReadError, match="^invalid_arguments$"):
        snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3, **arguments)


def test_boot_metadata_only_does_not_borrow_desired_radio_capabilities():
    from repeater.mcp.capabilities import snapshot

    daemon = SimpleNamespace(
        dispatcher=None,
        config={"radio_type": "modem_tcp"},
        radio_stack_meta={"radio_ids": ["old-loaded"], "default_radio": "old-loaded"},
    )
    result = snapshot(daemon, cancel_event=threading.Event(), deadline=time.monotonic() + 3)
    assert result["topology_source"] == "boot-metadata"
    (row,) = result["radios"]
    assert row["radio_id"] == "old-loaded" and row["radio_type"] is None
    assert row["rf_settings"]["fields"] == [] and row["configuration_limits"] == {}
    assert all(feature["support"] == "unknown" for feature in row["device_features"].values())


def test_legacy_kiss_claims_match_its_real_configuration_command():
    from openhop_core.hardware.kiss_serial_wrapper import KissSerialWrapper
    from repeater.mcp.capabilities import snapshot

    endpoint = object.__new__(KissSerialWrapper)
    endpoint.radio_config = {
        "frequency": 869525000,
        "bandwidth": 250000,
        "spreading_factor": 8,
        "coding_rate": 5,
        "sync_word": 77,
        "tx_power": 30,
        "preamble_length": 123,
    }
    endpoint.serial_conn = SimpleNamespace(is_open=True, in_waiting=0)
    endpoint.stop_event = SimpleNamespace(wait=lambda _duration: False)
    commands = []
    endpoint._write_bytes = lambda value: commands.append(value) or True
    # Run the installed driver's real formatter, substituting only serial I/O.
    assert endpoint._configure_radio() is True
    assert commands == [b"set radio 869.525,250.0,8,5,0x4D\r\n"]
    row = snapshot(
        SimpleNamespace(dispatcher=SimpleNamespace(radio=endpoint)),
        cancel_event=threading.Event(),
        deadline=time.monotonic() + 3,
    )["radios"][0]
    assert "sync_word" in row["rf_settings"]["fields"]
    assert row["rf_settings"]["configuration_only_fields"] == ["preamble_length", "tx_power"]


def test_capability_projection_cold_import_is_sdk_free(tmp_path):
    code = """
import importlib.abc, sys
sys.path.insert(0, sys.argv[1])
class NoOptional(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'mcp', 'pydantic', 'uvicorn', 'starlette'}:
            raise AssertionError('optional SDK dependency attempted')
sys.meta_path.insert(0, NoOptional())
import repeater.mcp.capabilities
"""
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-c",
            code,
            str(Path(__import__("repeater").__file__).resolve().parents[1]),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert not list(tmp_path.iterdir())
