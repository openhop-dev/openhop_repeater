"""Sanitized v1.5.0 responses, read through the registered HTTP sensor."""

import json
import urllib.error
import urllib.request
from email.message import Message
from http.client import IncompleteRead
from io import BytesIO

import pytest

from repeater.sensors.manager import SensorManager


@pytest.fixture
def modem(monkeypatch):
    primary = {
        "id": 0,
        "label": "RF1",
        "tcp_port": 5055,
        "present": True,
        "enabled": True,
        "ready": True,
        "tx_ready": True,
        "busy": False,
        "connected_client_ip": "192.0.2.10",
        "radio": {
            "state": "RX/Idle",
            "standby": False,
            "auto_cad_enabled": False,
            "frequency_hz": 910525000,
            "frequency_mhz": 910.525,
            "bandwidth_hz": 62500,
            "bandwidth_khz": 62.5,
            "spreading_factor": 7,
            "coding_rate": 5,
            "tx_power_dbm": 19,
            "syncword": "0x12",
            "syncword_value": 18,
            "preamble_len": 32,
        },
        "counters": {
            "rx_packets": 31,
            "tx_packets": 12,
            "crc_errors": 2,
            "last_rssi_dbm": -28,
            "last_snr_db": 12.5,
            "noise_floor_dbm": -86.8,
        },
    }
    secondary = {
        "id": 1,
        "label": "RF2",
        "tcp_port": 5056,
        "present": True,
        "enabled": True,
        "ready": True,
        "tx_ready": True,
        "busy": False,
        "connected_client_ip": "192.0.2.20",
        "radio": {
            "state": "RX/Idle",
            "standby": False,
            "auto_cad_enabled": False,
            "frequency_hz": 906875000,
            "frequency_mhz": 906.875,
            "bandwidth_hz": 250000,
            "bandwidth_khz": 250.0,
            "spreading_factor": 11,
            "coding_rate": 5,
            "tx_power_dbm": 14,
            "syncword": "0x2b",
            "syncword_value": 43,
            "preamble_len": 16,
        },
        "counters": {
            "rx_packets": 3,
            "tx_packets": 1,
            "crc_errors": 0,
            "last_rssi_dbm": -89,
            "last_snr_db": -10.0,
            "noise_floor_dbm": -80.9,
        },
    }
    responses = {
        "/api/stats": {
            "system": {"firmware": "v1.5.0-ethermesh_duo", "die_temperature_c": 42},
            "radio": primary["radio"],
            "counters": primary["counters"],
            "network": {"tcp_port": 5055},
            "radios": [secondary, primary],
        },
    }
    calls = []

    def fetch(request, timeout):
        calls.append((request, timeout))
        body = responses.get(request.selector)
        if body is None:
            raise urllib.error.HTTPError(request.full_url, 404, "not found", Message(), None)
        if isinstance(body, Exception):
            raise body
        return BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())

    monkeypatch.setattr("repeater.sensors.openhop_modem.urllib.request.urlopen", fetch)

    def create(kind="openhop_modem", **settings):
        definition = {
            "type": kind,
            "name": "test",
            "settings": {"host": "test.invalid", **settings},
        }
        return SensorManager({"sensors": {"enabled": True, "definitions": [definition]}})

    return responses, calls, create


def test_inline_radios_keyed_by_permanent_id_without_duplicating_primary(modem):
    _, _, create = modem
    (reading,) = create().read_all()
    assert reading["ok"]
    data = reading["data"]
    assert data["rx_packets"] == 31 and data["tcp_port"] == 5055
    assert data["modem:/radios/1/counters/rx_packets"] == 3
    assert data["modem:/radios/1/counters/crc_errors"] == 0
    assert data["modem:/radios/1/counters/last_snr_db"] == -10.0
    assert data["modem:/radios/1/radio/frequency_hz"] == 906875000
    assert data["modem:/radios/1/radio/preamble_len"] == 16
    assert data["modem:/radios/1/tcp_port"] == 5056
    assert data["modem:/radios/1/busy"] is False
    assert data["modem:/radios/0/tx_ready"] is True
    assert data["modem:/radios/1/client_connected"] is True
    assert data["rf2_radio_state"] == "RX/Idle"
    assert "192.0.2." not in json.dumps(reading)
    by_id = {m["id"]: m for m in reading["metrics"]}
    assert by_id["/radios/0/counters/rx_packets"]["data_key"] == "rx_packets"
    assert by_id["/radios/1/counters/last_snr_db"]["unit"] == "dB"
    assert by_id["/radios/1/ready"]["label"].startswith("RF2 ")
    assert len({m["data_key"] for m in reading["metrics"]}) == len(reading["metrics"])
    assert not any(isinstance(v, (dict, list)) for v in data.values())


def test_read_only_companion_endpoints_with_same_auth_and_active_bank(modem):
    responses, calls, create = modem
    stats = responses["/api/stats"]
    responses["/api/radios"] = stats.pop("radios")
    # Use the active bank, never assume port = 5055 + ID or list position = ID.
    del responses["/api/radios"][0]["tcp_port"]
    responses["/api/tcp-ports"] = {"supported": True, "tcp_ports": [5055, 6317]}
    (reading,) = create(kind="pymc_modem", port=8088, scheme="https", password="***").read_all()
    assert reading["ok"]
    assert [r.full_url for r, _ in calls] == [
        "https://test.invalid:8088/api/" + path for path in ("stats", "radios", "tcp-ports")
    ]
    auth = calls[0][0].get_header("Authorization")
    assert auth and all(
        r.get_method() == "GET" and r.get_header("Authorization") == auth and 0 < t <= 2
        for r, t in calls
    )
    # Credentials must be sent to the configured modem, never forwarded on redirect.
    for request, _ in calls:
        redirected = urllib.request.HTTPRedirectHandler().redirect_request(
            request, None, 302, "Found", {}, "https://other.invalid/"
        )
        assert not redirected.has_header("Authorization")
    assert reading["data"]["modem:/tcp-ports/supported"] is True
    assert reading["data"]["modem:/radios/1/tcp_port"] == 6317
    assert reading["data"]["modem:/radios/1/counters/tx_packets"] == 1
    assert "test-only" not in json.dumps(reading)


def test_single_radio_unsupported_bank_keeps_scalar_and_reports_disconnected(modem):
    responses, _, create = modem
    stats = responses["/api/stats"]
    stats["system"]["firmware"] = "v1.5.0-heltec-v42"
    stats["gps"] = {"available": True, "seen": True}
    primary = stats.pop("radios")[1]
    primary.update(tx_ready=False, connected_client_ip=None)
    responses["/api/radios"] = [primary]
    responses["/api/tcp-ports"] = {"supported": False, "tcp_ports": []}
    (reading,) = create().read_all()
    data = reading["data"]
    assert reading["ok"] and data["gps_seen"] and data["tcp_port"] == 5055
    assert data["modem:/tcp-ports/supported"] is False
    assert data["modem:/radios/0/tx_ready"] is False
    assert data["modem:/radios/0/client_connected"] is False
    assert not any("/radios/1/" in k for k in data)


@pytest.mark.parametrize("settings", [{}, {"endpoint": "/other"}, {"endpoint": "/api/stats?q=1"}])
def test_no_extra_requests_to_legacy_or_custom_endpoints(modem, settings):
    responses, calls, create = modem
    payload = responses["/api/stats"]
    if not settings:
        payload.pop("radios")
        payload["system"]["firmware"] = "v1.4.2-station_g2"
    endpoint = settings.get("endpoint", "/api/stats")
    responses[endpoint] = payload
    (reading,) = create(**settings).read_all()
    assert reading["ok"] and reading["data"]["rx_packets"] == 31
    assert [r.selector for r, _ in calls] == [endpoint]


def test_lost_slots_and_poll_failure_clear_metrics_and_recovery_is_fresh(modem):
    responses, _, create = modem
    stats = responses["/api/stats"]
    responses["/api/tcp-ports"] = {"supported": True, "tcp_ports": [5055, 5056]}
    (sensor,) = create().sensors
    key = "modem:/radios/1/counters/rx_packets"
    assert sensor.read()["data"][key] == 3
    secondary = stats["radios"].pop(0)
    missing = sensor.read()
    assert missing["ok"] and missing["data"][key] is None
    assert "rf2_radio_state" not in missing["data"]
    assert next(m for m in missing["metrics"] if m["data_key"] == key)["reason"] == "missing"
    responses["/api/stats"] = TimeoutError()
    failed = sensor.read()
    assert not failed["ok"] and not failed["data"]
    assert any(m["data_key"] == key for m in failed["metrics"])
    assert all(not m["available"] and m["reason"] == "read_failed" for m in failed["metrics"])
    secondary["counters"]["rx_packets"] = 0
    stats["radios"].append(secondary)
    responses["/api/stats"] = stats
    assert sensor.read()["data"][key] == 0


@pytest.mark.parametrize("flag", ["enabled", "ready", "present", "tx_ready"])
def test_slot_status_never_hides_reported_statistics(modem, flag):
    responses, _, create = modem
    secondary = responses["/api/stats"]["radios"][0]
    secondary.update(connected_client_ip=None, **{flag: False})
    secondary["radio"]["state"] = "Disabled" if flag == "enabled" else "Error"
    secondary["counters"]["last_snr_db"] = None
    (reading,) = create().read_all()
    data = reading["data"]
    assert reading["ok"] and data[f"modem:/radios/1/{flag}"] is False
    assert data["modem:/radios/1/client_connected"] is False
    assert data["modem:/radios/1/tcp_port"] == 5056
    assert data["modem:/radios/1/counters/rx_packets"] == 3
    assert data["modem:/radios/1/counters/crc_errors"] == 0
    assert data["modem:/radios/1/counters/last_rssi_dbm"] == -89
    assert data["modem:/radios/1/radio/frequency_hz"] == 906875000
    metrics = {m["id"]: m for m in reading["metrics"]}
    assert metrics["/radios/1/counters/last_rssi_dbm"]["available"]
    assert metrics["/radios/1/counters/last_snr_db"]["reason"] == "null"
    assert data["rx_packets"] == 31


def test_disconnected_primary_keeps_its_own_counters(modem):
    responses, _, create = modem
    primary = responses["/api/stats"]["radios"][1]
    primary.update(ready=False, enabled=False, connected_client_ip=None)
    (reading,) = create().read_all()
    assert reading["data"]["rx_packets"] == 31
    assert reading["data"]["modem:/radios/0/client_connected"] is False
    assert reading["data"]["modem:/radios/1/counters/rx_packets"] == 3


@pytest.mark.parametrize("client", [None, "192.0.2.21"])
def test_dedicated_radio_not_in_stats_is_visible_regardless_of_owner(modem, client):
    responses, _, create = modem
    inline = responses["/api/stats"]["radios"]
    secondary = inline.pop(0)
    secondary["connected_client_ip"] = client
    responses["/api/radios"] = [inline[0], secondary]
    responses["/api/tcp-ports"] = {"supported": True, "tcp_ports": [5055, 6317]}
    (reading,) = create().read_all()
    data = reading["data"]
    assert data["modem:/radios/1/counters/rx_packets"] == 3
    assert data["modem:/radios/1/client_connected"] is (client is not None)
    assert data["modem:/radios/1/tcp_port"] == 6317
    assert "192.0.2." not in json.dumps(reading)


def test_reject_untyped_values_and_respect_sensor_exclusions(modem):
    responses, _, create = modem
    secondary = responses["/api/stats"]["radios"][0]
    secondary.update(
        label="secret label",
        connected_client_ip="not an address",
        tcp_port=True,
        busy="false",
        extra=111,
    )
    secondary["radio"].update(state="secret state", frequency_hz={"token": "secret"}, unknown=10)
    secondary["counters"].update(rx_packets=True, last_snr_db="12.5", last_rssi_dbm=float("inf"))
    (reading,) = create(discovery_exclude_paths="/radios/0,/radios/1/radio/bandwidth_hz").read_all()
    data = reading["data"]
    assert reading["ok"] and data["rx_packets"] == 31
    assert not any("/radios/0/" in k or k.endswith("/bandwidth_hz") for k in data)
    assert "secret" not in json.dumps(reading, allow_nan=False)
    assert "modem:/radios/1/extra" not in data and "modem:/radios/1/radio/unknown" not in data
    for field in (
        "busy",
        "tcp_port",
        "client_connected",
        "counters/rx_packets",
        "radio/frequency_hz",
        "counters/last_snr_db",
        "counters/last_rssi_dbm",
    ):
        assert data[f"modem:/radios/1/{field}"] is None


def test_excluding_client_source_also_excludes_derived_connection_status(modem):
    _, _, create = modem
    (reading,) = create(discovery_exclude_paths="/radios/1/connected_client_ip").read_all()
    assert "modem:/radios/1/client_connected" not in reading["data"]


@pytest.mark.parametrize(
    "error",
    [
        b"bad json",
        b" " * 16385,
        TimeoutError(),
        [{"id": True}],
        [{"id": 0}, {"id": 0}],
        [{"id": 4}],
    ],
)
def test_bad_optional_responses_never_replace_good_inline_data(modem, error):
    responses, _, create = modem
    responses["/api/radios"] = error
    responses["/api/tcp-ports"] = {"supported": True, "tcp_ports": [5055, 5055]}
    (reading,) = create().read_all()
    assert reading["ok"] and reading["data"]["modem:/radios/1/tcp_port"] == 5056
    assert reading["data"]["modem:/radios/1/counters/rx_packets"] == 3


def test_partial_optional_endpoints_preserve_inline_readings(modem):
    responses, _, create = modem
    responses["/api/radios"] = [{"id": 0}, {"id": 1}]
    responses["/api/tcp-ports"] = IncompleteRead(b"{", 42)
    (result,) = create().read_all()
    assert result["ok"] and result["data"]["modem:/radios/1/counters/rx_packets"] == 3


def test_single_radio_keeps_legacy_metrics_and_only_adds_endpoint_status(modem):
    responses, _, create = modem
    stats = responses["/api/stats"]
    stats["system"]["firmware"] = "v1.5.0-station_g2"
    stats["environment"] = {"temperature_c": 21.5, "available": True}
    responses["/api/radios"] = [stats.pop("radios")[1]]
    responses["/api/tcp-ports"] = {"supported": False, "tcp_ports": []}
    (result,) = create().read_all()
    assert result["data"]["rx_packets"] == 31
    assert result["data"]["modem:/environment/temperature_c"] == 21.5
    assert result["data"]["modem:/radios/0/ready"] is True
    assert all(m["data_key"].startswith("modem:") for m in result["metrics"])


def test_advance_active_ports_without_crossing_radio_ids(modem):
    responses, _, create = modem
    rows = responses["/api/stats"]["radios"]
    responses["/api/radios"] = rows
    responses["/api/tcp-ports"] = {"supported": True, "tcp_ports": [6317, 6200]}
    (reading,) = create().read_all()
    data = reading["data"]
    assert data["tcp_port"] == 6317 and data["modem:/radios/1/tcp_port"] == 6200
    assert data["rx_packets"] == 31 and data["modem:/radios/1/counters/rx_packets"] == 3


@pytest.mark.parametrize(
    "ports",
    [
        [5055, 80],
        [5055, True],
        [5055, 0],
        [5055, "6000"],
        [5055, 65536],
        [6000],
        [6200, 6201, 6202],
    ],
)
def test_invalid_port_bank_uses_slot_ports(modem, ports):
    responses, _, create = modem
    responses["/api/tcp-ports"] = {"supported": True, "tcp_ports": ports}
    (reading,) = create().read_all()
    assert reading["ok"] and reading["data"]["tcp_port"] == 5055
    assert reading["data"]["modem:/radios/1/tcp_port"] == 5056


def test_deadline_skips_optional_requests_without_losing_stats(monkeypatch, modem):
    responses, calls, create = modem
    clock = iter([100.0, 103.0, 104.0])
    monkeypatch.setattr(
        "repeater.sensors.openhop_modem.time", type("Clock", (), {"monotonic": clock.__next__})
    )
    (reading,) = create(timeout_seconds=2).read_all()
    assert reading["ok"] and reading["data"]["modem:/radios/1/ready"] is True
    assert [r.selector for r, _ in calls] == ["/api/stats"]


def test_four_slots_stable_across_disabled_gaps_and_data_is_bounded(modem):
    responses, _, create = modem
    rows = responses["/api/stats"]["radios"]
    rows.extend(
        [dict(rows[0], id=3, tcp_port=7000), dict(rows[1], id=2, enabled=False, tcp_port=7001)]
    )
    rows[0]["radio"].update({f"other{i}": i for i in range(300)})
    (reading,) = create().read_all()
    assert reading["ok"] and reading["data"]["modem:/radios/3/tcp_port"] == 7000
    assert reading["data"]["modem:/radios/2/enabled"] is False
    assert len(reading["metrics"]) <= 4 * 24 + 1
    assert not any("other" in k for k in reading["data"])


def test_partial_companion_cannot_erase_inline_fields_or_reassign_client(modem):
    responses, _, create = modem
    rows = responses["/api/stats"]["radios"]
    secondary = rows[0]
    secondary["connected_client_ip"] = None
    del secondary["busy"]
    responses["/api/radios"] = [
        rows[1],
        {"id": 1, "busy": False, "connected_client_ip": "192.0.2.33", "radio": {}, "counters": {}},
    ]
    (result,) = create().read_all()
    data = result["data"]
    assert data["modem:/radios/1/counters/rx_packets"] == 3
    assert data["modem:/radios/1/client_connected"] is False
    assert data["modem:/radios/1/busy"] is False
    assert data["modem:/radios/1/radio/syncword_value"] == 43


def test_single_radio_endpoint_fills_missing_primary_without_overwriting_stats(modem):
    responses, _, create = modem
    stats = responses["/api/stats"]
    primary = stats.pop("radios")[1]
    responses["/api/radios"] = [primary]
    stats["network"] = {}
    stats["radio"] = {"state": "rx"}
    stats["counters"] = {"rx_packets": 0}
    (reading,) = create().read_all()
    data = reading["data"]
    assert data["rx_packets"] == 0 and data["radio_state"] == "rx"
    assert data["tcp_port"] == 5055 and data["frequency_hz"] == 910525000
    assert data["tx_packets"] == 12 and data["preamble_length"] == 32
    assert not any("/radios/1/" in k for k in data)


def test_all_four_radio_slots_fit_default_monitoring_snapshot(modem):
    responses, _, create = modem
    rows = responses["/api/stats"]["radios"]
    rows.extend([dict(rows[0], id=3, tcp_port=7000), dict(rows[1], id=2, tcp_port=7001)])
    responses["/api/tcp-ports"] = {"supported": True, "tcp_ports": [5055, 5056, 7001, 7000]}
    manager = create()
    manager._latest_readings = manager.read_all()
    result = manager.get_monitoring_readings(names=["test"], limit=1)
    (reading,) = result["readings"]
    assert result["selection_complete"] and not result["truncated"]
    assert reading["data"]["modem:/radios/3/counters/noise_floor_dbm"] == -80.9
    assert len(reading["metrics"]) == 97
    assert len({m["data_key"] for m in reading["metrics"]}) == len(reading["metrics"])
    assert not any(
        x in json.dumps(result) for x in ("192.0.2.", "connected_client_ip", "test.invalid")
    )
