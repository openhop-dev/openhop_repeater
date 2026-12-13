import math
from types import SimpleNamespace

import pytest
import yaml

from repeater.airtime import AirtimeBudgets, AirtimeManager
from repeater.config_manager import ConfigManager


@pytest.mark.parametrize(
    ("patch", "expected"),
    [
        ({"en_pin": 25}, {"en_pin": 25}),
        ({"en_pins": [12]}, {"en_pins": [12]}),
        ({"en_pin": 25, "en_pins": [12]}, {"en_pins": [12]}),
        ({"en_pin": 25, "en_pins": []}, {"en_pin": 25}),
        ({"en_pins": []}, {"en_pin": 26}),
        ({"en_pins": None}, {"en_pin": 26}),
        ({"irq_pin": 16}, {"en_pin": 26, "en_pins": [0], "irq_pin": 16}),
    ],
)
def test_update_and_save_sx1262_enable_pin(tmp_path, patch, expected):
    path = tmp_path / "config.yaml"
    config = {"sx1262": {"en_pin": 26, "en_pins": [0]}}
    daemon = SimpleNamespace(config={"sx1262": dict(config["sx1262"])})
    manager = ConfigManager(str(path), config, daemon)

    assert manager.update_and_save({"sx1262": patch})["saved"] is True
    assert yaml.safe_load(path.read_text())["sx1262"] == expected
    assert config["sx1262"] == daemon.config["sx1262"] == expected


@pytest.mark.parametrize("en_pins", [[], None, [12]])
def test_update_and_save_normalizes_enable_pins_in_replacement_radios(tmp_path, en_pins):
    path = tmp_path / "config.yaml"
    config = {"sx1262": {"en_pin": 26, "en_pins": [0]}}
    manager = ConfigManager(str(path), config)
    radios = [
        {"id": "single", "sx1262": {"en_pin": 25}},
        {"id": "list", "sx1262": {"en_pins": [12]}},
        {"id": "both", "sx1262": {"en_pin": 25, "en_pins": en_pins}},
        {"id": "neither", "sx1262": {"irq_pin": 16}},
    ]

    assert manager.update_and_save({"radios": radios}, live_update=False)["saved"] is True
    saved = yaml.safe_load(path.read_text())
    assert saved["sx1262"] == {"en_pin": 26, "en_pins": [0]}
    expected_pins = {"en_pins": en_pins} if en_pins else {"en_pin": 25}
    assert saved["radios"] == [*radios[:2], {**radios[2], "sx1262": expected_pins}, radios[3]]
    assert config["radios"] == saved["radios"]
    assert radios[2]["sx1262"] == {"en_pin": 25, "en_pins": en_pins}


@pytest.mark.parametrize(
    "config, expected",
    [
        ({}, None),
        ({"radio_type": None}, None),
        ({"radio_type": " KISS "}, "kiss"),
        ({"radio_type": " MODEM_USB "}, "modem_usb"),
        ({"radio_type": "sx1262"}, "sx1262"),
        (
            {
                "radio_type": "kiss",
                "radios": [
                    {"id": "a", "radio_type": "sx1262"},
                    {"id": "b", "radio_type": " MODEM_TCP "},
                ],
                "fabric": {"default_radio": "b"},
            },
            "modem_tcp",
        ),
        ({"radio_type": " MODEM_USB ", "radios": [{"id": "a"}]}, "modem_usb"),
        (
            {"radio_type": "kiss", "radios": [{"id": "a", "radio_type": None}]},
            None,
        ),
    ],
)
def test_frontend_status_radio_type_comes_from_default_board_config(config, expected):
    manager = ConfigManager("/tmp/config.yaml", config)
    status = manager.kiss_frontend_status()
    assert status["radio_type"] == expected
    assert status["limits"] == {}


class _DummyRepeaterHandler:
    def __init__(self, config=None):
        self.radio_config = {}
        self.airtime_mgr = AirtimeManager(
            config
            or {
                "radio": {
                    "frequency": 868000000,
                    "bandwidth": 125000,
                    "spreading_factor": 7,
                    "coding_rate": 5,
                    "tx_power": 14,
                    "preamble_length": 8,
                }
            }
        )


class _DummySX1262Radio:
    def __init__(self, apply_ok=True):
        self.frequency = 868000000
        self.bandwidth = 125000
        self.spreading_factor = 7
        self.coding_rate = 5
        self.tx_power = 14
        self.preamble_length = 8
        self.calls = []
        self.apply_ok = apply_ok

    def set_frequency(self, frequency):
        self.calls.append(("set_frequency", frequency))
        if not self.apply_ok:
            return False
        self.frequency = frequency
        return True

    def set_tx_power(self, power):
        self.calls.append(("set_tx_power", power))
        if not self.apply_ok:
            return False
        self.tx_power = power
        return True

    def set_spreading_factor(self, spreading_factor):
        self.calls.append(("set_spreading_factor", spreading_factor))
        if not self.apply_ok:
            return False
        self.spreading_factor = spreading_factor
        return True

    def set_bandwidth(self, bandwidth):
        self.calls.append(("set_bandwidth", bandwidth))
        if not self.apply_ok:
            return False
        self.bandwidth = bandwidth
        return True


class _DummyKissRadio:
    def __init__(self):
        self.radio_config = {
            "frequency": 869618000,
            "bandwidth": 62500,
            "spreading_factor": 8,
            "coding_rate": 8,
            "tx_power": 20,
        }
        self.calls = []

    def configure_radio(self, **kwargs):
        self.calls.append(("configure_radio", kwargs))
        self.frequency = kwargs["frequency"]
        self.bandwidth = kwargs["bandwidth"]
        self.spreading_factor = kwargs["spreading_factor"]
        self.coding_rate = kwargs["coding_rate"]
        self.tx_power = self.radio_config["tx_power"]
        return True


class _DummyDaemon:
    def __init__(self, config, radio):
        self.config = {
            "radio": dict(config.get("radio", {})),
            "kiss": dict(config.get("kiss", {})),
        }
        self.radio = radio
        self.repeater_handler = _DummyRepeaterHandler(config)
        self.advert_helper = None
        self.dispatcher = None


def test_live_update_daemon_applies_sx1262_radio_config():
    config = {
        "radio": {
            "frequency": 915000000,
            "bandwidth": 250000,
            "spreading_factor": 10,
            "coding_rate": 6,
            "tx_power": 20,
        }
    }
    radio = _DummySX1262Radio()
    daemon = _DummyDaemon(config, radio)
    manager = ConfigManager("/tmp/config.yaml", config, daemon)

    assert manager.live_update_daemon(["radio"])

    assert radio.calls == [
        ("set_frequency", 915000000),
        ("set_tx_power", 20),
        ("set_spreading_factor", 10),
        ("set_bandwidth", 250000),
    ]
    assert radio.coding_rate == 6
    assert daemon.repeater_handler.radio_config == config["radio"]


def test_live_update_daemon_applies_kiss_radio_config():
    config = {
        "radio": {
            "frequency": 915500000,
            "bandwidth": 125000,
            "spreading_factor": 9,
            "coding_rate": 7,
            "tx_power": 22,
        },
        "kiss": {
            "port": "/dev/ttyUSB0",
            "baud_rate": 115200,
        },
    }
    radio = _DummyKissRadio()
    daemon = _DummyDaemon(config, radio)
    manager = ConfigManager("/tmp/config.yaml", config, daemon)

    assert manager.live_update_daemon(["radio"])

    assert radio.calls == [
        (
            "configure_radio",
            {
                "frequency": 915500000,
                "bandwidth": 125000,
                "spreading_factor": 9,
                "coding_rate": 7,
            },
        )
    ]
    assert radio.radio_config == config["radio"]
    assert daemon.repeater_handler.radio_config == config["radio"]


def test_preamble_change_without_live_setter_requires_restart():
    config = {"radio": {"preamble_length": 8}}
    radio = _DummySX1262Radio()
    daemon = _DummyDaemon(config, radio)
    manager = ConfigManager("/tmp/config.yaml", config, daemon)
    config["radio"]["preamble_length"] = 16

    assert manager.live_update_daemon(["radio"]) is False
    assert radio.preamble_length == 8
    assert daemon.repeater_handler.airtime_mgr.preamble_length == 8


@pytest.mark.parametrize("wrapped", ["plain", "crc", "fabric"])
def test_failed_preamble_push_is_not_reported_live_and_can_be_retried(monkeypatch, wrapped):
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio
    from openhop_core.rf_fabric.fabric_radio import FabricRadio

    from repeater.config import BaselineCrcCounterRadio

    config = {
        "radio": {
            "frequency": 869618000,
            "bandwidth": 62500,
            "spreading_factor": 8,
            "coding_rate": 8,
            "tx_power": 22,
            "preamble_length": 8,
        }
    }
    radio = TCPLoRaRadio("127.0.0.1", preamble_length=8)
    daemon_radio = radio if wrapped == "plain" else BaselineCrcCounterRadio(radio)
    if wrapped == "fabric":
        daemon_radio = FabricRadio(radio=daemon_radio)
    daemon = _DummyDaemon(config, daemon_radio)
    manager = ConfigManager("/tmp/config.yaml", config, daemon)
    config["radio"]["preamble_length"] = 16
    monkeypatch.setattr(radio, "_push_config_live", lambda changed: False)

    assert manager.live_update_daemon(["radio"]) is False
    assert daemon.repeater_handler.airtime_mgr.preamble_length == 8
    assert radio.preamble_length == 8

    monkeypatch.setattr(radio, "_push_config_live", lambda changed: True)
    assert manager.live_update_daemon(["radio"]) is True
    assert radio.preamble_length == 16
    assert daemon.repeater_handler.airtime_mgr.preamble_length == 16

    config["radio"]["preamble_length"] = 8
    assert manager.live_update_daemon(["radio"]) is True
    assert radio.preamble_length == 8
    assert daemon.repeater_handler.airtime_mgr.preamble_length == 8


def test_live_update_daemon_refreshes_airtime_manager_modulation():
    startup_radio = {
        "frequency": 868000000,
        "bandwidth": 125000,
        "spreading_factor": 7,
        "coding_rate": 5,
        "tx_power": 14,
        "preamble_length": 8,
    }
    updated_radio = {
        "frequency": 915000000,
        "bandwidth": 125000,
        "spreading_factor": 12,
        "coding_rate": 5,
        "tx_power": 14,
        "preamble_length": 8,
    }
    config = {"radio": dict(startup_radio)}
    radio = _DummySX1262Radio()
    daemon = _DummyDaemon(config, radio)
    airtime_mgr = daemon.repeater_handler.airtime_mgr
    before = airtime_mgr.calculate_airtime(50)
    assert math.isclose(before, 97.536, rel_tol=1e-9)

    config["radio"] = dict(updated_radio)
    manager = ConfigManager("/tmp/config.yaml", config, daemon)
    assert manager.live_update_daemon(["radio"])

    assert airtime_mgr.spreading_factor == 12
    assert airtime_mgr.bandwidth == 125000
    assert airtime_mgr.preamble_length == 8
    assert math.isclose(airtime_mgr.calculate_airtime(50), 2301.952, rel_tol=1e-9)


def test_failed_live_radio_apply_leaves_airtime_manager_unchanged():
    startup_radio = {
        "frequency": 868000000,
        "bandwidth": 125000,
        "spreading_factor": 7,
        "coding_rate": 5,
        "tx_power": 14,
        "preamble_length": 8,
    }
    config = {"radio": dict(startup_radio)}
    radio = _DummySX1262Radio(apply_ok=False)
    daemon = _DummyDaemon(config, radio)
    airtime_mgr = daemon.repeater_handler.airtime_mgr

    config["radio"] = {
        "frequency": 915000000,
        "bandwidth": 125000,
        "spreading_factor": 12,
        "coding_rate": 5,
        "tx_power": 14,
        "preamble_length": 8,
    }
    manager = ConfigManager("/tmp/config.yaml", config, daemon)
    assert manager.live_update_daemon(["radio"]) is False

    assert airtime_mgr.spreading_factor == 7
    assert math.isclose(airtime_mgr.calculate_airtime(50), 97.536, rel_tol=1e-9)


def test_live_duty_cycle_update_refreshes_the_cached_limit():
    config = {
        "radio": {
            "frequency": 868000000,
            "bandwidth": 125000,
            "spreading_factor": 7,
            "coding_rate": 5,
            "preamble_length": 8,
        },
        "duty_cycle": {"max_airtime_per_minute": 3600, "enforcement_enabled": True},
    }
    budgets = AirtimeBudgets(config)
    handler = _DummyRepeaterHandler(config)
    handler.airtime_budgets = budgets
    handler.airtime_mgr = budgets.default
    daemon = _DummyDaemon(config, _DummySX1262Radio())
    daemon.repeater_handler = handler
    manager = ConfigManager("/tmp/config.yaml", config, daemon)

    config["duty_cycle"]["max_airtime_per_minute"] = 600
    assert manager.live_update_daemon(["duty_cycle"])

    assert budgets.default.max_airtime_per_minute == 600


def test_non_default_radio_change_requires_restart_and_keeps_runtime_metering():
    config = {
        "radio": {
            "frequency": 910100000,
            "bandwidth": 500000,
            "spreading_factor": 7,
            "coding_rate": 5,
            "preamble_length": 8,
        },
        "radios": [
            {
                "id": "local",
                "radio_type": "sx1262",
                "radio": {"frequency": 910100000, "bandwidth": 500000},
            },
            {
                "id": "link",
                "radio_type": "sx1262",
                "radio": {"frequency": 910525000, "bandwidth": 62500},
            },
        ],
        "fabric": {"use_fabric": True, "default_radio": "local"},
        "duty_cycle": {"max_airtime_per_minute": 3600, "enforcement_enabled": True},
    }
    budgets = AirtimeBudgets(config)
    old_airtime = budgets.for_radio("link").calculate_airtime(50)
    handler = _DummyRepeaterHandler(config)
    handler.airtime_budgets = budgets
    handler.airtime_mgr = budgets.default
    daemon = _DummyDaemon(config, _DummySX1262Radio())
    daemon.repeater_handler = handler
    manager = ConfigManager("/tmp/config.yaml", config, daemon)

    config["radios"][1]["radio"]["bandwidth"] = 500000
    assert manager.live_update_daemon(["radios"]) is False

    assert budgets.for_radio("link").calculate_airtime(50) == old_airtime


class _DummyKissHwRadio:
    """KissModemWrapper AGC/FEM surface; records commands sent to the modem."""

    def __init__(
        self, caps=("agc", "rx", "tx"), applied=None, fem_sticks=True, agc_step=4, agc_max=1020
    ):
        self.caps = set(caps)
        self.applied_hardware_config = dict(applied or {})
        self.fem_sticks = fem_sticks  # False: modem reports a state other than requested
        self.agc_step = agc_step
        self.agc_max = agc_max
        self.calls = []

    def effective_agc_reset_interval(self, seconds):
        if isinstance(seconds, bool) or not isinstance(seconds, int):
            return None
        if not 0 <= seconds <= self.agc_max:
            return None
        return seconds - seconds % self.agc_step

    def supports_agc_reset_control(self):
        return "agc" in self.caps

    def supports_fem_rx_gain(self):
        return "rx" in self.caps

    def supports_fem_tx_gain(self):
        return "tx" in self.caps

    def set_agc_reset_interval(self, seconds):
        self.calls.append(("agc", seconds))
        effective = self.effective_agc_reset_interval(seconds)
        if effective is None:
            raise ValueError("out of range")
        self.applied_hardware_config["agc_reset_interval_seconds"] = effective
        return effective

    def supports_rx_boosted_gain(self):
        return "boost" in self.caps

    def set_rx_boosted_gain(self, enabled):
        self.calls.append(("boost", enabled))
        self.applied_hardware_config["rx_boosted_gain"] = enabled
        return enabled

    def set_fem_state(self, rx_gain=None, tx_gain=None):
        self.calls.append(("fem", rx_gain, tx_gain))
        state = {}
        for key, value in (("rx_gain", rx_gain), ("tx_gain", tx_gain)):
            if value is not None:
                state[key] = value if self.fem_sticks else not value
                self.applied_hardware_config[f"fem_{key}"] = state[key]
        return state


def _kiss_manager(config, radio):
    daemon = _DummyDaemon(config, radio)
    return ConfigManager("/tmp/config.yaml", config, daemon), daemon


def test_live_kiss_update_applies_changed_agc_and_fem():
    config = {
        "kiss": {"port": "/dev/ttyACM0", "agc_reset_interval_seconds": 4, "fem_rx_gain": True}
    }
    radio = _DummyKissHwRadio(applied={"agc_reset_interval_seconds": 30})
    manager, _ = _kiss_manager(config, radio)

    assert manager.live_update_daemon(["kiss"])
    assert radio.calls == [("agc", 4), ("fem", True, None)]


def test_live_kiss_update_skips_settings_already_running():
    config = {"kiss": {"port": "/dev/ttyACM0", "agc_reset_interval_seconds": 10}}
    # The wrapper records the effective (rounded) value, which must count as a match.
    radio = _DummyKissHwRadio(applied={"agc_reset_interval_seconds": 8})
    manager, _ = _kiss_manager(config, radio)

    assert manager.live_update_daemon(["repeater"])
    assert radio.calls == []


def test_live_kiss_update_reports_unsupported_settings():
    config = {"kiss": {"port": "/dev/ttyACM0", "fem_rx_gain": True, "fem_tx_gain": True}}
    radio = _DummyKissHwRadio(caps=("agc", "rx"))
    manager, _ = _kiss_manager(config, radio)

    assert manager.live_update_daemon(["kiss"]) is False
    assert radio.calls == [("fem", True, None)]


def test_live_modem_agc_is_not_rounded_to_four_seconds():
    config = {
        "radio_type": "modem_tcp",
        "modem_tcp": {"host": "modem.local", "agc_reset_interval_seconds": 30},
        "kiss": {"agc_reset_interval_seconds": 8},
    }
    # 28 is what a KISS radio would have stored for 30. It must not count as applied.
    radio = _DummyKissHwRadio(agc_step=1, agc_max=3600, applied={"agc_reset_interval_seconds": 28})
    manager, _ = _kiss_manager(config, radio)

    assert manager.live_update_daemon(["modem_tcp"])
    assert radio.calls == [("agc", 30)]
    assert radio.applied_hardware_config["agc_reset_interval_seconds"] == 30


def test_live_modem_agc_already_running_is_not_resent():
    config = {
        "radio_type": "modem_usb",
        "modem_usb": {"port": "/dev/ttyACM0", "agc_reset_interval_seconds": 30},
    }
    radio = _DummyKissHwRadio(agc_step=1, agc_max=3600, applied={"agc_reset_interval_seconds": 30})
    manager, _ = _kiss_manager(config, radio)

    assert manager.live_update_daemon(["modem_usb"])
    assert radio.calls == []


def test_live_modem_is_offered_an_interval_above_the_kiss_limit():
    config = {
        "radio_type": "modem_tcp",
        "modem_tcp": {"host": "modem.local", "agc_reset_interval_seconds": 2000},
    }
    radio = _DummyKissHwRadio(agc_step=1, agc_max=3600)
    manager, _ = _kiss_manager(config, radio)

    assert manager.live_update_daemon(["modem_tcp"])
    assert radio.calls == [("agc", 2000)]


@pytest.mark.parametrize("maximum, interval", [(1020, 1200), (1020, 2000), (3600, 3601)])
def test_live_interval_above_its_range_is_not_sent_and_logs_range(caplog, maximum, interval):
    config = {"kiss": {"port": "/dev/ttyACM0", "agc_reset_interval_seconds": interval}}
    radio = _DummyKissHwRadio(agc_max=maximum)
    manager, _ = _kiss_manager(config, radio)

    assert manager.live_update_daemon(["kiss"]) is False
    assert radio.calls == []
    assert (
        f"AGC reset interval {interval} is outside this radio's range (0-{maximum} seconds)"
        in caplog.text
    )


def test_default_frontend_section_writes_the_default_modem():
    config = {
        "modem_tcp": {"host": "shared"},
        "radios": [
            {"id": "a", "radio_type": "modem_tcp"},
            {"id": "b", "radio_type": "modem_usb", "modem_usb": {"port": "/dev/ttyACM0"}},
        ],
        "fabric": {"default_radio": "b"},
    }
    manager = ConfigManager("/tmp/config.yaml", config, None)

    manager.default_frontend_section()["agc_reset_interval_seconds"] = 30

    assert config["radios"][1]["modem_usb"]["agc_reset_interval_seconds"] == 30
    assert "agc_reset_interval_seconds" not in config["modem_tcp"]
    assert "modem_tcp" not in config["radios"][0]


def test_live_kiss_update_ignores_legacy_key_on_non_kiss_radio():
    config = {
        "repeater": {"agc_reset_interval": 8},
        "radio": {
            "frequency": 915000000,
            "bandwidth": 250000,
            "spreading_factor": 10,
            "coding_rate": 6,
            "tx_power": 20,
        },
    }
    manager, _ = _kiss_manager(config, _DummySX1262Radio())
    assert manager.live_update_daemon(["repeater"])


class _DummyFabric:
    def __init__(self, radios, default_radio_id):
        self.radios = radios
        self.default_radio_id = default_radio_id


def test_default_physical_radio_unwraps_fabric_and_adapters():
    a, b = _DummyKissHwRadio(), _DummyKissHwRadio()
    fabric_radio = type("FabricRadio", (), {})()
    fabric_radio.fabric = _DummyFabric({"a": a, "b": b}, "b")
    adapter = type("Adapter", (), {})()
    adapter._radio = fabric_radio
    manager = ConfigManager("/tmp/config.yaml", {}, type("D", (), {"radio": adapter})())
    assert manager.default_physical_radio() is b


def test_default_kiss_section_is_scoped_to_the_default_radios_entry():
    shared = {"port": "/dev/ttyACM0"}
    config = {
        "kiss": shared,
        "radios": [{"id": "a", "radio_type": "kiss"}, {"id": "b", "radio_type": "kiss"}],
        "fabric": {"default_radio": "b"},
    }
    manager = ConfigManager("/tmp/config.yaml", config, None)

    section = manager.default_kiss_section()
    section["fem_rx_gain"] = True

    assert config["radios"][1]["kiss"] == {"port": "/dev/ttyACM0", "fem_rx_gain": True}
    assert shared == {"port": "/dev/ttyACM0"}  # radio "a" still inherits the untouched section
    assert "kiss" not in config["radios"][0]


def test_default_kiss_section_single_radio_uses_top_level():
    config = {}
    manager = ConfigManager("/tmp/config.yaml", config, None)
    manager.default_kiss_section()["agc_reset_interval_seconds"] = 4
    assert config == {"kiss": {"agc_reset_interval_seconds": 4}}


def test_live_kiss_update_retries_setting_that_never_reached_the_modem():
    """Desired values sit in the wrapper's radio_config from boot even when the
    startup apply failed; only confirmed state may cause a skip."""
    config = {
        "kiss": {"port": "/dev/ttyACM0", "agc_reset_interval_seconds": 4, "fem_rx_gain": True}
    }
    radio = _DummyKissHwRadio()  # nothing confirmed on this link
    radio.radio_config = {"agc_reset_interval_seconds": 4, "fem_rx_gain": True}
    manager, _ = _kiss_manager(config, radio)

    assert manager.live_update_daemon(["kiss"])
    assert radio.calls == [("agc", 4), ("fem", True, None)]


def test_live_kiss_update_fails_when_modem_reports_other_fem_state():
    config = {"kiss": {"port": "/dev/ttyACM0", "fem_tx_gain": True}}
    radio = _DummyKissHwRadio(fem_sticks=False)
    manager, _ = _kiss_manager(config, radio)
    assert manager.live_update_daemon(["kiss"]) is False


def test_live_kiss_update_applies_rx_boosted_gain_once():
    config = {"kiss": {"port": "/dev/ttyACM0", "rx_boosted_gain": False}}
    radio = _DummyKissHwRadio(caps=("agc", "boost"))
    manager, _ = _kiss_manager(config, radio)

    assert manager.live_update_daemon(["kiss"])
    assert manager.live_update_daemon(["kiss"])
    assert radio.calls == [("boost", False)]


def test_live_kiss_update_rx_boosted_gain_unsupported():
    config = {"kiss": {"port": "/dev/ttyACM0", "rx_boosted_gain": True}}
    manager, _ = _kiss_manager(config, _DummyKissHwRadio(caps=("agc",)))
    assert manager.live_update_daemon(["kiss"]) is False


def test_security_refresh_reports_whether_the_live_acl_took_the_passwords():
    from types import SimpleNamespace

    config = {"repeater": {"security": {"ro_password": "readonly"}}}
    daemon = SimpleNamespace(
        config={"repeater": {}},
        login_helper=SimpleNamespace(refresh_repeater_security=lambda cfg: False),
    )
    manager = ConfigManager("/tmp/config.yaml", config, daemon)
    assert manager.refresh_repeater_security() is False
    daemon.login_helper.refresh_repeater_security = lambda cfg: True
    assert manager.refresh_repeater_security() is True
    assert ConfigManager("/tmp/config.yaml", config).refresh_repeater_security() is None


def test_live_update_refreshes_the_acl_from_the_saved_config_under_the_lock():
    """A late, unlocked refresh could restore a password a newer save replaced."""
    from types import SimpleNamespace

    from repeater.config_manager import _CONFIG_WRITE_LOCK

    config = {"repeater": {"security": {"guest_password": "newest"}}}
    seen = []
    daemon = SimpleNamespace(
        config={"repeater": {}},
        login_helper=SimpleNamespace(
            refresh_repeater_security=lambda cfg: seen.append(
                (_CONFIG_WRITE_LOCK._is_owned(), cfg["repeater"]["security"]["guest_password"])
            )
        ),
    )
    ConfigManager("/tmp/config.yaml", config, daemon).live_update_daemon(["repeater"])
    assert seen == [(True, "newest")]


def test_live_http_update_lazily_initializes_server_only_when_enabled(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    import repeater.service_utils as su

    monkeypatch.setattr(su, "_is_cherrypy_engine_running", lambda: False)
    started = []
    ensure_calls = []

    class _HttpDaemon:
        def __init__(self, cfg):
            self.config = cfg
            self.http_server = None

        def ensure_http_server(self):
            ensure_calls.append(True)
            self.http_server = SimpleNamespace(
                host="0.0.0.0",
                port=8000,
                start=MagicMock(
                    side_effect=lambda: started.append(
                        (self.http_server.host, self.http_server.port)
                    )
                ),
                stop=MagicMock(),
            )
            return self.http_server

    config = {"http": {"enabled": False, "host": "0.0.0.0", "port": 8000}}
    daemon = _HttpDaemon(config)
    manager = ConfigManager("/tmp/config.yaml", config, daemon)

    assert manager.live_update_daemon(["http"]) is True
    assert ensure_calls == []
    assert daemon.http_server is None

    config["http"].update({"enabled": True, "host": "127.0.0.1", "port": 8181})
    assert manager.live_update_daemon(["http"]) is True
    assert ensure_calls == [True]
    assert started == [("127.0.0.1", 8181)]
