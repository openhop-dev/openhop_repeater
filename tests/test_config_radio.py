from types import SimpleNamespace

import yaml

from repeater.config import BaselineCrcCounterRadio, load_config


def test_baseline_crc_counter_radio_reports_delta_from_initial_raw_count():
    raw = SimpleNamespace(crc_error_count=20_000, frequency=869_618_000)
    radio = BaselineCrcCounterRadio(raw)

    assert radio.frequency == 869_618_000
    assert radio.crc_error_count == 0

    raw.crc_error_count = 20_003

    assert radio.crc_error_count == 3


def test_baseline_crc_counter_radio_handles_delayed_modem_counter():
    raw = SimpleNamespace(crc_error_count=0)
    radio = BaselineCrcCounterRadio(raw)

    assert radio.crc_error_count == 0

    raw.crc_error_count = 145
    assert radio.crc_error_count == 0

    raw.crc_error_count = 148
    assert radio.crc_error_count == 3


def test_load_config_prefers_openhop_env_names(tmp_path, monkeypatch):
    legacy_path = tmp_path / "legacy.yaml"
    openhop_path = tmp_path / "openhop.yaml"
    legacy_path.write_text("repeater:\n  identity_key: legacy\n", encoding="utf-8")
    openhop_path.write_text("repeater:\n  identity_key: openhop\n", encoding="utf-8")

    monkeypatch.setenv("PYMC_REPEATER_CONFIG", str(legacy_path))
    monkeypatch.setenv("OPENHOP_REPEATER_CONFIG", str(openhop_path))
    monkeypatch.setenv("PYMC_REPEATER_LOG_LEVEL", "WARNING")
    monkeypatch.setenv("OPENHOP_REPEATER_LOG_LEVEL", "DEBUG")

    config = load_config()

    assert config["repeater"]["identity_key"] == "openhop"
    assert config["logging"]["level"] == "DEBUG"


def test_load_config_warns_once_per_sx1262_enable_pin_conflict(tmp_path, caplog):
    path = tmp_path / "config.yaml"
    data = {
        "repeater": {"identity_key": "test", "security": {}},
        "sx1262": {"en_pin": 26, "en_pins": [0]},
        "radios": [
            {"id": "link", "sx1262": {"en_pin": 12, "en_pins": [13, 14]}},
            {"id": "local", "sx1262": {"en_pin": 25}},
            # The normal shape for boards that use the list: no warning.
            {"id": "rak", "sx1262": {"en_pin": -1, "en_pins": [26, 23]}},
            {"id": "same", "sx1262": {"en_pin": 26, "en_pins": [26]}},
        ],
    }
    path.write_text(yaml.safe_dump(data))

    config = load_config(str(path))

    assert config["sx1262"] == data["sx1262"]
    assert config["radios"] == data["radios"]
    warnings = [
        record.getMessage()
        for record in caplog.records
        if record.name == "Config" and record.levelname == "WARNING"
    ]
    assert warnings == [
        "sx1262 has both en_pin=26 and en_pins=[0]; en_pins will be used.",
        "radios[0].sx1262 (radio 'link') has both en_pin=12 and en_pins=[13, 14]; en_pins will be used.",
    ]
