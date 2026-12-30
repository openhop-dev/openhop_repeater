"""Apply only hardware settings to temp files; never run prompts or service commands."""

import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


def apply_hardware(tmp_path, hardware, config, *, hardware_config=ROOT / "radio-settings.json"):
    config_file = tmp_path / "config.yaml"
    config_file.write_text(config)

    source = (ROOT / "setup-radio-config.sh").read_text()
    sed_options = source.split("# Detect OS and set appropriate sed parameters", 1)[1].split(
        'echo "=== openHop Repeater Radio Configuration ==="', 1
    )[0]
    apply_section = source.split("# Extract hardware-specific settings", 1)[1].split(
        "# Cleanup", 1
    )[0]
    env = dict(
        os.environ,
        RADIO_TYPE="sx1262",
        hw_key=hardware,
        HARDWARE_CONFIG=str(hardware_config),
        CONFIG_FILE=str(config_file),
    )
    env.pop("BASH_ENV", None)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc"],
        input="# Detect OS and set appropriate sed parameters"
        + sed_options
        + "\n# Extract hardware-specific settings"
        + apply_section,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == ""
    return yaml.safe_load(config_file.read_text())


@pytest.mark.parametrize(
    "hardware,old_pin,expected",
    [("pimesh-1w-v2", -1, 26), ("ultrapeater-e22p", None, 21), ("zebra-duo-hat-r0", 26, -1)],
)
def test_setup_applies_enable_pin_from_hardware_preset(tmp_path, hardware, old_pin, expected):
    config = (ROOT / "config.yaml.example").read_text()
    config = config.replace("  en_pin: -1\n", "" if old_pin is None else f"  en_pin: {old_pin}\n")
    config += "\nunrelated:\n  en_pin: 99\n"
    # A list left over from an earlier board must not override the preset's pin.
    config = config.replace("sx1262:\n", "sx1262:\n  en_pins:\n    - 0\n", 1)

    written = apply_hardware(tmp_path, hardware, config)
    assert written["sx1262"].get("en_pin") == expected
    assert "en_pins" not in written["sx1262"]
    assert written["unrelated"]["en_pin"] == 99


def test_setup_removes_inline_enable_pins_list(tmp_path):
    config = (ROOT / "config.yaml.example").read_text()
    config = config.replace("sx1262:\n", "sx1262:\n  en_pins: [0]\n", 1)

    written = apply_hardware(tmp_path, "pimesh-1w-v2", config)
    assert written["sx1262"]["en_pin"] == 26
    assert "en_pins" not in written["sx1262"]


def test_setup_applies_single_enable_pin_when_preset_list_is_empty(tmp_path):
    config = (ROOT / "config.yaml.example").read_text()
    config = config.replace("# en_pins: [26, 23]", "en_pins: [0]")
    hardware_config = tmp_path / "radio-settings.json"
    hardware_config.write_text(json.dumps({"hardware": {"single": {"en_pin": 26, "en_pins": []}}}))

    written = apply_hardware(tmp_path, "single", config, hardware_config=hardware_config)
    assert written["sx1262"]["en_pin"] == 26
    assert "en_pins" not in written["sx1262"]


def test_setup_applies_enable_pins_from_hardware_preset(tmp_path):
    config = (ROOT / "config.yaml.example").read_text()
    config += "\nunrelated:\n  en_pin: 99\n"

    written = apply_hardware(tmp_path, "rak6421-13300x-slot2", config)
    assert written["sx1262"]["en_pins"] == [26, 23]
    assert written["sx1262"]["en_pin"] == -1
    assert written["unrelated"]["en_pin"] == 99


def test_setup_replaces_existing_enable_pins_list(tmp_path):
    config = (ROOT / "config.yaml.example").read_text()
    config = config.replace("# en_pins: [26, 23]", "en_pins:\n    - 0")

    written = apply_hardware(tmp_path, "ultrapeaterzero-e22p", config)
    assert written["sx1262"]["en_pins"] == [17, 16]


def test_setup_drives_station_g3_lna_bypass_as_tx_enable(tmp_path):
    # GPIO23 bypasses the G3's LNA when high, so it follows TXEN, not RXEN.
    config = (ROOT / "config.yaml.example").read_text()

    written = apply_hardware(tmp_path, "bq-station-g3", config)
    assert written["sx1262"]["txen_pin"] == 23
    assert written["sx1262"]["rxen_pin"] == -1
