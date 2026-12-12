"""Apply only hardware settings to temp files; never run prompts or service commands."""

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "hardware,old_pin,expected",
    [("pimesh-1w-v2", -1, 26), ("ultrapeater-e22p", None, 21), ("zebra-duo-hat-r0", 26, -1)],
)
def test_setup_applies_enable_pin_from_hardware_preset(tmp_path, hardware, old_pin, expected):
    config = (ROOT / "config.yaml.example").read_text()
    config = config.replace("  en_pin: -1\n", "" if old_pin is None else f"  en_pin: {old_pin}\n")
    config += "\nunrelated:\n  en_pin: 99\n"
    config_file = tmp_path / "config.yaml"
    config_file.write_text(config)

    source = (ROOT / "setup-radio-config.sh").read_text()
    sed_options = source.split("# Detect OS and set appropriate sed parameters", 1)[1].split(
        'echo "=== openHop Repeater Radio Configuration ==="', 1
    )[0]
    apply_hardware = source.split("# Extract hardware-specific settings", 1)[1].split(
        "# Cleanup", 1
    )[0]
    env = dict(
        os.environ,
        RADIO_TYPE="sx1262",
        hw_key=hardware,
        HARDWARE_CONFIG=str(ROOT / "radio-settings.json"),
        CONFIG_FILE=str(config_file),
    )
    env.pop("BASH_ENV", None)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc"],
        input="# Detect OS and set appropriate sed parameters"
        + sed_options
        + "\n# Extract hardware-specific settings"
        + apply_hardware,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == ""
    written = yaml.safe_load(config_file.read_text())
    assert written["sx1262"].get("en_pin") == expected
    assert written["unrelated"]["en_pin"] == 99
