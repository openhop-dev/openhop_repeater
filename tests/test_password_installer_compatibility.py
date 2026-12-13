"""Run the actual updater/profile functions against disposable configs and real yq."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from repeater.passwords import hash_password

ROOT = Path(__file__).resolve().parents[1]


def function(script, name):
    text = (ROOT / script).read_text()
    start = text.index(name + "() {")
    return text[start : text.index("\n}\n", start) + 3]


def run_shell(probe, env):
    environment = os.environ.copy()
    environment.pop("BASH_ENV", None)
    environment.update(env)
    environment["PATH"] = str(Path(sys.executable).parent) + os.pathsep + environment["PATH"]
    subprocess.run(
        ["bash", "--noprofile", "--norc"],
        input="set -eu\n" + probe,
        text=True,
        capture_output=True,
        env=environment,
        check=True,
    )


@pytest.fixture
def yq():
    value = os.environ.get("OPENHOP_TEST_YQ") or shutil.which("yq")
    if not value:
        pytest.skip("mikefarah/yq needed for real installer merge checks")
    return value


@pytest.mark.parametrize("state", ["legacy", "opted-in", "external", "new"])
def test_management_update_preserves_opt_in_and_external_omissions(tmp_path, yq, state):
    config = tmp_path / "config.yaml"
    security = {"admin_password": "old-admin"}
    if state == "opted-in":
        security["hash_passwords"] = True
    if state == "external":
        security = {
            "hash_passwords": True,
            "credentials_file": "passwords.yaml",
            "credentials_revision": "test",
        }
    if state != "new":
        config.write_text(yaml.safe_dump({"repeater": {"security": security}}))
    source = tmp_path / "source"
    source.mkdir()
    (source / "config.yaml.example").write_text((ROOT / "config.yaml.example").read_text())
    body = function("manage.sh", "validate_and_update_config").replace(
        'local YQ_CMD="/usr/local/bin/yq"', 'local YQ_CMD="$TEST_YQ"'
    )
    run_shell(
        body + "\nvalidate_and_update_config\n",
        {"CONFIG_DIR": str(tmp_path), "SCRIPT_DIR": str(source), "TEST_YQ": yq},
    )
    result = yaml.safe_load(config.read_text())["repeater"]["security"]
    assert result.get("hash_passwords", False) is (state != "legacy")
    if state == "external":
        assert not set(result).intersection({"admin_password", "guest_password", "ro_password"})


@pytest.mark.parametrize("external", [False, True])
def test_buildroot_radio_profile_preserves_password_source_and_representation(
    tmp_path, yq, external
):
    security = {"hash_passwords": True, "admin_password": hash_password("test-admin")}
    if external:
        security = {
            "hash_passwords": True,
            "credentials_file": "passwords.yaml",
            "credentials_revision": "test",
        }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"repeater": {"security": security}, "radio": {}}))
    (tmp_path / "config.yaml.example").write_text((ROOT / "config.yaml.example").read_text())
    boards = json.loads((ROOT / "radio-settings-buildroot.json").read_text())["buildroot_hardware"]
    board = next(iter(boards))
    functions = "\n".join(
        function("buildroot-manage.sh", name)
        for name in ("get_config_value", "write_repeater_config", "configure_radio_profile")
    )
    stubs = """
ensure_root() { :; }
ensure_yq() { printf '%s' "$TEST_YQ"; }
select_buildroot_board() { printf '%s' "$TEST_BOARD"; }
get_radio_frequency_mhz() { printf '869.618'; }
get_radio_bandwidth_khz() { printf '62.5'; }
get_buildroot_board_field() { printf '22'; }
get_buildroot_board_label() { printf 'test'; }
service_exists() { return 1; }
info() { :; }
warn() { :; }
"""
    run_shell(
        functions + stubs + "\nconfigure_radio_profile\n",
        {
            "CONFIG_DIR": str(tmp_path),
            "TEST_YQ": yq,
            "TEST_BOARD": board,
            "RADIO_SETTINGS_JSON": str(ROOT / "radio-settings.json"),
            "BUILDROOT_RADIO_SETTINGS_JSON": str(ROOT / "radio-settings-buildroot.json"),
        },
    )
    merged = yaml.safe_load(path.read_text())
    assert merged["http"]["enabled"] is True
    result = merged["repeater"]["security"]
    for key, value in security.items():
        assert result[key] == value
    if external:
        assert "admin_password" not in result
