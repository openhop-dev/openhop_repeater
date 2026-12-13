"""With repeater.identity_file set, the private key lives in that file only (issue 586)."""

import base64
import os
import stat

import yaml

from repeater.config import load_config, save_config
from repeater.config_manager import ConfigManager

KEY = bytes(range(32))


def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def test_save_config_does_not_write_the_key_of_an_identity_file(tmp_path):
    path = tmp_path / "config.yaml"
    config = {
        "repeater": {"identity_file": "/x/identity.key", "identity_key": KEY, "mode": "forward"}
    }
    assert save_config(config, str(path))
    written = yaml.safe_load(path.read_text())["repeater"]
    assert "identity_key" not in written
    assert written["identity_file"] == "/x/identity.key" and written["mode"] == "forward"
    assert config["repeater"]["identity_key"] == KEY  # the running config keeps it


def test_save_config_keeps_a_key_that_lives_in_the_config(tmp_path):
    for identity_file in (None, ""):
        path = tmp_path / "config.yaml"
        config = {"repeater": {"identity_file": identity_file, "identity_key": KEY}}
        assert save_config(config, str(path))
        assert yaml.safe_load(path.read_text())["repeater"]["identity_key"] == KEY


def test_the_dashboard_save_does_not_write_it_either(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("repeater: {}\n")
    manager = ConfigManager.__new__(ConfigManager)
    manager.config_path = str(path)
    config = {"repeater": {"identity_file": "/x/identity.key", "identity_key": KEY}}
    assert manager._persist_config(config, normalize_modem=False)
    assert "identity_key" not in yaml.safe_load(path.read_text())["repeater"]
    assert config["repeater"]["identity_key"] == KEY


def test_the_identity_file_wins_over_a_copy_left_in_the_config(tmp_path, monkeypatch):
    key_file = tmp_path / "identity.key"
    key_file.write_bytes(base64.b64encode(KEY))
    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump({"repeater": {"identity_file": str(key_file), "identity_key": bytes(32)}})
    )
    monkeypatch.setenv("OPENHOP_REPEATER_CONFIG", str(path))
    assert load_config(str(path))["repeater"]["identity_key"] == KEY


def test_save_config_keeps_the_mode_of_a_private_config(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("repeater: {}\n")
    os.chmod(path, 0o600)
    assert save_config({"repeater": {"identity_key": KEY}}, str(path))
    assert _mode(path) == 0o600
    assert _mode(tmp_path / "config.yaml.backup") == 0o600
