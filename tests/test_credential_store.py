"""Credential migration and updates against real temporary YAML files."""

import copy
import os
from pathlib import Path

import pytest
import yaml
from openhop_core.protocol import LocalIdentity

from repeater.config_manager import ConfigManager
from repeater.passwords import password_matches


def config(enabled=True):
    return {
        "repeater": {
            "security": {
                "hash_passwords": enabled,
                "admin_password": "test-admin",
                "guest_password": "",
                "ro_password": None,
            }
        }
    }


def save_fixture(tmp_path, value):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(value))
    return path


def test_opt_in_hashes_saved_and_live_values_once(tmp_path):
    value = config()
    path = save_fixture(tmp_path, value)
    manager = ConfigManager(str(path), value)
    assert manager.save_to_file()
    stored = yaml.safe_load(path.read_text())
    assert isinstance(stored["repeater"]["security"]["admin_password"], dict)
    assert "test-admin" not in path.read_text()
    assert password_matches("test-admin", value["repeater"]["security"]["admin_password"])
    first = path.read_bytes()
    assert manager.save_to_file()
    assert path.read_bytes() == first


def test_opt_out_keeps_existing_long_plaintext_unchanged(tmp_path):
    value = config(False)
    value["repeater"]["security"]["admin_password"] = "legacy-password-is-long"
    path = save_fixture(tmp_path, value)
    assert ConfigManager(str(path), value).save_to_file()
    assert yaml.safe_load(path.read_text()) == value


def test_failed_enable_keeps_every_password_and_flag_committed(tmp_path):
    value = config(False)
    value["repeater"]["security"]["ro_password"] = "ü" * 8
    path = save_fixture(tmp_path, value)
    before, live = path.read_bytes(), copy.deepcopy(value)
    result = ConfigManager(str(path), value).update_nested(
        "repeater.security.hash_passwords", True, False
    )
    assert not result["success"]
    assert path.read_bytes() == before
    assert value == live


def test_changed_legacy_password_also_respects_wire_limit(tmp_path):
    value = config(False)
    path = save_fixture(tmp_path, value)
    result = ConfigManager(str(path), value).update_nested(
        "repeater.security.admin_password", "x" * 16, False
    )
    assert not result["success"]
    assert value["repeater"]["security"]["admin_password"] == "test-admin"


def test_importing_identical_hash_for_different_roles_is_rejected(tmp_path):
    value = config()
    path = save_fixture(tmp_path, value)
    manager = ConfigManager(str(path), value)
    assert manager.save_to_file()
    before = path.read_bytes()
    security = copy.deepcopy(value["repeater"]["security"])
    security["guest_password"] = copy.deepcopy(security["admin_password"])
    assert not manager.update_and_save({"repeater": {"security": security}}, live_update=False)[
        "saved"
    ]
    assert path.read_bytes() == before


def test_external_file_owns_credentials_and_failed_config_commit_cannot_rotate_them(
    tmp_path, monkeypatch
):
    value = config()
    value["repeater"]["security"]["credentials_file"] = "passwords.yaml"
    path = save_fixture(tmp_path, value)
    manager = ConfigManager(str(path), value)
    assert manager.save_to_file()
    credential_path = tmp_path / "passwords.yaml"
    assert credential_path.exists()
    assert credential_path.stat().st_mode & 0o777 == 0o600
    assert "admin_password" not in path.read_text()
    original = copy.deepcopy(value)
    real_replace = os.replace

    def fail_config(source, destination):
        if Path(destination) == path:
            raise OSError("simulated write failure")
        return real_replace(source, destination)

    monkeypatch.setattr(os, "replace", fail_config)
    result = manager.update_nested("repeater.security.admin_password", "changed-admin", False)
    assert not result["success"]
    assert value == original
    from repeater.credential_store import load_credentials

    recovered = yaml.safe_load(path.read_text())
    load_credentials(recovered, str(path))
    assert password_matches("test-admin", recovered["repeater"]["security"]["admin_password"])
    assert not password_matches(
        "changed-admin", recovered["repeater"]["security"]["admin_password"]
    )


def test_separate_room_credentials_follow_public_identity_after_rename(tmp_path):
    value = config()
    value["repeater"]["security"]["credentials_file"] = "passwords.yaml"
    value["identities"] = {
        "room_servers": [
            {
                "name": "old-name",
                "identity_key": LocalIdentity().get_private_key().hex(),
                "settings": {"admin_password": "room-admin"},
            }
        ]
    }
    path = save_fixture(tmp_path, value)
    manager = ConfigManager(str(path), value)
    assert manager.save_to_file()
    persisted = yaml.safe_load(path.read_text())
    persisted["identities"]["room_servers"][0]["name"] = "new-name"
    from repeater.credential_store import load_credentials

    load_credentials(persisted, str(path))
    assert password_matches(
        "room-admin", persisted["identities"]["room_servers"][0]["settings"]["admin_password"]
    )


def test_startup_preflight_fails_before_any_conversion_with_old_core(tmp_path, monkeypatch):
    from openhop_core.node.handlers.login_server import LoginServerHandler
    from repeater import credential_store

    value = config()
    path = save_fixture(tmp_path, value)
    before = path.read_bytes()
    monkeypatch.setattr(LoginServerHandler, "SUPPORTS_ASYNC_AUTH", False)
    with pytest.raises(credential_store.PasswordStorageError, match="core_upgrade_required"):
        credential_store.prepare_startup(value, str(path))
    assert path.read_bytes() == before


def test_startup_legacy_without_flag_does_not_touch_disk(tmp_path):
    from repeater import credential_store

    value = config()
    del value["repeater"]["security"]["hash_passwords"]
    path = save_fixture(tmp_path, value)
    before = path.read_bytes()
    credential_store.prepare_startup(value, str(path))
    assert path.read_bytes() == before
    assert value["repeater"]["security"]["admin_password"] == "test-admin"


def test_hash_engine_failure_is_safe_recovery_error_without_writes(tmp_path, monkeypatch):
    from argon2.exceptions import HashingError
    from repeater import passwords, credential_store

    value = config()
    path = save_fixture(tmp_path, value)
    before = path.read_bytes()

    def unavailable(*args):
        raise HashingError("synthetic allocation failure")

    monkeypatch.setattr(type(passwords._HASHER), "hash", unavailable)
    with pytest.raises(credential_store.PasswordStorageError, match="hashing_failed"):
        credential_store.prepare_startup(value, str(path))
    assert path.read_bytes() == before


def test_hashed_cli_checks_roles_hides_passwords_and_rejects_oversize(tmp_path):
    from repeater.handler_helpers.mesh_cli import MeshCLI

    value = config()
    value["repeater"]["security"]["ro_password"] = "test-ro"
    path = save_fixture(tmp_path, value)
    manager = ConfigManager(str(path), value)
    assert manager.save_to_file()
    cli = MeshCLI(str(path), value, manager)
    assert cli._cmd_get("ro.password") == "> (set)"
    before = path.read_bytes()
    assert "differ" in cli._cmd_password("password test-ro")
    assert "15" in cli._cmd_password("password " + "x" * 16)
    assert path.read_bytes() == before


def test_raw_config_only_save_preserves_external_passwords(tmp_path):
    from repeater.credential_store import load_credentials

    value = config()
    value["repeater"]["security"]["credentials_file"] = "passwords.yaml"
    path = save_fixture(tmp_path, value)
    assert ConfigManager(str(path), value).save_to_file()
    raw = yaml.safe_load(path.read_text())
    raw["sensors"] = {"enabled": False}
    assert ConfigManager(str(path), raw)._persist_config(raw)
    loaded = yaml.safe_load(path.read_text())
    load_credentials(loaded, str(path))
    assert password_matches("test-admin", loaded["repeater"]["security"]["admin_password"])


def test_external_opt_in_leaves_no_plaintext_in_old_or_new_revisions(tmp_path):
    value = config(False)
    value["repeater"]["security"]["credentials_file"] = "passwords.yaml"
    path = save_fixture(tmp_path, value)
    manager = ConfigManager(str(path), value)
    assert manager.save_to_file()
    assert manager.update_nested("repeater.security.hash_passwords", True, False)["saved"]
    assert "test-admin" not in (tmp_path / "passwords.yaml").read_text()


def test_external_store_refuses_symlinks_and_readable_by_others(tmp_path):
    value = config()
    value["repeater"]["security"]["credentials_file"] = "passwords.yaml"
    path = save_fixture(tmp_path, value)
    manager = ConfigManager(str(path), value)
    assert manager.save_to_file()
    credential_path = tmp_path / "passwords.yaml"
    credential_path.chmod(0o644)
    before = path.read_bytes()
    assert not manager.save_to_file()
    assert path.read_bytes() == before
    credential_path.chmod(0o600)
    target = tmp_path / "target.yaml"
    credential_path.rename(target)
    credential_path.symlink_to(target)
    assert not manager.save_to_file()
    assert credential_path.is_symlink()


def test_startup_migration_changes_credentials_only_not_identity_or_modem_keys(tmp_path):
    from repeater.credential_store import prepare_startup

    value = config()
    identity_file = tmp_path / "identity.key"
    import base64

    identity_file.write_bytes(base64.b64encode(b"\x01" * 32))
    value["repeater"].update(identity_key=b"\x01" * 32, identity_file=str(identity_file))
    value["radio_type"] = "pymc_usb"
    value["pymc_usb"] = {"port": "fake-only"}
    path = save_fixture(tmp_path, value)
    prepare_startup(value, str(path))
    stored = yaml.safe_load(path.read_text())
    assert stored["repeater"]["identity_key"] == b"\x01" * 32
    assert stored["radio_type"] == "pymc_usb" and stored["pymc_usb"] == {"port": "fake-only"}
