"""Security-review regressions using disposable credentials and filesystem state."""

import getpass
import subprocess
import sys

import pytest
import yaml

from repeater.config_manager import ConfigManager
from repeater.credential_store import PasswordStorageError, prepare_startup
from repeater.passwords import hash_password


@pytest.mark.parametrize(
    "key,value", [("admin_password", ["bad-type"]), ("ro_password", True), ("guest_password", 42)]
)
def test_invalid_legacy_types_are_rejected_without_opt_in(tmp_path, key, value):
    data = {"repeater": {"security": {key: value}}}
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data))
    before = path.read_bytes()
    with pytest.raises(PasswordStorageError):
        prepare_startup(data, str(path))
    assert path.read_bytes() == before


def test_whitespace_admin_cannot_silently_complete_setup_during_migration(tmp_path):
    data = {"repeater": {"security": {"hash_passwords": True, "admin_password": " " * 8}}}
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data))
    before = path.read_bytes()
    with pytest.raises(PasswordStorageError, match="blank_admin_password"):
        prepare_startup(data, str(path))
    assert path.read_bytes() == before


@pytest.mark.parametrize("external", [False, True])
def test_local_cli_prompts_instead_of_sending_a_stored_verifier(monkeypatch, external):
    from repeater import local_cli

    security = (
        {"credentials_file": "passwords.yaml"}
        if external
        else {"admin_password": hash_password("test-admin")}
    )
    monkeypatch.setattr(sys, "argv", ["pymc-cli"])
    monkeypatch.setattr(local_cli, "_load_config", lambda _: {"repeater": {"security": security}})
    monkeypatch.setattr(getpass, "getpass", lambda *args, **kwargs: "test-admin")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    received = []
    monkeypatch.setattr(local_cli, "run_client_cli", lambda **kwargs: received.append(kwargs))
    local_cli.main()
    assert received == [{"host": "127.0.0.1", "port": 8000, "password": "test-admin"}]


def _acl(path):
    return subprocess.check_output(["/bin/ls", "-lde", str(path)], text=True).splitlines()[1:]


@pytest.mark.skipif(sys.platform != "darwin", reason="Darwin ACL regression")
@pytest.mark.parametrize("original_acl", [False, True])
def test_config_replace_preserves_acl_without_inheriting_directory_readers(tmp_path, original_acl):
    path = tmp_path / "config.yaml"
    data = {"repeater": {"security": {"hash_passwords": True, "admin_password": "test-admin"}}}
    path.write_text(yaml.safe_dump(data))
    path.chmod(0o600)
    if original_acl:
        subprocess.run(
            ["/bin/chmod", "+a", f"user:{getpass.getuser()} allow read", str(path)], check=True
        )
    before = _acl(path)
    subprocess.run(
        [
            "/bin/chmod",
            "+a",
            "everyone allow read,readattr,readextattr,readsecurity,file_inherit",
            str(tmp_path),
        ],
        check=True,
    )
    assert ConfigManager(str(path), data).save_to_file()
    assert _acl(path) == before


@pytest.mark.skipif(sys.platform != "darwin", reason="Darwin ACL regression")
def test_separate_credentials_with_an_extended_acl_are_rejected(tmp_path):
    data = {
        "repeater": {
            "security": {
                "hash_passwords": True,
                "credentials_file": "passwords.yaml",
                "admin_password": "test-admin",
            }
        }
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data))
    manager = ConfigManager(str(path), data)
    assert manager.save_to_file()
    credential_file = tmp_path / "passwords.yaml"
    subprocess.run(["/bin/chmod", "+a", "everyone allow read", str(credential_file)], check=True)
    before = path.read_bytes()
    assert not manager.save_to_file()
    assert path.read_bytes() == before
