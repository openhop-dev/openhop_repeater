"""Local grant management uses existing private disk state, never the daemon."""

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from repeater.mcp.store import OAuthStore, StoreError
from tests.test_mcp_oauth_store import CLIENT, RESOURCE, credential, issue


def test_live_existing_inspection_is_read_only_and_mutation_is_concurrent(tmp_path):
    directory = tmp_path / "oauth"
    live = OAuthStore(directory, credential)
    try:
        client = live.register_client(CLIENT)
        result = issue(live, client)
        before = {
            p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns, p.stat().st_ctime_ns)
            for p in directory.iterdir()
        }
        inspector = OAuthStore.open_existing(directory)
        assert inspector is not None
        try:
            grants = inspector.list_grants()
            assert len(grants) == 1
        finally:
            inspector.close()
        assert {
            p.name: (p.read_bytes(), p.stat().st_ino, p.stat().st_mtime_ns, p.stat().st_ctime_ns)
            for p in directory.iterdir()
        } == before
        manager = OAuthStore.open_existing(directory, readonly=False)
        try:
            assert manager.revoke_grant(grants[0]["grant_id"]) is True
        finally:
            manager.close()
        assert live.verify_access(result["access_token"], RESOURCE) is None
    finally:
        live.close()
    absent = tmp_path / "absent"
    with pytest.raises(StoreError):
        OAuthStore.open_existing(absent)
    assert not absent.exists()


def test_explicit_reset_requires_stopped_lock_and_preserves_lock_inode(tmp_path):
    directory = tmp_path / "oauth"
    live = OAuthStore(directory, credential)
    inode = (directory / "store.lock").stat().st_ino
    try:
        with pytest.raises(StoreError, match="confirmation_required"):
            OAuthStore.reset(directory)
        with pytest.raises(StoreError, match="store_locked"):
            OAuthStore.reset(directory, confirm=True)
        assert (directory / "store.lock").stat().st_ino == inode
    finally:
        live.close()
    old_marker = json.loads((directory / "initialized.json").read_text())
    OAuthStore.reset(directory, confirm=True)
    assert {p.name for p in directory.iterdir()} == {"store.lock"}
    assert (directory / "store.lock").stat().st_ino == inode
    fresh = OAuthStore(directory, credential)
    fresh.close()
    assert json.loads((directory / "initialized.json").read_text())["epoch"] != old_marker["epoch"]


def run_cli(config, *arguments):
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    return subprocess.run(
        [sys.executable, "-m", "repeater.mcp.grants", "--config", str(config), *arguments],
        capture_output=True,
        text=True,
        env=env,
        timeout=10,
    )


def test_cli_list_and_mutations_use_existing_storage_without_bootstrap(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text(
        "storage:\n  storage_dir: ./state\nrepeater:\n  security:\n"
        "    admin_password: synthetic-password\n"
    )
    directory = tmp_path / "state" / "mcp"
    live = OAuthStore(directory, credential)
    try:
        client = live.register_client(CLIENT)
        token = issue(live, client)["access_token"]
        result = run_cli(config, "list")
        assert result.returncode == 0
        assert result.stdout.strip().startswith("[")
        grants = json.loads(result.stdout)
        assert len(grants) == 1
        result = run_cli(config, "revoke", grants[0]["grant_id"])
        assert result.returncode == 0 and json.loads(result.stdout)["revoked"] is True
        assert live.verify_access(token, RESOURCE) is None
        issue(live, client)
        result = run_cli(config, "revoke-all")
        assert result.returncode == 0 and json.loads(result.stdout)["revoked"] == 1
        assert live.list_grants() == []
        result = run_cli(config, "reset", "--confirm")
        assert result.returncode != 0 and "store_locked" in result.stderr
    finally:
        live.close()
    assert run_cli(config, "reset").returncode != 0
    result = run_cli(config, "reset", "--confirm")
    assert result.returncode == 0 and json.loads(result.stdout)["reset"] is True
    config_before = config.read_bytes()
    result = run_cli(config, "list")
    assert result.returncode != 0
    assert not (directory / "oauth.sqlite3").exists()
    assert config.read_bytes() == config_before
    assert not (tmp_path / "identity.key").exists()


def test_grants_cli_interface_exists():
    assert (Path(__file__).parents[1] / "repeater/mcp/grants.py").is_file()


def test_cli_real_execution_does_not_import_daemon_sdk_or_full_config(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("storage:\n  storage_dir: ./state\n")
    live = OAuthStore(tmp_path / "state" / "mcp", credential)
    script = """
import json, sys
from repeater.mcp.grants import main
status = main(['--config', sys.argv[1], 'list'])
forbidden = ('repeater.main', 'repeater.config', 'openhop_core', 'mcp', 'cherrypy')
print(json.dumps({'imported': [name for name in forbidden if name in sys.modules]}))
sys.exit(status)
"""
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    try:
        result = subprocess.run(
            [sys.executable, "-c", script, str(config)],
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        assert result.returncode == 0
        assert json.loads(result.stdout.splitlines()[-1]) == {"imported": []}
    finally:
        live.close()


def test_cli_configuration_errors_never_include_supplied_values(tmp_path):
    config = tmp_path / "config.yaml"
    config.write_text("storage: [sensitive-config-value]\n")
    result = run_cli(config, "list")
    assert result.returncode == 1
    assert result.stderr.strip() == "OAuth store: config_invalid"
    assert not result.stdout


def test_grants_are_safe_metadata_and_locally_revocable(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        client = store.register_client(CLIENT)
        one, two = issue(store, client), issue(store, client)
        grants = store.list_grants()
        assert len(grants) == 2
        serialized = json.dumps(grants)
        assert all(one[key] not in serialized for key in ("access_token", "refresh_token"))
        assert all("token" not in key and "hash" not in key for grant in grants for key in grant)
        assert store.revoke_grant(grants[0]["grant_id"]) is True
        assert store.revoke_grant(grants[0]["grant_id"]) is False
        assert len(store.list_grants()) == 1
        assert store.revoke_all() == 1
        assert store.list_grants() == []
        assert store.verify_access(one["access_token"], RESOURCE) is None
        assert store.verify_access(two["access_token"], RESOURCE) is None
    finally:
        store.close()
