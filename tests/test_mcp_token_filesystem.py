"""Private token SQLite filesystem, crash recovery and anchor invariants."""

import json
import os
import secrets
import sqlite3
import stat
import psutil
import pytest
from repeater.mcp.tokens import MCPTokenStore
from repeater.mcp.store import StoreError

RESOURCE = "http://127.0.0.1:8001/mcp"


def credential():
    return "synthetic-admin-credential"


def test_initialization_writes_ready_anchors(tmp_path):
    directory = tmp_path / "oauth"
    store = MCPTokenStore(directory, credential)
    try:
        assert (directory / "agent-tokens.json").is_file()
        marker = json.loads((directory / "agent-tokens.json").read_text())
        assert marker["state"] == "ready"
        assert marker["version"] == 1
        assert len((directory / "agent-tokens.key").read_bytes()) == 32
        with sqlite3.connect(directory / "agent-tokens.sqlite3") as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 1
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in directory.iterdir())
    finally:
        store.close()
    again = MCPTokenStore(directory, credential)
    again.close()
    assert json.loads((directory / "agent-tokens.json").read_text()) == marker


@pytest.mark.parametrize(
    "damage",
    [
        "missing_db",
        "missing_marker",
        "missing_key",
        "key",
        "epoch",
        "version",
        "initializing",
        "database",
        "schema",
    ],
)
def test_initialized_damage_is_never_recreated(tmp_path, damage):
    directory = tmp_path / "oauth"
    MCPTokenStore(directory, credential).close()
    if damage.startswith("missing_"):
        name = {
            "missing_db": "agent-tokens.sqlite3",
            "missing_marker": "agent-tokens.json",
            "missing_key": "agent-tokens.key",
        }[damage]
        (directory / name).unlink()
    elif damage == "key":
        (directory / "agent-tokens.key").write_bytes(secrets.token_bytes(32))
    elif damage in ("epoch", "version", "initializing"):
        path = directory / "agent-tokens.json"
        marker = json.loads(path.read_text())
        marker[{"epoch": "epoch", "version": "version", "initializing": "state"}[damage]] = {
            "epoch": "mismatched",
            "version": 999,
            "initializing": "initializing",
        }[damage]
        path.write_text(json.dumps(marker))
    elif damage == "database":
        (directory / "agent-tokens.sqlite3").write_bytes(b"not a database")
    else:
        with sqlite3.connect(directory / "agent-tokens.sqlite3") as db:
            db.execute("DROP TABLE meta")
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    with pytest.raises(StoreError) as error:
        MCPTokenStore(directory, credential)
    assert error.value.code == "state_invalid"
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before


def test_ready_store_recovers_a_real_hot_journal_after_process_crash(tmp_path):
    import subprocess
    import sys

    directory = tmp_path / "oauth"
    store = MCPTokenStore(directory, credential)
    client = store.issue("Fixture", RESOURCE, access="read_only")
    store.close()
    script = """
import os, sys
from pathlib import Path
from repeater.mcp.tokens import MCPTokenStore
store = MCPTokenStore(Path(sys.argv[1]), lambda: 'synthetic-admin-credential')
db = store._connect()
db.execute('BEGIN IMMEDIATE')
db.execute('UPDATE agent_tokens SET name=?', ('x' * 8388608,))
os._exit(71)
"""
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    process = subprocess.run(
        [sys.executable, "-c", script, str(directory)], env=env, capture_output=True, timeout=10
    )
    assert process.returncode == 71
    assert (directory / "agent-tokens.sqlite3-journal").exists()
    assert stat.S_IMODE((directory / "agent-tokens.sqlite3-journal").stat().st_mode) == 0o600
    with pytest.raises(StoreError):
        MCPTokenStore.open_existing(directory, credential, readonly=True)
    store = MCPTokenStore(directory, credential)
    try:
        assert store.list_tokens() == [client["token_info"]]
    finally:
        store.close()


@pytest.mark.parametrize("orphan", ["agent-tokens.sqlite3-journal", ".initialized.interrupted"])
def test_orphaned_initialization_artifact_cannot_rebaseline(tmp_path, orphan):
    directory = tmp_path / "oauth"
    directory.mkdir(mode=0o700)
    (directory / orphan).write_bytes(b"interrupted")
    with pytest.raises(StoreError, match="state_invalid"):
        MCPTokenStore(directory, credential)
    assert not (directory / "agent-tokens.json").exists()
    assert not (directory / "agent-tokens.key").exists()
    assert not (directory / "agent-tokens.sqlite3").exists()


def test_read_only_probe_rejects_unsupported_wal_without_creating_sidecars(tmp_path):
    directory = tmp_path / "oauth"
    MCPTokenStore(directory, credential).close()
    db = sqlite3.connect(directory / "agent-tokens.sqlite3")
    assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
    db.close()
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    with pytest.raises(StoreError, match="state_invalid"):
        MCPTokenStore.open_existing(directory, credential, readonly=True)
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before


def test_read_only_inspection_never_repairs_permissive_sidecar(tmp_path):
    directory = tmp_path / "oauth"
    MCPTokenStore(directory, credential).close()
    journal = directory / "agent-tokens.sqlite3-journal"
    journal.write_bytes(b"")
    journal.chmod(0o644)
    with pytest.raises(StoreError, match="state_invalid"):
        MCPTokenStore.open_existing(directory, credential, readonly=True)
    assert stat.S_IMODE(journal.stat().st_mode) == 0o644
    store = MCPTokenStore(directory, credential)
    try:
        assert not journal.exists() or stat.S_IMODE(journal.stat().st_mode) == 0o600
    finally:
        store.close()


@pytest.mark.parametrize(
    "phase", ["after_initializing", "before_database", "before_ready", "after_ready"]
)
def test_real_process_initialization_crash_boundaries(tmp_path, phase):
    import subprocess
    import sys

    directory = tmp_path / "oauth"
    script = """
import os, sys
from pathlib import Path
from repeater.mcp.tokens import MCPTokenStore
phase = sys.argv[2]
class CrashingStore(MCPTokenStore):
    def _write_marker(self, marker):
        if phase == 'before_ready' and marker['state'] == 'ready':
            os._exit(71)
        super()._write_marker(marker)
        if ((phase == 'after_initializing' and marker['state'] == 'initializing')
                or (phase == 'after_ready' and marker['state'] == 'ready')):
            os._exit(71)
    def _connect(self, readonly=False):
        if phase == 'before_database':
            os._exit(71)
        return super()._connect(readonly)
CrashingStore(Path(sys.argv[1]), lambda: 'synthetic-admin-credential')
"""
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    result = subprocess.run(
        [sys.executable, "-c", script, str(directory), phase],
        env=env,
        capture_output=True,
        timeout=10,
    )
    assert result.returncode == 71
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    if phase == "after_ready":
        MCPTokenStore(directory, credential).close()
    else:
        with pytest.raises(StoreError, match="state_invalid"):
            MCPTokenStore(directory, credential)
    if phase != "after_ready":
        assert {p.name: p.read_bytes() for p in directory.iterdir()} == before
    else:
        assert json.loads((directory / "agent-tokens.json").read_text())["state"] == "ready"
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in directory.iterdir())


@pytest.mark.parametrize(
    "restored",
    [
        ("agent-tokens.sqlite3",),
        ("agent-tokens.sqlite3", "agent-tokens.json"),
        ("agent-tokens.sqlite3", "agent-tokens.key"),
        ("agent-tokens.sqlite3", "agent-tokens.json", "agent-tokens.key"),
    ],
)
def test_backup_restore_requires_database_marker_and_key_together(tmp_path, restored):
    import shutil

    original, destination = tmp_path / "original", tmp_path / "destination"
    store = MCPTokenStore(original, credential)
    tokens = store.issue("Fixture", RESOURCE, access="read_only")
    store.close()
    MCPTokenStore(destination, credential).close()
    for name in restored:
        shutil.copyfile(original / name, destination / name)
    if len(restored) == 3:
        store = MCPTokenStore(destination, credential)
        try:
            assert store.verify_access(tokens["token"], RESOURCE) is not None
        finally:
            store.close()
    else:
        with pytest.raises(StoreError, match="state_invalid"):
            MCPTokenStore(destination, credential)


def test_corrupt_key_check_type_fails_with_safe_store_error(tmp_path):
    directory = tmp_path / "oauth"
    MCPTokenStore(directory, credential).close()
    with sqlite3.connect(directory / "agent-tokens.sqlite3") as db:
        db.execute("UPDATE meta SET value=? WHERE name='key_check'", (b"corrupt binding",))
    with pytest.raises(StoreError, match="state_invalid"):
        MCPTokenStore(directory, credential)


def test_private_creation_modes_do_not_depend_on_process_umask(tmp_path):
    previous = os.umask(0o777)
    store = None
    try:
        store = MCPTokenStore(tmp_path / "oauth", credential)
        assert stat.S_IMODE(store.directory.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in store.directory.iterdir())
    finally:
        os.umask(previous)
        if store is not None:
            store.close()


@pytest.mark.parametrize(
    "anchor", ["agent-tokens.sqlite3", "agent-tokens.json", "agent-tokens.key", "agent-tokens.lock"]
)
def test_live_access_never_recreates_a_deleted_anchor(tmp_path, anchor):
    store = MCPTokenStore(tmp_path / "oauth", credential)
    try:
        client = store.issue("Fixture", RESOURCE, access="read_only")
        token = client["token"]
        (store.directory / anchor).unlink()
        with pytest.raises(StoreError, match="state_invalid"):
            store._verify(token, RESOURCE)
        assert not (store.directory / anchor).exists()
    finally:
        store.close()


def test_initialization_permission_failure_does_not_leak_descriptors(tmp_path, monkeypatch):
    process = psutil.Process()
    before = process.num_fds()
    key_path = tmp_path / "oauth" / "agent-tokens.key"
    original = os.fchmod

    def fail_key_mode(fd, mode):
        if key_path.exists() and os.path.samestat(os.fstat(fd), key_path.stat()):
            raise OSError("synthetic permission failure")
        return original(fd, mode)

    monkeypatch.setattr(os, "fchmod", fail_key_mode)
    with pytest.raises(StoreError, match="state_invalid"):
        MCPTokenStore(tmp_path / "oauth", credential)
    assert process.num_fds() == before
