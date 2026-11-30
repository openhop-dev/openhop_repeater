"""Real disk OAuth boundaries; synthetic secrets never appear in repr."""

from pathlib import Path
import json
import os
import secrets
import sqlite3
import stat

import pytest

from repeater.mcp.store import OAuthStore, StoreError


class Secret(str):
    def __repr__(self):
        return "<synthetic secret redacted>"


def credential():
    return Secret("synthetic-admin-credential")


def test_initialization_writes_ready_anchors(tmp_path):
    directory = tmp_path / "oauth"
    store = OAuthStore(directory, credential)
    try:
        assert (directory / "initialized.json").is_file()
        marker = json.loads((directory / "initialized.json").read_text())
        assert marker["state"] == "ready"
        assert marker["version"] == 1
        assert len((directory / "epoch.key").read_bytes()) == 32
        with sqlite3.connect(directory / "oauth.sqlite3") as db:
            assert db.execute("PRAGMA user_version").fetchone()[0] == 1
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in directory.iterdir())
    finally:
        store.close()
    again = OAuthStore(directory, credential)
    again.close()
    assert json.loads((directory / "initialized.json").read_text()) == marker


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
    OAuthStore(directory, credential).close()
    if damage.startswith("missing_"):
        name = {
            "missing_db": "oauth.sqlite3",
            "missing_marker": "initialized.json",
            "missing_key": "epoch.key",
        }[damage]
        (directory / name).unlink()
    elif damage == "key":
        (directory / "epoch.key").write_bytes(secrets.token_bytes(32))
    elif damage in ("epoch", "version", "initializing"):
        path = directory / "initialized.json"
        marker = json.loads(path.read_text())
        marker[{"epoch": "epoch", "version": "version", "initializing": "state"}[damage]] = {
            "epoch": "mismatched",
            "version": 999,
            "initializing": "initializing",
        }[damage]
        path.write_text(json.dumps(marker))
    elif damage == "database":
        (directory / "oauth.sqlite3").write_bytes(b"not a database")
    else:
        with sqlite3.connect(directory / "oauth.sqlite3") as db:
            db.execute("DROP TABLE meta")
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    with pytest.raises(StoreError) as error:
        OAuthStore(directory, credential)
    assert error.value.code == "state_invalid"
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before


CLIENT = {
    "client_name": "Test desktop",
    "redirect_uris": ["http://127.0.0.1:9001/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
}


def test_registration_is_durable_bounded_and_has_no_secret(tmp_path):
    directory = tmp_path / "oauth"
    store = OAuthStore(directory, credential, max_clients=1)
    try:
        client = store.register_client(CLIENT)
        assert isinstance(client.get("client_id"), str) and len(client["client_id"]) >= 32
        assert "client_secret" not in client
        with pytest.raises(StoreError, match="quota_exceeded"):
            store.register_client(CLIENT)
    finally:
        store.close()
    store = OAuthStore(directory, credential, max_clients=1)
    try:
        assert store.get_client(client["client_id"]) == client
        assert store.get_client("unknown") is None
    finally:
        store.close()


RESOURCE = "https://repeater.example/mcp"
VERIFIER = Secret("v" * 64)


def params(client, scopes=None):
    import base64
    import hashlib

    return {
        "client_id": client["client_id"],
        "redirect_uri": CLIENT["redirect_uris"][0],
        "resource": RESOURCE,
        "scopes": scopes or ["openhop:read", "offline_access"],
        "state": "browser-state",
        "challenge": base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest())
        .rstrip(b"=")
        .decode(),
        "issuer": "https://repeater.example",
    }


def test_pending_cookie_csrf_consent_is_one_time_and_hashed(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential, max_pending=1)
    cookie, csrf = Secret(secrets.token_urlsafe(32)), Secret(secrets.token_urlsafe(32))
    try:
        client = store.register_client(CLIENT)
        tx = Secret(store.create_pending(params(client), cookie, csrf))
        assert len(tx) >= 32
        assert store.get_pending(tx, Secret("wrong")) is None
        pending = store.get_pending(tx, cookie)
        assert pending is not None and pending["client_id"] == client["client_id"]
        assert csrf not in json.dumps(pending)
        with pytest.raises(StoreError, match="quota_exceeded"):
            store.create_pending(params(client), cookie, csrf)
        with pytest.raises(StoreError, match="invalid_grant"):
            store.complete_pending(tx, cookie, Secret("wrong"), True)
        result = store.complete_pending(tx, cookie, csrf, True, ["openhop:read"])
        code = Secret(result.get("code", ""))
        assert len(code) >= 32
        assert result["scopes"] == ["openhop:read"]
        with pytest.raises(StoreError, match="invalid_grant"):
            store.complete_pending(tx, cookie, csrf, True)
        with sqlite3.connect(store.directory / "oauth.sqlite3") as db:
            dumped = "\n".join(db.iterdump())
        assert all(secret not in dumped for secret in (cookie, csrf, code))
    finally:
        store.close()


def approve_code(store, client, scopes=None):
    cookie, csrf = Secret(secrets.token_urlsafe(32)), Secret(secrets.token_urlsafe(32))
    tx = Secret(store.create_pending(params(client, scopes), cookie, csrf))
    return Secret(store.complete_pending(tx, cookie, csrf, True)["code"])


def issue(store, client, scopes=None):
    code = approve_code(store, client, scopes)
    result = store.exchange_code(
        code, client["client_id"], CLIENT["redirect_uris"][0], RESOURCE, VERIFIER
    )
    return {
        k: Secret(v) if k.endswith("token") and isinstance(v, str) else v for k, v in result.items()
    }


def test_code_exchange_issues_one_time_opaque_resource_bound_access(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        client = store.register_client(CLIENT)
        code = approve_code(store, client, ["openhop:read"])
        result = store.exchange_code(
            code, client["client_id"], CLIENT["redirect_uris"][0], RESOURCE, VERIFIER
        )
        token = Secret(result.get("access_token", ""))
        assert len(token) >= 43
        assert result["token_type"] == "Bearer"
        assert result["expires_in"] == 900
        assert result["scope"] == "openhop:read"
        assert "refresh_token" not in result
        identity = store.verify_access(token, RESOURCE)
        assert identity is not None and identity["subject"] == "local:admin"
        assert identity["client_id"] == client["client_id"]
        assert identity["resource"] == RESOURCE
        assert identity["scopes"] == ["openhop:read"]
        assert store.verify_access(token, RESOURCE + "/other") is None
        with pytest.raises(StoreError, match="invalid_grant"):
            store.exchange_code(
                code, client["client_id"], CLIENT["redirect_uris"][0], RESOURCE, VERIFIER
            )
        with sqlite3.connect(store.directory / "oauth.sqlite3") as db:
            assert token not in "\n".join(db.iterdump())
    finally:
        store.close()


def test_refresh_rotation_reuse_revokes_entire_family(tmp_path):
    now = [1000.0]
    store = OAuthStore(tmp_path / "oauth", credential, clock=lambda: now[0], refresh_seconds=60)
    try:
        client = store.register_client(CLIENT)
        first = issue(store, client)
        original = Secret(first.get("refresh_token", ""))
        assert len(original) >= 43
        now[0] += 5
        rotated = store.refresh(original, client["client_id"], RESOURCE)
        access = Secret(rotated.get("access_token", ""))
        current = Secret(rotated.get("refresh_token", ""))
        assert len(current) >= 43 and current != original
        assert store.verify_access(access, RESOURCE) is not None
        with pytest.raises(StoreError, match="invalid_grant"):
            store.refresh(original, client["client_id"], RESOURCE)
        assert store.verify_access(first["access_token"], RESOURCE) is None
        assert store.verify_access(access, RESOURCE) is None
        with pytest.raises(StoreError, match="invalid_grant"):
            store.refresh(current, client["client_id"], RESOURCE)
    finally:
        store.close()


def test_refresh_scope_reduction_is_live_and_cannot_expand(tmp_path):
    now = [1000.0]
    store = OAuthStore(tmp_path / "oauth", credential, clock=lambda: now[0], refresh_seconds=60)
    try:
        client = store.register_client(CLIENT)
        first = issue(store, client)
        with pytest.raises(StoreError, match="invalid_scope"):
            store.refresh(
                first["refresh_token"],
                client["client_id"],
                RESOURCE,
                ["openhop:read", "openhop:write"],
            )
        narrowed = store.refresh(
            first["refresh_token"], client["client_id"], RESOURCE, ["openhop:read"]
        )
        assert narrowed["scope"] == "openhop:read"
        assert store.verify_access(first["access_token"], RESOURCE)["scopes"] == ["openhop:read"]
        now[0] = 1059
        final = store.refresh(Secret(narrowed["refresh_token"]), client["client_id"], RESOURCE)
        assert final["expires_in"] == 1
        now[0] = 1060
        assert store.verify_access(Secret(final["access_token"]), RESOURCE) is None
        with pytest.raises(StoreError, match="invalid_grant"):
            store.refresh(Secret(final["refresh_token"]), client["client_id"], RESOURCE)
    finally:
        store.close()


def test_token_revocation_is_client_bound_and_refresh_revokes_family(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        client = store.register_client(CLIENT)
        first = issue(store, client)
        store.revoke(first["access_token"], "different-client")
        store.revoke(Secret("unknown"), client["client_id"])
        assert store.verify_access(first["access_token"], RESOURCE) is not None
        store.revoke(first["access_token"], client["client_id"], hint="access_token")
        assert store.verify_access(first["access_token"], RESOURCE) is None
        rotated = store.refresh(first["refresh_token"], client["client_id"], RESOURCE)
        current_access = Secret(rotated["access_token"])
        assert store.verify_access(current_access, RESOURCE) is not None
        store.revoke(Secret(rotated["refresh_token"]), client["client_id"])
        assert store.verify_access(current_access, RESOURCE) is None
    finally:
        store.close()


@pytest.mark.parametrize(
    "damage",
    [
        "missing_lock",
        "missing_clients",
        "missing_tokens",
        "missing_grant_column",
        "unknown_db_version",
    ],
)
def test_required_lock_and_complete_schema_fail_closed(tmp_path, damage):
    directory = tmp_path / "oauth"
    OAuthStore(directory, credential).close()
    if damage == "missing_lock":
        (directory / "store.lock").unlink()
    else:
        with sqlite3.connect(directory / "oauth.sqlite3") as db:
            if damage == "unknown_db_version":
                db.execute("PRAGMA user_version=999")
            elif damage == "missing_grant_column":
                db.execute("ALTER TABLE grants DROP COLUMN scopes")
            else:
                db.execute("DROP TABLE " + damage.removeprefix("missing_"))
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    with pytest.raises(StoreError, match="state_invalid"):
        OAuthStore(directory, credential)
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before


@pytest.mark.parametrize(
    "operation",
    [
        "register",
        "get_client",
        "create_pending",
        "get_pending",
        "complete_pending",
        "exchange",
        "refresh",
        "verify",
        "revoke",
    ],
)
@pytest.mark.parametrize("new_credential", ["changed", None, "error"])
def test_effective_credential_is_checked_at_every_transition(tmp_path, operation, new_credential):
    value = [credential()]

    def getter():
        if value[0] == "error":
            raise RuntimeError("sensitive getter diagnostic")
        return value[0]

    store = OAuthStore(tmp_path / "oauth", getter)
    try:
        client = store.register_client(CLIENT)
        tokens = issue(store, client)
        cookie, csrf = Secret(secrets.token_urlsafe(32)), Secret(secrets.token_urlsafe(32))
        tx = Secret(store.create_pending(params(client), cookie, csrf))
        code = approve_code(store, client)
        value[0] = new_credential
        actions = {
            "register": lambda: store.register_client(CLIENT),
            "get_client": lambda: store.get_client(client["client_id"]),
            "create_pending": lambda: store.create_pending(params(client), cookie, csrf),
            "get_pending": lambda: store.get_pending(tx, cookie),
            "complete_pending": lambda: store.complete_pending(tx, cookie, csrf, True),
            "exchange": lambda: store.exchange_code(
                code, client["client_id"], CLIENT["redirect_uris"][0], RESOURCE, VERIFIER
            ),
            "refresh": lambda: store.refresh(
                tokens["refresh_token"], client["client_id"], RESOURCE
            ),
            "verify": lambda: store.verify_access(tokens["access_token"], RESOURCE),
            "revoke": lambda: store.revoke(tokens["refresh_token"], client["client_id"]),
        }
        try:
            outcome = actions[operation]()
        except StoreError as error:
            assert error.code in ("invalid_grant", "credential_unavailable")
            assert "sensitive" not in str(error)
        else:
            if operation in ("get_pending", "verify"):
                assert outcome is None
        with sqlite3.connect(store.directory / "oauth.sqlite3") as db:
            assert db.execute("SELECT COUNT(*) FROM grants").fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM codes").fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM pending").fetchone()[0] == (
                1 if operation == "create_pending" and new_credential == "changed" else 0
            )
            revision = db.execute(
                "SELECT value FROM meta WHERE name='credential_revision'"
            ).fetchone()[0]
            assert credential() not in revision
        value[0] = credential()
        assert store.verify_access(tokens["access_token"], RESOURCE) is None
    finally:
        store.close()


@pytest.mark.parametrize("field", ["resource", "redirect_uri", "client_id", "verifier"])
def test_bad_exchange_binding_does_not_consume_code(tmp_path, field):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        client = store.register_client(CLIENT)
        code = approve_code(store, client)
        arguments = {
            "code": code,
            "client_id": client["client_id"],
            "redirect_uri": CLIENT["redirect_uris"][0],
            "resource": RESOURCE,
            "verifier": VERIFIER,
        }
        invalid = dict(arguments, **{field: "invalid-binding"})
        with pytest.raises(StoreError) as error:
            store.exchange_code(**invalid)
        assert error.value.code == ("invalid_target" if field == "resource" else "invalid_grant")
        assert "access_token" in store.exchange_code(**arguments)
    finally:
        store.close()


@pytest.mark.parametrize(
    "scopes,permitted,expected",
    [
        (["openhop:read"], True, False),
        (["openhop:read", "offline_access"], True, True),
        (["openhop:read", "offline_access"], False, False),
    ],
)
def test_offline_access_and_client_permission_are_both_required(
    tmp_path, scopes, permitted, expected
):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        metadata = dict(
            CLIENT, grant_types=["authorization_code"] + (["refresh_token"] if permitted else [])
        )
        client = store.register_client(metadata)
        assert ("refresh_token" in issue(store, client, scopes)) is expected
    finally:
        store.close()


def test_ready_store_recovers_a_real_hot_journal_after_process_crash(tmp_path):
    import subprocess
    import sys

    directory = tmp_path / "oauth"
    store = OAuthStore(directory, credential)
    client = store.register_client(CLIENT)
    store.close()
    script = """
import os, sys
from pathlib import Path
from repeater.mcp.store import OAuthStore
store = OAuthStore(Path(sys.argv[1]), lambda: 'synthetic-admin-credential')
db = store._connect()
db.execute('BEGIN IMMEDIATE')
db.execute('UPDATE clients SET metadata=?', ('x' * 8388608,))
os._exit(71)
"""
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    process = subprocess.run(
        [sys.executable, "-c", script, str(directory)], env=env, capture_output=True, timeout=10
    )
    assert process.returncode == 71
    assert (directory / "oauth.sqlite3-journal").exists()
    assert stat.S_IMODE((directory / "oauth.sqlite3-journal").stat().st_mode) == 0o600
    with pytest.raises(StoreError):
        OAuthStore.open_existing(directory)
    store = OAuthStore(directory, credential)
    try:
        assert store.get_client(client["client_id"]) == client
    finally:
        store.close()


def test_bearer_response_repr_is_redacted_without_changing_wire_values(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        client = store.register_client(CLIENT)
        cookie, csrf = Secret(secrets.token_urlsafe(32)), Secret(secrets.token_urlsafe(32))
        tx = store.create_pending(params(client), cookie, csrf)
        approved = store.complete_pending(tx, cookie, csrf, True)
        safe = approved["code"] not in repr(approved)
        assert safe
        response = store.exchange_code(
            approved["code"], client["client_id"], CLIENT["redirect_uris"][0], RESOURCE, VERIFIER
        )
        safe = all(response[key] not in repr(response) for key in ("access_token", "refresh_token"))
        assert safe
        wire = json.loads(json.dumps(response))
        assert store.verify_access(Secret(wire["access_token"]), RESOURCE) is not None
    finally:
        store.close()


@pytest.mark.parametrize("orphan", ["oauth.sqlite3-journal", ".initialized.interrupted"])
def test_orphaned_initialization_artifact_cannot_rebaseline(tmp_path, orphan):
    directory = tmp_path / "oauth"
    directory.mkdir(mode=0o700)
    (directory / orphan).write_bytes(b"interrupted")
    with pytest.raises(StoreError, match="state_invalid"):
        OAuthStore(directory, credential)
    assert not (directory / "initialized.json").exists()
    assert not (directory / "epoch.key").exists()
    assert not (directory / "oauth.sqlite3").exists()


def test_read_only_probe_rejects_unsupported_wal_without_creating_sidecars(tmp_path):
    directory = tmp_path / "oauth"
    OAuthStore(directory, credential).close()
    db = sqlite3.connect(directory / "oauth.sqlite3")
    assert db.execute("PRAGMA journal_mode=WAL").fetchone()[0] == "wal"
    db.close()
    before = {p.name: p.read_bytes() for p in directory.iterdir()}
    with pytest.raises(StoreError, match="state_invalid"):
        OAuthStore.open_existing(directory)
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before


def test_changed_directory_permissions_fail_closed_during_access(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        client = store.register_client(CLIENT)
        tokens = issue(store, client)
        store.directory.chmod(0o755)
        with pytest.raises(StoreError, match="state_invalid"):
            store.verify_access(tokens["access_token"], RESOURCE)
    finally:
        store.directory.chmod(0o700)
        store.close()


def test_read_only_inspection_never_repairs_permissive_sidecar(tmp_path):
    directory = tmp_path / "oauth"
    OAuthStore(directory, credential).close()
    journal = directory / "oauth.sqlite3-journal"
    journal.write_bytes(b"")
    journal.chmod(0o644)
    with pytest.raises(StoreError, match="state_invalid"):
        OAuthStore.open_existing(directory)
    assert stat.S_IMODE(journal.stat().st_mode) == 0o644
    store = OAuthStore(directory, credential)
    try:
        assert stat.S_IMODE(journal.stat().st_mode) == 0o600
    finally:
        store.close()


def _race_worker(directory, operation, secret, client_id, barrier, output):
    store = None
    try:
        store = OAuthStore.open_existing(Path(directory), credential, readonly=False)
        barrier.wait(timeout=10)
        if operation == "code":
            response = store.exchange_code(
                secret, client_id, CLIENT["redirect_uris"][0], RESOURCE, VERIFIER
            )
        else:
            response = store.refresh(secret, client_id, RESOURCE)
        output.put(("ok", Secret(response["access_token"])))
    except StoreError as error:
        output.put((error.code, None))
    except Exception as error:
        output.put(("unexpected_" + type(error).__name__, None))
    finally:
        if store is not None:
            store.close()


@pytest.mark.parametrize("operation", ["code", "refresh"])
def test_real_process_sqlite_one_time_redemption_race(tmp_path, operation):
    import multiprocessing

    context = multiprocessing.get_context("spawn")
    store = OAuthStore(tmp_path / "oauth", credential)
    children = []
    output = context.Queue()
    try:
        client = store.register_client(CLIENT)
        if operation == "code":
            secret = approve_code(store, client)
        else:
            first = issue(store, client)
            secret = first["refresh_token"]
        barrier = context.Barrier(3)
        for _ in range(2):
            child = context.Process(
                target=_race_worker,
                args=(
                    str(store.directory),
                    operation,
                    secret,
                    client["client_id"],
                    barrier,
                    output,
                ),
            )
            child.start()
            children.append(child)
        barrier.wait(timeout=10)
        responses = [output.get(timeout=10) for _ in range(2)]
        for child in children:
            child.join(timeout=10)
            assert child.exitcode == 0
        statuses = [row[0] for row in responses]
        assert statuses.count("ok") == 1
        assert statuses.count("invalid_grant") == 1
        winning_access = next(row[1] for row in responses if row[0] == "ok")
        if operation == "refresh":
            assert store.verify_access(first["access_token"], RESOURCE) is None
            assert store.verify_access(winning_access, RESOURCE) is None
        else:
            assert store.verify_access(winning_access, RESOURCE) is not None
    finally:
        for child in children:
            if child.is_alive():
                child.kill()
            child.join(timeout=5)
        output.close()
        output.join_thread()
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
from repeater.mcp.store import OAuthStore
phase = sys.argv[2]
class CrashingStore(OAuthStore):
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
        OAuthStore(directory, credential).close()
    else:
        with pytest.raises(StoreError, match="state_invalid"):
            OAuthStore(directory, credential)
    assert {p.name: p.read_bytes() for p in directory.iterdir()} == before
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in directory.iterdir())


@pytest.mark.parametrize(
    "restored",
    [
        ("oauth.sqlite3",),
        ("oauth.sqlite3", "initialized.json"),
        ("oauth.sqlite3", "epoch.key"),
        ("oauth.sqlite3", "initialized.json", "epoch.key"),
    ],
)
def test_backup_restore_requires_database_marker_and_key_together(tmp_path, restored):
    import shutil

    original, destination = tmp_path / "original", tmp_path / "destination"
    store = OAuthStore(original, credential)
    client = store.register_client(CLIENT)
    tokens = issue(store, client)
    store.close()
    OAuthStore(destination, credential).close()
    for name in restored:
        shutil.copyfile(original / name, destination / name)
    if len(restored) == 3:
        store = OAuthStore(destination, credential)
        try:
            assert store.verify_access(tokens["access_token"], RESOURCE) is not None
        finally:
            store.close()
    else:
        with pytest.raises(StoreError, match="state_invalid"):
            OAuthStore(destination, credential)


def test_refresh_history_is_bounded_without_consuming_valid_token_at_quota(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential)
    store.MAX_TOKENS_PER_GRANT = 4
    try:
        client = store.register_client(CLIENT)
        first = issue(store, client)
        second = store.refresh(first["refresh_token"], client["client_id"], RESOURCE)
        with pytest.raises(StoreError, match="quota_exceeded"):
            store.refresh(second["refresh_token"], client["client_id"], RESOURCE)
        assert store.verify_access(second["access_token"], RESOURCE) is not None
        store.MAX_TOKENS_PER_GRANT = 6
        third = store.refresh(second["refresh_token"], client["client_id"], RESOURCE)
        assert store.verify_access(third["access_token"], RESOURCE) is not None
    finally:
        store.close()


def test_corrupt_key_check_type_fails_with_safe_store_error(tmp_path):
    directory = tmp_path / "oauth"
    OAuthStore(directory, credential).close()
    with sqlite3.connect(directory / "oauth.sqlite3") as db:
        db.execute("UPDATE meta SET value=? WHERE name='key_check'", (b"corrupt binding",))
    with pytest.raises(StoreError, match="state_invalid"):
        OAuthStore(directory, credential)


def test_consent_requires_boolean_approval_without_consuming_pending(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        client = store.register_client(CLIENT)
        cookie, csrf = Secret(secrets.token_urlsafe(32)), Secret(secrets.token_urlsafe(32))
        tx = store.create_pending(params(client), cookie, csrf)
        with pytest.raises(StoreError, match="invalid_request"):
            store.complete_pending(tx, cookie, csrf, "false")
        denied = store.complete_pending(tx, cookie, csrf, False)
        assert "code" not in denied
        assert store.get_pending(tx, cookie) is None
    finally:
        store.close()


def test_observed_credential_change_survives_a_rejected_operation(tmp_path):
    value = [credential()]
    store = OAuthStore(tmp_path / "oauth", lambda: value[0])
    try:
        client = store.register_client(CLIENT)
        token = issue(store, client)["access_token"]
        value[0] = Secret("changed-credential")
        with pytest.raises(StoreError):
            store.get_client([])
        value[0] = credential()
        assert store.verify_access(token, RESOURCE) is None
    finally:
        store.close()


def test_explicit_empty_client_identifier_is_rejected_not_replaced(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        with pytest.raises(StoreError, match="invalid_client_metadata"):
            store.register_client(CLIENT, client_id="")
    finally:
        store.close()


def test_private_creation_modes_do_not_depend_on_process_umask(tmp_path):
    previous = os.umask(0o777)
    store = None
    try:
        store = OAuthStore(tmp_path / "oauth", credential)
        assert stat.S_IMODE(store.directory.stat().st_mode) == 0o700
        assert all(stat.S_IMODE(p.stat().st_mode) == 0o600 for p in store.directory.iterdir())
    finally:
        os.umask(previous)
        if store is not None:
            store.close()


def test_expired_pending_and_grants_release_quotas_without_evicting_active_state(tmp_path):
    now = [1000.0]
    store = OAuthStore(
        tmp_path / "oauth",
        credential,
        max_pending=1,
        max_grants=1,
        access_seconds=10,
        clock=lambda: now[0],
    )
    try:
        client = store.register_client(CLIENT)
        cookie, csrf = Secret(secrets.token_urlsafe(32)), Secret(secrets.token_urlsafe(32))
        tx = store.create_pending(params(client), cookie, csrf)
        now[0] += 600
        assert store.get_pending(tx, cookie) is None
        first = issue(store, client, ["openhop:read"])
        code = approve_code(store, client, ["openhop:read"])
        with pytest.raises(StoreError, match="quota_exceeded"):
            store.exchange_code(
                code, client["client_id"], CLIENT["redirect_uris"][0], RESOURCE, VERIFIER
            )
        assert store.verify_access(first["access_token"], RESOURCE) is not None
        now[0] += 10
        second = store.exchange_code(
            code, client["client_id"], CLIENT["redirect_uris"][0], RESOURCE, VERIFIER
        )
        assert store.verify_access(first["access_token"], RESOURCE) is None
        assert store.verify_access(second["access_token"], RESOURCE) is not None
        with sqlite3.connect(store.directory / "oauth.sqlite3") as db:
            assert db.execute("SELECT COUNT(*) FROM grants").fetchone()[0] == 1
            assert db.execute("SELECT COUNT(*) FROM codes").fetchone()[0] == 0
            assert db.execute("SELECT COUNT(*) FROM pending").fetchone()[0] == 0
    finally:
        store.close()


@pytest.mark.parametrize("binding", ["resource", "client_id"])
def test_bad_refresh_binding_does_not_consume_or_revoke_family(tmp_path, binding):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        client = store.register_client(CLIENT)
        first = issue(store, client)
        arguments = {
            "token": first["refresh_token"],
            "client_id": client["client_id"],
            "resource": RESOURCE,
        }
        with pytest.raises(StoreError) as error:
            store.refresh(**dict(arguments, **{binding: "different"}))
        assert error.value.code == ("invalid_target" if binding == "resource" else "invalid_grant")
        assert store.verify_access(first["access_token"], RESOURCE) is not None
        assert "access_token" in store.refresh(**arguments)
    finally:
        store.close()


@pytest.mark.parametrize("anchor", ["oauth.sqlite3", "initialized.json", "epoch.key", "store.lock"])
def test_live_access_never_recreates_a_deleted_anchor(tmp_path, anchor):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        client = store.register_client(CLIENT)
        token = issue(store, client)["access_token"]
        (store.directory / anchor).unlink()
        with pytest.raises(StoreError, match="state_invalid"):
            store.verify_access(token, RESOURCE)
        assert not (store.directory / anchor).exists()
    finally:
        store.close()


def test_expired_code_is_rejected(tmp_path):
    now = [1000.0]
    store = OAuthStore(tmp_path / "oauth", credential, code_seconds=1, clock=lambda: now[0])
    try:
        client = store.register_client(CLIENT)
        code = approve_code(store, client)
        now[0] += 1
        with pytest.raises(StoreError, match="invalid_grant"):
            store.exchange_code(
                code, client["client_id"], CLIENT["redirect_uris"][0], RESOURCE, VERIFIER
            )
    finally:
        store.close()


def test_unencodable_effective_credential_fails_closed_and_invalidates(tmp_path):
    value = [credential()]
    store = OAuthStore(tmp_path / "oauth", lambda: value[0])
    try:
        client = store.register_client(CLIENT)
        token = issue(store, client)["access_token"]
        value[0] = "\ud800"
        with pytest.raises(StoreError):
            store.verify_access(token, RESOURCE)
        with sqlite3.connect(store.directory / "oauth.sqlite3") as db:
            assert db.execute("SELECT COUNT(*) FROM grants").fetchone()[0] == 0
    finally:
        store.close()


def test_initialization_permission_failure_does_not_leak_descriptors(tmp_path, monkeypatch):
    before = len(list(Path("/proc/self/fd").iterdir()))
    original = os.fchmod

    def fail_key_mode(fd, mode):
        if os.readlink("/proc/self/fd/" + str(fd)).endswith("/epoch.key"):
            raise OSError("synthetic permission failure")
        return original(fd, mode)

    monkeypatch.setattr(os, "fchmod", fail_key_mode)
    with pytest.raises(StoreError, match="state_invalid"):
        OAuthStore(tmp_path / "oauth", credential)
    assert len(list(Path("/proc/self/fd").iterdir())) == before


def test_same_column_names_with_unsupported_constraints_are_rejected(tmp_path):
    directory = tmp_path / "oauth"
    OAuthStore(directory, credential).close()
    with sqlite3.connect(directory / "oauth.sqlite3") as db:
        db.execute("DROP TABLE tokens")
        db.execute(
            "CREATE TABLE tokens (token_hash TEXT, kind TEXT, grant_id TEXT, "
            "expires_at REAL, used INTEGER)"
        )
    with pytest.raises(StoreError, match="state_invalid"):
        OAuthStore(directory, credential)


def test_orphaned_grant_is_corrupt_initialized_state(tmp_path):
    directory = tmp_path / "oauth"
    OAuthStore(directory, credential).close()
    with sqlite3.connect(directory / "oauth.sqlite3") as db:
        db.execute(
            "INSERT INTO grants VALUES (?,?,?,?,?,?,?)",
            ("orphan", "missing-client", RESOURCE, '["openhop:read"]', 1000, 2000, 0),
        )
    with pytest.raises(StoreError, match="state_invalid"):
        OAuthStore(directory, credential)


def test_frozen_api_interface(tmp_path):
    store = OAuthStore(tmp_path / "oauth", credential)
    try:
        assert all(
            callable(getattr(store, name, None))
            for name in (
                "register_client",
                "get_client",
                "create_pending",
                "get_pending",
                "complete_pending",
                "exchange_code",
                "refresh",
                "verify_access",
                "revoke",
                "list_grants",
                "revoke_grant",
                "revoke_all",
                "open_existing",
                "reset",
            )
        )
    finally:
        store.close()


def test_store_interface_exists():
    """Integration RED only: do not confuse missing interface with behavior."""
    assert (Path(__file__).parents[1] / "repeater/mcp/store.py").is_file()
    import inspect
    from repeater.mcp.store import OAuthStore

    assert "credential_getter" in inspect.signature(OAuthStore).parameters
