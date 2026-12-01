"""Dedicated agent-token authority, independent of OAuth and Web credentials."""

import importlib
import sqlite3
import stat
import time
from concurrent.futures import ThreadPoolExecutor
import threading

import pytest

from repeater.mcp.store import OAuthStore, StoreError


def token_store(tmp_path, **kwargs):
    module = importlib.import_module("repeater.mcp.tokens")
    return module.MCPTokenStore(tmp_path / "mcp", lambda: "synthetic-admin", **kwargs)


def test_active_tokens_expire_and_last_used_writes_are_bounded(tmp_path):
    now = [1800000000.125]
    store = token_store(tmp_path, clock=lambda: now[0], max_tokens=1)
    try:
        issued = store.issue("Agent", RESOURCE, expires_days=1, access="read_only")
        assert store.verify(issued["token"], RESOURCE)
        used_at = store.list_tokens()[0]["last_used_at"]
        now[0] += 0.25
        assert store.verify(issued["token"], RESOURCE)
        assert store.list_tokens()[0]["last_used_at"] == used_at
        now[0] += 60
        assert store.verify(issued["token"], RESOURCE)
        assert store.list_tokens()[0]["last_used_at"] == now[0]
        with pytest.raises(StoreError, match="quota_exceeded"):
            store.issue("Another", RESOURCE, access="read_only")
        now[0] = issued["token_info"]["expires_at"]
        assert store.verify(issued["token"], RESOURCE) is None
        assert store.list_tokens() == []
        assert store.issue("Replacement", RESOURCE, access="read_only")
    finally:
        store.close()


@pytest.mark.parametrize("days", [0, -1, 366, True, 1.5, "365", None])
def test_issuance_rejects_unbounded_expiry(tmp_path, days):
    store = token_store(tmp_path)
    try:
        with pytest.raises(StoreError, match="invalid_request"):
            store.issue("Agent", RESOURCE, expires_days=days, access="read_only")
        assert store.list_tokens() == []
    finally:
        store.close()


@pytest.mark.parametrize("name", ["", "  ", "x" * 129, "line\nfeed", "nul\x00", None, 123])
def test_issuance_rejects_invalid_human_label(tmp_path, name):
    store = token_store(tmp_path)
    try:
        with pytest.raises(StoreError, match="invalid_request"):
            store.issue(name, RESOURCE, access="read_only")
        assert store.list_tokens() == []
    finally:
        store.close()


def snapshot(directory):
    return {
        str(path.relative_to(directory)): (
            path.read_bytes(),
            path.stat().st_ino,
            path.stat().st_mtime_ns,
            path.stat().st_ctime_ns,
        )
        for path in directory.rglob("*")
        if path.is_file()
    }


def test_readonly_absent_state_and_oauth_namespace_are_preserved(tmp_path):
    module = importlib.import_module("repeater.mcp.tokens")
    root = tmp_path / "mcp"
    with pytest.raises(StoreError):
        module.MCPTokenStore.open_existing(root, lambda: "synthetic-admin")
    assert not root.exists()
    oauth = OAuthStore(root, lambda: "synthetic-admin")
    before_oauth = snapshot(root)
    store = module.MCPTokenStore(root, lambda: "synthetic-admin")
    try:
        issued = store.issue("Agent", RESOURCE, access="read_only")
        assert stat.S_IMODE(root.stat().st_mode) == 0o700
        assert {key: snapshot(root)[key] for key in before_oauth} == before_oauth
        inspector = module.MCPTokenStore.open_existing(
            root, lambda: "synthetic-admin", readonly=True
        )
        try:
            before = snapshot(root)
            assert inspector.list_tokens() == [issued["token_info"]]
            assert inspector.verify(issued["token"], RESOURCE)
            with pytest.raises(StoreError):
                inspector.issue("Not allowed", RESOURCE, access="read_only")
            assert snapshot(root) == before
        finally:
            inspector.close()
        assert oauth.verify_access(issued["token"], RESOURCE) is None
        assert store.verify("unprefixed-oauth-shaped-secret", RESOURCE) is None
    finally:
        store.close()
        oauth.close()


def test_effective_admin_change_and_unavailability_permanently_invalidate_authority(tmp_path):
    module = importlib.import_module("repeater.mcp.tokens")
    credential = ["synthetic-admin"]
    store = module.MCPTokenStore(tmp_path / "mcp", lambda: credential[0])
    try:
        first = store.issue("Agent", RESOURCE, access="read_only")
        credential[0] = "synthetic-replacement"
        assert store.verify(first["token"], RESOURCE) is None
        credential[0] = "synthetic-admin"
        assert store.verify(first["token"], RESOURCE) is None
        second = store.issue("Agent", RESOURCE, access="read_only")
        credential[0] = None
        assert store.verify(second["token"], RESOURCE) is None
        credential[0] = "synthetic-admin"
        assert store.verify(second["token"], RESOURCE) is None
    finally:
        store.close()


def test_writer_contention_is_bounded_for_management_handles(tmp_path):
    store = token_store(tmp_path)
    db = sqlite3.connect(store.directory / store.DB_NAME)
    try:
        store.issue("Agent", RESOURCE, access="read_only")
        db.execute("BEGIN IMMEDIATE")
        start = time.monotonic()
        with pytest.raises(StoreError):
            store.issue("Blocked", RESOURCE, access="read_only")
        assert time.monotonic() - start < 1.5
    finally:
        db.rollback()
        db.close()
        store.close()


def test_token_state_uses_shared_root_and_separate_database_in_both_startup_orders(tmp_path):
    module = importlib.import_module("repeater.mcp.tokens")
    root = tmp_path / "mcp"

    def credential():
        return "synthetic-admin"

    store = module.MCPTokenStore(root, credential)
    try:
        assert store.directory == root
        assert store.DB_NAME != OAuthStore.DB_NAME
        assert (root / store.DB_NAME).is_file()
        issued = store.issue("Agent", RESOURCE, access="read_only")
        before = snapshot(root)
        oauth = OAuthStore(root, credential)
        try:
            assert {key: snapshot(root)[key] for key in before} == before
            assert store.verify(issued["token"], RESOURCE)
        finally:
            oauth.close()
    finally:
        store.close()


def test_concurrent_handles_respect_quota_without_corrupting_authority(tmp_path):
    module = importlib.import_module("repeater.mcp.tokens")

    def credential():
        return "synthetic-admin"

    root = tmp_path / "mcp"
    store = module.MCPTokenStore(root, credential, max_tokens=1)
    manager = module.MCPTokenStore.open_existing(root, credential, max_tokens=1)
    gate = threading.Barrier(2)

    def issue(handle):
        gate.wait(timeout=2)
        try:
            return handle.issue("Agent", RESOURCE, access="read_only")
        except StoreError as error:
            return error.code

    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(issue, handle) for handle in (store, manager)]
            results = [future.result(timeout=3) for future in futures]
        successes = [result for result in results if isinstance(result, dict)]
        assert len(successes) == 1
        assert results.count("quota_exceeded") == 1
        assert store.verify(successes[0]["token"], RESOURCE)
        assert manager.revoke(successes[0]["token_info"]["id"])
        assert store.verify(successes[0]["token"], RESOURCE) is None
    finally:
        manager.close()
        store.close()


@pytest.mark.parametrize("kind", ["symlink", "hardlink", "sidecar"])
def test_unsafe_private_state_is_rejected_without_replacement(tmp_path, kind):
    module = importlib.import_module("repeater.mcp.tokens")
    store = token_store(tmp_path)
    root = store.directory
    store.close()
    if kind == "sidecar":
        target = tmp_path / "foreign"
        target.write_text("untouched")
        (root / (store.DB_NAME + "-journal")).symlink_to(target)
    elif kind == "symlink":
        target = root / store.DB_NAME
        moved = tmp_path / "original"
        target.rename(moved)
        target.symlink_to(moved)
    else:
        (tmp_path / "linked-db").hardlink_to(root / store.DB_NAME)
    before = snapshot(root)
    with pytest.raises(StoreError, match="state_invalid"):
        module.MCPTokenStore.open_existing(root, lambda: "synthetic-admin")
    assert snapshot(root) == before


def test_existing_management_handle_cannot_bypass_runtime_quota(tmp_path):
    module = importlib.import_module("repeater.mcp.tokens")
    store = token_store(tmp_path, max_tokens=1)
    manager = module.MCPTokenStore.open_existing(tmp_path / "mcp", lambda: "synthetic-admin")
    try:
        store.issue("Agent", RESOURCE, access="read_only")
        with pytest.raises(StoreError, match="quota_exceeded"):
            manager.issue("Another", RESOURCE, access="read_only")
        assert len(store.list_tokens()) == 1
    finally:
        manager.close()
        store.close()


def test_labels_are_trimmed_and_unicode_controls_are_rejected(tmp_path):
    store = token_store(tmp_path)
    try:
        issued = store.issue("  Local agent  ", RESOURCE, access="read_only")
        assert issued["token_info"]["name"] == "Local agent"
        with pytest.raises(StoreError, match="invalid_request"):
            store.issue("Agent\u0085label", RESOURCE, access="read_only")
    finally:
        store.close()


RESOURCE = "http://192.168.1.10:8001/mcp"
FIELDS = {"id", "name", "access", "scope", "created_at", "expires_at", "last_used_at"}


@pytest.mark.parametrize(
    "access,scopes",
    [("read_only", ["openhop:read"]), ("read_write", ["openhop:read", "openhop:write"])],
)
def test_explicit_access_persists_without_changing_fractional_metadata(tmp_path, access, scopes):
    store = token_store(tmp_path, clock=lambda: 1800000000.125)
    try:
        issued = store.issue("Agent", RESOURCE, access=access)
        assert issued["token_info"]["access"] == access
        assert issued["token_info"]["scope"] == " ".join(scopes)
        assert issued["token_info"]["created_at"] == 1800000000.125
        assert store.verify(issued["token"], RESOURCE)["scopes"] == scopes
    finally:
        store.close()
    reopened = token_store(tmp_path, clock=lambda: 1800000000.375)
    try:
        assert reopened.list_tokens()[0]["access"] == access
        assert reopened.verify(issued["token"], RESOURCE)["scopes"] == scopes
    finally:
        reopened.close()


@pytest.mark.parametrize(
    "access", [None, "read", "write", "READ_ONLY", "read-write", "", True, [], {}]
)
def test_invalid_access_never_issues_a_token(tmp_path, access):
    store = token_store(tmp_path)
    try:
        with pytest.raises(StoreError, match="invalid_request"):
            store.issue("Agent", RESOURCE, access=access)
        assert store.list_tokens() == []
    finally:
        store.close()


def test_access_has_no_missing_value_compatibility(tmp_path):
    store = token_store(tmp_path)
    try:
        with pytest.raises(TypeError):
            store.issue("Agent", RESOURCE)
        assert store.list_tokens() == []
    finally:
        store.close()


def test_previous_experimental_schema_is_rejected_not_migrated(tmp_path):
    module = importlib.import_module("repeater.mcp.tokens")

    class PreviousExperimentalStore(module.MCPTokenStore):
        _SCHEMA = module.MCPTokenStore._SCHEMA.replace(
            "                                  access TEXT NOT NULL CHECK(access IN ('read_only','read_write')),\n",
            "",
        )
        _TABLE_SQL = {
            statement.strip().split()[2]: " ".join(statement.split())
            for statement in _SCHEMA.split(";")
            if statement.strip().startswith("CREATE TABLE ")
        }

    store = PreviousExperimentalStore(tmp_path / "mcp", lambda: "synthetic-admin")
    store.close()
    before = snapshot(tmp_path / "mcp")
    with pytest.raises(StoreError, match="state_invalid"):
        module.MCPTokenStore(tmp_path / "mcp", lambda: "synthetic-admin")
    assert snapshot(tmp_path / "mcp") == before


def test_issue_reopen_and_independent_management_revocation(tmp_path):
    module = importlib.import_module("repeater.mcp.tokens")

    def credential():
        return "synthetic-admin-not-a-token"

    now = [1800000000.125]
    directory = tmp_path / "mcp"
    store = module.MCPTokenStore(directory, credential, clock=lambda: now[0])
    try:
        first = store.issue("Laptop agent", RESOURCE, access="read_only")
        second = store.issue("Desktop agent", RESOURCE, expires_days=1, access="read_only")
        assert first["token"] not in repr(first)
        assert set(first["token_info"]) == FIELDS
        assert first["token_info"] == {
            "id": first["token_info"]["id"],
            "name": "Laptop agent",
            "access": "read_only",
            "scope": "openhop:read",
            "created_at": now[0],
            "expires_at": now[0] + 365 * 86400,
            "last_used_at": None,
        }
        manager = module.MCPTokenStore.open_existing(directory, credential, clock=lambda: now[0])
        try:
            assert len(manager.list_tokens()) == 2
            record = store.verify(first["token"], RESOURCE)
            assert record["subject"] == "local:admin"
            assert record["scopes"] == ["openhop:read"]
            assert record["resource"] == RESOURCE
            assert record["client_id"] != store.verify(second["token"], RESOURCE)["client_id"]
            assert store.verify(first["token"], RESOURCE + "/other") is None
            assert store.verify(credential(), RESOURCE) is None
            assert manager.revoke(first["token_info"]["id"]) is True
            assert manager.revoke(first["token_info"]["id"]) is False
            assert store.verify(first["token"], RESOURCE) is None
        finally:
            manager.close()
    finally:
        store.close()
    reopened = module.MCPTokenStore(directory, credential, clock=lambda: now[0])
    try:
        assert reopened.verify(second["token"], RESOURCE)
        for path in directory.rglob("*"):
            assert stat.S_IMODE(path.stat().st_mode) == (0o700 if path.is_dir() else 0o600)
            if path.is_file():
                assert str(second["token"]).encode() not in path.read_bytes()
        assert len(reopened.list_tokens()) == 1
        assert set(reopened.list_tokens()[0]) == FIELDS
    finally:
        reopened.close()
