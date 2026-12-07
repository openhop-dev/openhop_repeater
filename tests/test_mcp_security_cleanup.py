"""Characterize the security contracts retained by the Bandit cleanup."""

import pytest

from repeater.mcp.activity import ActivityStore
from repeater.mcp.store import StoreError
from repeater.mcp.tokens import MCPTokenStore
from tests.test_mcp_activity_batch import snapshot

RESOURCE = "http://repeater.test:8001/mcp"
PRIVATE_ERROR = "SYNTHETIC_CREDENTIAL_PROVIDER_ERROR_DO_NOT_LOG"


def credential_provider(mode):
    def read():
        if mode[0] == "callback":
            raise RuntimeError(PRIVATE_ERROR)
        if mode[0] == "encoding":
            return "\ud800"
        return "synthetic-owner-state"

    return read


@pytest.mark.parametrize("failure", ["callback", "encoding"])
@pytest.mark.parametrize("operation", ["verify", "list", "issue", "revoke"])
def test_provider_failure_is_private_and_permanently_invalidates_tokens(
    tmp_path, caplog, failure, operation
):
    mode = ["healthy"]
    store = MCPTokenStore(tmp_path / "authority", credential_provider(mode))
    try:
        issued = store.issue("Synthetic agent", RESOURCE, access="read_only")
        mode[0] = failure
        if operation == "verify":
            assert store.verify(issued["token"], RESOURCE, strict=True) is None
        else:
            with pytest.raises(StoreError) as rejected:
                if operation == "list":
                    store.list_tokens()
                elif operation == "issue":
                    store.issue("Another agent", RESOURCE, access="read_only")
                else:
                    store.revoke(issued["token_info"]["id"])
            assert rejected.value.code == "credential_unavailable"
            assert PRIVATE_ERROR not in str(rejected.value)
        assert PRIVATE_ERROR not in caplog.text
        mode[0] = "healthy"
        # Recovery must not revive authority that was invalidated during failure.
        assert store.verify(issued["token"], RESOURCE) is None
        assert store.list_tokens() == []
        replacement = store.issue("Recovered agent", RESOURCE, access="read_only")
        assert store.verify(replacement["token"], RESOURCE) is not None
    finally:
        store.close()


def persistent_snapshot(directory):
    result = {}
    for path in directory.rglob("*"):
        if path.is_file():
            value = path.stat()
            result[path.relative_to(directory)] = (
                path.read_bytes(),
                value.st_ino,
                value.st_mtime_ns,
                value.st_ctime_ns,
                value.st_mode,
            )
    return result


@pytest.mark.parametrize("failure", ["callback", "encoding"])
def test_readonly_provider_failure_rejects_without_mutating_authority(tmp_path, failure):
    mode = ["healthy"]
    directory = tmp_path / "authority"
    provider = credential_provider(mode)
    store = MCPTokenStore(directory, provider)
    reader = None
    try:
        issued = store.issue("Synthetic agent", RESOURCE, access="read_only")
        reader = MCPTokenStore.open_existing(directory, provider, readonly=True)
        before = persistent_snapshot(directory)
        mode[0] = failure
        with pytest.raises(StoreError, match="credential_unavailable"):
            reader.list_tokens()
        assert reader.verify(issued["token"], RESOURCE) is None
        assert persistent_snapshot(directory) == before
        mode[0] = "healthy"
        # A readonly inspection cannot commit a revocation to persistent authority.
        assert reader.verify(issued["token"], RESOURCE) is not None
        assert persistent_snapshot(directory) == before
    finally:
        if reader is not None:
            reader.close()
        store.close()


@pytest.mark.parametrize("label", ["Agent'); DROP TABLE activity; --", 'Agent "quoted" Δ'])
def test_activity_batch_binds_sql_looking_labels_and_roundtrips_snapshot(tmp_path, label):
    store = ActivityStore(tmp_path / "activity", clock=lambda: 1700000001.0)
    try:
        first, _ = store.reserve_ids()
        initial = {**snapshot(first), "actor_name": label, "tool": "set_repeater_mode"}
        assert store.apply_batch([(None, initial)]) == {first}
        final = {
            **initial,
            "updated_at": initial["updated_at"] + 0.5,
            "status": "applied",
            "saved": True,
            "applied": True,
            "scheduled": False,
        }
        assert store.apply_batch([(initial, final)]) == {first}
        db = store._connect(readonly=True)
        try:
            row = db.execute("SELECT * FROM activity WHERE id=?", (first,)).fetchone()
            assert tuple(row) == store.snapshot_values(final)
            assert db.execute("SELECT COUNT(*) FROM activity").fetchone()[0] == 1
            assert db.execute("PRAGMA synchronous").fetchone()[0] == 2
        finally:
            db.close()
        assert store.page()["entries"][0]["status"] == "applied"
    finally:
        store.close()
