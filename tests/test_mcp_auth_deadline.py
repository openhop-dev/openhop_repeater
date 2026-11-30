"""Actual SQLite lock contention must not outlive HTTP worker ownership."""

import asyncio
import sqlite3

import pytest
from types import SimpleNamespace
from repeater.mcp.config import parse_settings
from repeater.mcp.server import MCPApplication
from repeater.mcp.store import OAuthStore, StoreError
from repeater.mcp.workers import WorkerError, WorkerLane


@pytest.mark.asyncio
async def test_auth_worker_sqlite_lock_is_deadline_bounded(tmp_path):
    config = {
        "mcp": {
            "enabled": True,
            "auth": {"mode": "oauth"},
            "public_url": "http://127.0.0.1:38001/mcp",
            "port": 38001,
            "allow_insecure_loopback": True,
        },
        "http": {"enabled": False},
    }
    lane = WorkerLane(2, 0, 0.15, "test-auth-deadline")
    store = OAuthStore(tmp_path / "mcp", lambda: "synthetic-local-only")
    app = MCPApplication(
        SimpleNamespace(config=config, _stop_requested=False),
        parse_settings(config),
        store,
        lane,
        object(),
    )
    locked = sqlite3.connect(store.directory / store.DB_NAME, isolation_level=None)
    locked.execute("BEGIN EXCLUSIVE")
    try:
        with pytest.raises((StoreError, WorkerError)):
            await app.db(lambda: store.get_client("unknown"))
        await asyncio.sleep(0.2)
        assert lane.active_count == 0
    finally:
        locked.rollback()
        locked.close()
        await lane.close()
        store.close()
