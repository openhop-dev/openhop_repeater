"""Real SQL operational failures must reach clients as safe MCP tool errors."""

import base64
import hashlib
import json
import sqlite3
from types import SimpleNamespace

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from repeater.data_acquisition.sqlite_handler import SQLiteHandler
from repeater.data_acquisition.storage_collector import StorageCollector
from repeater.mcp.clients import validate_metadata
from repeater.mcp.config import parse_settings
from repeater.mcp.runtime import MCPRuntime
from repeater.mcp.server import MCPApplication
from repeater.mcp.store import OAuthStore
from repeater.mcp.workers import WorkerLane


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["missing_table", "corrupt", "missing_file", "disabled"])
async def test_operational_sql_failure_is_tool_error_but_disabled_subsystem_is_unavailable(
    tmp_path, backend
):
    config = {
        "repeater": {"security": {"admin_password": "synthetic-test-only"}},
        "mcp": {
            "enabled": True,
            "public_url": "https://monitor.example/mcp",
            "auth": {"mode": "oauth"},
        },
    }
    settings = parse_settings(config)
    path = tmp_path / "PRIVATE_TEST_DATABASE.db"
    if backend == "missing_table":
        with sqlite3.connect(path) as connection:
            connection.execute("CREATE TABLE unrelated(id INTEGER PRIMARY KEY)")
    elif backend == "corrupt":
        path.write_bytes(b"SYNTHETIC_NOT_A_SQLITE_DATABASE")
    handler = SQLiteHandler.__new__(SQLiteHandler)
    handler.sqlite_path = path
    collector = StorageCollector.__new__(StorageCollector)
    collector.sqlite_handler = handler
    daemon = SimpleNamespace(
        config=config,
        _stop_requested=False,
        local_identity=None,
        repeater_handler=SimpleNamespace(storage=None if backend == "disabled" else collector),
    )
    store = OAuthStore(tmp_path / "oauth", lambda: "synthetic-test-only")
    lane = WorkerLane(1, 0, 2, name="mcp-storage-error-test")
    runtime = MCPRuntime(daemon, settings)
    application = MCPApplication(daemon, settings, store, lane, runtime)
    redirect = "http://127.0.0.1:49111/callback"
    client = store.register_client(
        validate_metadata(
            {
                "redirect_uris": [redirect],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code"],
                "response_types": ["code"],
            }
        )
    )
    verifier = "v" * 64
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    pending = store.create_pending(
        {
            "client_id": client["client_id"],
            "redirect_uri": redirect,
            "resource": settings.public_url,
            "issuer": settings.issuer,
            "challenge": challenge,
            "state": None,
            "scopes": ["openhop:read"],
        },
        "synthetic-cookie",
        "synthetic-csrf",
    )
    approved = store.complete_pending(pending, "synthetic-cookie", "synthetic-csrf", True)
    token = store.exchange_code(
        approved["code"], client["client_id"], redirect, settings.public_url, verifier
    )
    try:
        async with application.sdk_app.router.lifespan_context(application.sdk_app):
            async with httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=application.app),
                headers={"Authorization": "Bearer " + token["access_token"]},
                trust_env=False,
            ) as http:
                async with streamable_http_client(settings.public_url, http_client=http) as (
                    read,
                    write,
                ):
                    async with ClientSession(read, write, read_timeout_seconds=3) as session:
                        await session.discover()
                        result = await session.call_tool("query_packets", {})
        if backend == "disabled":
            assert not result.is_error
            assert result.structured_content["availability"] == "unavailable"
        else:
            assert result.is_error
            assert any(
                item.type == "text" and "unavailable" in item.text for item in result.content
            )
            assert "PRIVATE_TEST_DATABASE" not in json.dumps(result.model_dump())
        if backend == "missing_file":
            assert not path.exists()
    finally:
        await runtime.close()
        await lane.close()
        store.close()


@pytest.mark.asyncio
async def test_public_tool_schema_default_matches_smaller_configured_row_cap():
    from mcp.server import MCPServer
    from repeater.mcp.tools import register_tools

    settings = parse_settings(
        {
            "mcp": {
                "enabled": True,
                "public_url": "https://monitor.example/mcp",
                "limits": {"max_rows": 2},
            }
        }
    )
    application = SimpleNamespace(sdk=MCPServer("synthetic-schema-only"), settings=settings)
    register_tools(application)
    tools = await application.sdk.list_tools()
    for tool in tools:
        if "limit" in tool.input_schema.get("properties", {}):
            assert tool.input_schema["properties"]["limit"]["default"] == 2
            assert tool.input_schema["properties"]["limit"]["maximum"] == 2
