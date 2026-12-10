"""Real SDK/ASGI token-profile integration with real monitoring workers/store."""

import asyncio
import time
from types import SimpleNamespace

import httpx2
import pytest
import pytest_asyncio
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from repeater.mcp.config import parse_settings
from repeater.mcp.runtime import MCPRuntime
from repeater.mcp.server import MCPApplication
from repeater.mcp.tokens import MCPTokenStore
from repeater.mcp.workers import WorkerLane


RESOURCE = "http://192.168.1.10:8001/mcp"


@pytest_asyncio.fixture
async def wire(tmp_path):
    config = {
        "http": {"enabled": False},
        "repeater": {
            "node_name": "Synthetic LAN",
            "security": {"admin_password": "synthetic-admin-not-a-token"},
        },
        "mcp": {"enabled": True, "public_url": RESOURCE},
    }
    settings = parse_settings(config)
    now = [time.time()]
    store = MCPTokenStore(
        tmp_path / "mcp",
        lambda: config["repeater"]["security"]["admin_password"],
        clock=lambda: now[0],
    )
    reads = []

    def status():
        reads.append(True)
        return {"uptime_seconds": 123}

    daemon = SimpleNamespace(
        config=config,
        _stop_requested=False,
        repeater_handler=SimpleNamespace(get_monitoring_status=status),
    )
    runtime, lane = MCPRuntime(daemon, settings), WorkerLane(4, 0, 2, "synthetic-token-auth")
    app = MCPApplication(daemon, settings, store, lane, runtime)
    first, second = (
        store.issue("Laptop", RESOURCE, access="read_only"),
        store.issue("Desktop", RESOURCE, access="read_only"),
    )
    ready, stop = asyncio.Event(), asyncio.Event()

    async def lifespan():
        async with app.sdk_app.router.lifespan_context(app.sdk_app):
            ready.set()
            await stop.wait()

    lifecycle = asyncio.create_task(lifespan())
    try:
        await asyncio.wait_for(ready.wait(), 3)
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=app.app, client=("192.168.1.5", 1234)),
            base_url=RESOURCE,
        ) as client:
            yield SimpleNamespace(
                client=client,
                app=app,
                store=store,
                config=config,
                first=first,
                second=second,
                reads=reads,
                now=now,
            )
    finally:
        stop.set()
        await lifecycle
        await runtime.close()
        await lane.close()
        store.close()


@pytest.mark.asyncio
async def test_token_wire_authentication_and_no_oauth_login(wire):
    for headers in (
        {},
        {"Authorization": "Bearer wrong"},
        {"Authorization": "Bearer synthetic-admin-not-a-token"},
        {"X-API-Key": wire.first["token"]},
    ):
        response = await wire.client.post(RESOURCE, headers=headers, json={})
        assert response.status_code == 401
        assert "resource_metadata" not in response.headers["www-authenticate"]
        assert "oauth" not in response.headers["www-authenticate"].lower()
    for path in ("/token", "/authorize", "/register", "/.well-known/oauth-protected-resource/mcp"):
        assert (await wire.client.get(path)).status_code == 404
    assert not wire.reads


@pytest.mark.asyncio
async def test_two_agents_execute_unchanged_tools_and_revocation_is_immediate(wire):
    for issued in (wire.first, wire.second):
        wire.client.headers["Authorization"] = f"Bearer {issued['token']}"
        async with streamable_http_client(RESOURCE, http_client=wire.client) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=3) as session:
                await session.discover()
                tools = (await session.list_tools()).tools
                assert {tool.name for tool in tools} == {
                    "get_repeater_status",
                    "get_repeater_settings",
                    "get_radio_configuration",
                    "preview_radio_changes",
                    "get_radio_diagnostics",
                    "get_radio_capabilities",
                    "get_sensor_readings",
                    "get_neighbor_links",
                    "query_packets",
                    "get_traffic_summary",
                }
                assert all(
                    tool.annotations.read_only_hint and not tool.annotations.destructive_hint
                    for tool in tools
                )
                result = await session.call_tool("get_repeater_status")
                assert not result.is_error
                assert result.structured_content["data"]["uptime_seconds"] == 123
                invalid = await session.call_tool("query_packets", {"limit": 201})
                assert invalid.is_error
    assert len(wire.reads) == 2
    assert wire.store.revoke(wire.first["token_info"]["id"])
    response = await wire.client.post(
        RESOURCE, headers={"Authorization": f"Bearer {wire.first['token']}"}, json={}
    )
    assert response.status_code == 401
    assert wire.store.verify(wire.second["token"], RESOURCE)


@pytest.mark.asyncio
async def test_desired_disable_and_monitoring_denial_do_not_wait_for_restart(wire):
    wire.client.headers["Authorization"] = f"Bearer {wire.first['token']}"
    for section, key in (
        (wire.config["mcp"], "enabled"),
        (wire.config["mcp"].setdefault("permissions", {}), "monitoring"),
    ):
        section[key] = False
        assert (await wire.client.post(RESOURCE, json={})).status_code in (401, 403)
        section[key] = True
    wire.now[0] = wire.first["token_info"]["expires_at"]
    assert (await wire.client.post(RESOURCE, json={})).status_code == 401
    assert not wire.reads


@pytest.mark.asyncio
async def test_token_wire_retains_host_origin_body_response_and_method_limits(wire):
    wire.client.headers["Authorization"] = f"Bearer {wire.first['token']}"
    assert (
        await wire.client.post(RESOURCE, headers={"Host": "attacker.invalid"}, json={})
    ).status_code == 421
    assert (
        await wire.client.post(RESOURCE, headers={"Origin": "http://attacker.invalid"}, json={})
    ).status_code == 403
    assert (await wire.client.post(RESOURCE, content=b"x" * 65537)).status_code == 413
    for method in ("GET", "HEAD", "DELETE", "PUT"):
        assert (await wire.client.request(method, RESOURCE)).status_code == 405
    assert not wire.reads
