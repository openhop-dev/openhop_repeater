"""Real SDK admission with an automatically resolved LAN connection URL."""

import asyncio
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from repeater.mcp.config import parse_settings
from repeater.mcp.network import resolve_settings
from repeater.mcp.runtime import MCPRuntime
from repeater.mcp.server import MCPApplication
from repeater.mcp.tokens import MCPTokenStore
from repeater.mcp.workers import WorkerLane


@asynccontextmanager
async def automatic_wire(tmp_path, monkeypatch, address="192.168.1.27", issued=None):
    monkeypatch.setattr("repeater.mcp.network._route_source", lambda family: address)
    config = {
        "mcp": {"enabled": True},
        "repeater": {"node_name": "Synthetic automatic LAN"},
    }
    settings = resolve_settings(parse_settings(config))
    store = MCPTokenStore(tmp_path / "mcp", lambda: "synthetic-auto-admin")
    daemon = SimpleNamespace(
        config=config,
        _stop_requested=False,
        repeater_handler=SimpleNamespace(get_monitoring_status=lambda: {"uptime_seconds": 123}),
    )
    runtime = MCPRuntime(daemon, settings)
    lane = WorkerLane(4, 0, 2, "synthetic-auto-auth")
    app = MCPApplication(daemon, settings, store, lane, runtime)
    tokens = issued or {
        access: store.issue(access, settings.resource, access=access)
        for access in ("read_only", "read_write")
    }
    try:
        async with app.sdk_app.router.lifespan_context(app.sdk_app):
            async with httpx2.AsyncClient(
                transport=httpx2.ASGITransport(app=app.app, client=("192.168.1.5", 1234)),
                base_url=settings.endpoint,
            ) as client:
                yield SimpleNamespace(
                    client=client, settings=settings, store=store, tokens=tokens, app=app
                )
    finally:
        await runtime.close()
        await lane.close()
        store.close()


async def actual_status(wire, issued):
    wire.client.headers["Authorization"] = f"Bearer {issued['token']}"
    async with streamable_http_client(wire.settings.endpoint, http_client=wire.client) as (
        read,
        write,
    ):
        async with ClientSession(read, write, read_timeout_seconds=3) as session:
            await session.discover()
            tools = {tool.name for tool in (await session.list_tools()).tools}
            result = await session.call_tool("get_repeater_status")
            assert not result.is_error
            assert result.structured_content["data"]["uptime_seconds"] == 123
            if issued["token_info"]["access"] == "read_only":
                assert "set_repeater_mode" not in tools
                assert (await session.call_tool("set_repeater_mode", {"mode": "no_tx"})).is_error
            else:
                assert "set_repeater_mode" in tools


@pytest.mark.asyncio
async def test_automatic_url_runs_real_tools_retaining_scope_host_origin_and_revocation(
    tmp_path, monkeypatch
):
    async with automatic_wire(tmp_path, monkeypatch) as wire:
        assert (await wire.client.post(wire.settings.endpoint, json={})).status_code == 401
        for issued in wire.tokens.values():
            await actual_status(wire, issued)
        assert (
            await wire.client.post(
                wire.settings.endpoint, headers={"Host": "attacker.invalid"}, json={}
            )
        ).status_code == 421
        assert (
            await wire.client.post(
                wire.settings.endpoint, headers={"Origin": "http://attacker.invalid"}, json={}
            )
        ).status_code == 403
        assert wire.store.revoke(wire.tokens["read_only"]["token_info"]["id"])
        wire.client.headers["Authorization"] = f"Bearer {wire.tokens['read_only']['token']}"
        assert (await wire.client.post(wire.settings.endpoint, json={})).status_code == 401
        assert wire.store.verify(wire.tokens["read_write"]["token"], wire.settings.resource)
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=wire.app.app, client=("8.8.8.8", 1234)),
            headers={
                "Authorization": f"Bearer {wire.tokens['read_write']['token']}",
                "X-Forwarded-For": "192.168.1.5",
            },
        ) as public_client:
            assert (await public_client.post(wire.settings.endpoint, json={})).status_code == 403
        foreign = MCPTokenStore(tmp_path / "foreign", lambda: "synthetic-auto-admin")
        try:
            unrelated = foreign.issue("Other repeater", wire.settings.resource, access="read_write")
            wire.client.headers["Authorization"] = f"Bearer {unrelated['token']}"
            assert (await wire.client.post(wire.settings.endpoint, json={})).status_code == 401
        finally:
            foreign.close()


@pytest.mark.asyncio
async def test_automatic_token_survives_a_new_detected_ip_after_restart(tmp_path, monkeypatch):
    async with automatic_wire(tmp_path, monkeypatch) as first:
        issued, old_endpoint = first.tokens, first.settings.endpoint
        await actual_status(first, issued["read_only"])
    async with automatic_wire(
        tmp_path, monkeypatch, address="192.168.1.28", issued=issued
    ) as second:
        assert second.settings.endpoint != old_endpoint
        await actual_status(second, issued["read_only"])


@pytest.mark.asyncio
async def test_native_start_resolves_enabled_only_before_constructing_sdk(
    tmp_path, unused_tcp_port
):
    from repeater.mcp import OptionalMCPService

    daemon = SimpleNamespace(
        config={
            "mcp": {"enabled": True, "host": "127.0.0.1", "port": unused_tcp_port},
            "storage": {"storage_dir": str(tmp_path / "state")},
            "repeater": {"security": {"admin_password": "synthetic-auto-startup"}},
        },
        config_path=str(tmp_path / "config.yaml"),
        _stop_requested=False,
    )
    service = OptionalMCPService(daemon)
    try:
        await asyncio.wait_for(service.start(), 5)
        health = service.health(details=True)
        assert health["state"] == "running", health
        assert health["effective_endpoint"] == f"http://127.0.0.1:{unused_tcp_port}/mcp"
        assert daemon.config["mcp"].get("public_url", "") == ""
    finally:
        await service.stop()
