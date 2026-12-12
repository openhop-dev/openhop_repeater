"""F1 real SDK HTTP feasibility, with test-only opaque credentials.

This fixture is not a runtime authentication option or a production OAuth provider.
No real daemon/radio is initialized. Every socket/task is owned and closed here.
"""

import asyncio
import contextlib
import secrets
import signal
import socket
import time

import httpx2
import pytest
import pytest_asyncio
import uvicorn
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from starlette.responses import JSONResponse
from pydantic import BaseModel


class SyntheticStatus(BaseModel):
    fixture: str = "synthetic"
    status: str = "available"


class SyntheticCredential(str):
    def __repr__(self):
        return "<synthetic credential redacted>"


class ProbeServer(uvicorn.Server):
    @contextlib.contextmanager
    def capture_signals(self):
        yield


async def contained_serve(server, sockets=None):
    try:
        await server.serve(sockets=sockets)
    except SystemExit:
        return "bind_failed"


@pytest_asyncio.fixture
async def probe():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    resource = f"http://127.0.0.1:{port}/mcp"
    credential = SyntheticCredential(secrets.token_urlsafe(32))
    entered = asyncio.Event()
    released = asyncio.Event()

    class TestVerifier:
        async def verify_token(self, token):
            if not secrets.compare_digest(token, credential):
                return None
            return AccessToken(
                token=token,
                client_id="synthetic-f1",
                scopes=["openhop:read"],
                resource=resource,
                expires_at=int(time.time()) + 120,
            )

    sdk = MCPServer(
        "synthetic-f1",
        token_verifier=TestVerifier(),
        auth=AuthSettings(
            issuer_url=f"http://127.0.0.1:{port}",
            resource_server_url=resource,
            validate_token_resource=True,
            required_scopes=["openhop:read"],
        ),
    )

    @sdk.tool(structured_output=True)
    async def synthetic_status() -> SyntheticStatus:
        return SyntheticStatus()

    @sdk.tool()
    async def synthetic_wait() -> dict:
        entered.set()
        try:
            await asyncio.sleep(60)
        finally:
            released.set()
        return {"fixture": "synthetic"}

    app = sdk.streamable_http_app(
        stateless_http=True, json_response=True, max_request_body_size=65536
    )

    async def bounded_app(scope, receive, send):
        if scope["type"] != "http":
            return await app(scope, receive, send)
        try:
            await asyncio.wait_for(app(scope, receive, send), 0.6)
        except asyncio.TimeoutError:
            await JSONResponse({"error": "request_timeout"}, status_code=503)(scope, receive, send)

    server = ProbeServer(
        uvicorn.Config(
            bounded_app,
            host="127.0.0.1",
            port=port,
            access_log=False,
            log_level="critical",
            proxy_headers=False,
            timeout_graceful_shutdown=1,
        )
    )
    before = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    task = asyncio.create_task(contained_serve(server, [listener]))
    try:

        async def ready():
            while not server.started:
                if task.done():
                    raise AssertionError("Listener exited before readiness")
                await asyncio.sleep(0.01)

        await asyncio.wait_for(ready(), 3)
        assert {sig: signal.getsignal(sig) for sig in before} == before
        yield resource, credential, entered, released
    finally:
        at_stop = {sig: signal.getsignal(sig) for sig in before}
        server.should_exit = True
        await asyncio.wait_for(task, 3)
        listener.close()
        assert all(signal.getsignal(sig) is handler for sig, handler in at_stop.items())
        with socket.socket() as check:
            check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            check.bind(("127.0.0.1", port))


@pytest.mark.asyncio
async def test_missing_and_wrong_credentials_denied(probe):
    resource, credential, _, _ = probe
    async with httpx2.AsyncClient(timeout=2) as client:
        for headers in ({}, {"Authorization": "Bearer incorrect"}, {"X-API-Key": credential}):
            response = await client.post(resource, headers=headers, json={})
            assert response.status_code == 401
            assert "resource_metadata=" in response.headers["www-authenticate"]
            assert "text/html" not in response.headers.get("content-type", "")


@pytest.mark.asyncio
@pytest.mark.parametrize("modern", [True, False])
async def test_authenticated_sdk_discovery_and_tool(probe, modern):
    resource, credential, _, _ = probe
    async with httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {credential}"}, timeout=3
    ) as http:
        async with streamable_http_client(resource, http_client=http) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=3) as session:
                if modern:
                    discovered = await session.discover()
                    assert "2026-07-28" in discovered.supported_versions
                else:
                    initialized = await session.initialize()
                    assert initialized.server_info.name == "synthetic-f1"
                tools = await session.list_tools()
                assert {t.name for t in tools.tools} == {"synthetic_status", "synthetic_wait"}
                result = await session.call_tool("synthetic_status")
                assert not result.is_error
                assert result.structured_content == {"fixture": "synthetic", "status": "available"}


@pytest.mark.asyncio
async def test_authenticated_unsupported_verbs(probe):
    resource, credential, _, _ = probe
    async with httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {credential}", "MCP-Protocol-Version": "2026-07-28"},
        timeout=2,
    ) as http:
        for method in ("GET", "HEAD", "OPTIONS", "DELETE", "PUT"):
            response = await http.request(method, resource)
            assert response.status_code == 405


@pytest.mark.asyncio
async def test_cancelled_client_releases_running_sdk_tool(probe):
    resource, credential, entered, released = probe
    async with httpx2.AsyncClient(
        headers={"Authorization": f"Bearer {credential}"}, timeout=3
    ) as http:
        async with streamable_http_client(resource, http_client=http) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=3) as session:
                await session.discover()
                task = asyncio.create_task(session.call_tool("synthetic_wait"))
                await asyncio.wait_for(entered.wait(), 2)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
    # Stateless transports do not promise cross-request cancellation. The owned
    # ASGI deadline bounds actual handler lifetime even when a caller disappears.
    await asyncio.wait_for(released.wait(), 2)


@pytest.mark.asyncio
async def test_occupied_port_system_exit_contained():
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        sdk = MCPServer("synthetic-occupied-port")
        server = ProbeServer(
            uvicorn.Config(
                sdk.streamable_http_app(stateless_http=True, json_response=True),
                host="127.0.0.1",
                port=busy.getsockname()[1],
                log_level="critical",
                access_log=False,
                proxy_headers=False,
            )
        )
        assert await asyncio.wait_for(contained_serve(server), 3) == "bind_failed"
        assert not server.started
        # The unrelated occupied socket is still owned and usable by this fixture.
        assert busy.fileno() >= 0
