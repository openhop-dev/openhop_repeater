"""End-to-end OAuth wire contracts over the actual SDK ASGI application."""

import asyncio
import base64
import hashlib
import re
import secrets
from types import SimpleNamespace
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx2
import pytest
import pytest_asyncio
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.types import TextContent

from repeater.mcp.config import parse_settings
from repeater.mcp.store import OAuthStore
from repeater.mcp.workers import WorkerLane


class Secret(str):
    def __repr__(self):
        return "<redacted synthetic value>"


def metadata(redirect="http://127.0.0.1:27890/callback"):
    return {
        "client_name": "Synthetic <untrusted>",
        "redirect_uris": [redirect],
        "token_endpoint_auth_method": "none",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    }


@pytest_asyncio.fixture
async def wire(tmp_path):
    from repeater.mcp.server import MCPApplication

    cfg = {
        "repeater": {
            "node_name": "synthetic-oauth",
            "security": {"admin_password": secrets.token_urlsafe(32)},
        },
        "http": {"enabled": False},
        "mcp": {
            "enabled": True,
            "port": 38001,
            "auth": {"mode": "oauth"},
            "public_url": "http://127.0.0.1:38001/mcp",
            "allow_insecure_loopback": True,
            "allowed_origins": ["https://browser.example"],
        },
    }
    settings = parse_settings(cfg)
    lane = WorkerLane(4, 4, 2, "synthetic-oauth")
    store = OAuthStore(tmp_path / "mcp", lambda: cfg["repeater"]["security"]["admin_password"])

    class Runtime:
        async def call(self, name, args, authorize, admit):
            await authorize()
            return {
                "source": {"public_key": "ab" * 32, "name": "synthetic-oauth"},
                "generated_at": "2026-11-26T00:00:00Z",
                "observed_at": None,
                "data_source": "runtime-cache",
                "availability": "available",
                "truncated": False,
                "data": {"tool": name},
            }

    daemon = SimpleNamespace(config=cfg, _stop_requested=False)
    application = MCPApplication(daemon, settings, store, lane, Runtime())
    ready, stop = asyncio.Event(), asyncio.Event()

    async def lifespan():
        async with application.sdk_app.router.lifespan_context(application.sdk_app):
            ready.set()
            await stop.wait()

    lifecycle = asyncio.create_task(lifespan())
    await asyncio.wait_for(ready.wait(), 3)
    try:
        async with httpx2.AsyncClient(
            transport=httpx2.ASGITransport(app=application.app),
            base_url="http://127.0.0.1:38001",
            follow_redirects=False,
        ) as client:
            try:
                yield client, application, store, cfg
            finally:
                stop.set()
                await lifecycle
    finally:
        await lane.close()
        store.close()


async def registered(client, **changes):
    body = metadata()
    body.update(changes)
    response = await client.post("/register", json=body)
    assert response.status_code == 201
    result = response.json()
    assert result["token_endpoint_auth_method"] == "none"
    assert "client_secret" not in result
    return result


async def authorize(
    client, registration, scope="openhop:read offline_access", redirect=None, approve=True
):
    verifier = Secret(secrets.token_urlsafe(48))
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    )
    chosen = redirect or registration["redirect_uris"][0]
    response = await client.get(
        "/authorize",
        params={
            "client_id": registration["client_id"],
            "redirect_uri": chosen,
            "response_type": "code",
            "resource": str(client.base_url).rstrip("/") + "/mcp",
            "scope": scope,
            "state": "opaque + exact/state",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert response.status_code == 303
    page = await client.get(response.headers["location"])
    assert page.status_code == 200
    assert "&lt;untrusted&gt;" in page.text
    tx = re.search(r'name="tx" value="([^"]+)"', page.text).group(1)
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    return {
        "tx": Secret(tx),
        "csrf": Secret(csrf),
        "verifier": verifier,
        "redirect": chosen,
        "client_id": registration["client_id"],
        "approve": approve,
    }


async def complete(client, cfg, transaction, *, approve=True, offline=True):
    response = await client.post(
        "/consent",
        headers={"Origin": str(client.base_url).rstrip("/")},
        data={
            "tx": transaction["tx"],
            "csrf": transaction["csrf"],
            "username": "admin",
            "password": cfg["repeater"]["security"]["admin_password"],
            "action": "approve" if approve else "deny",
            **({"scope_offline": "1"} if offline else {}),
        },
    )
    assert response.status_code == 303
    params = parse_qs(urlsplit(response.headers["location"]).query)
    assert params["state"] == ["opaque + exact/state"]
    assert params["iss"] == [str(client.base_url).rstrip("/")]
    if not approve:
        assert params["error"] == ["access_denied"] and "code" not in params
        return None
    return Secret(params["code"][0])


async def token(client, tx, code, **changes):
    body = {
        "grant_type": "authorization_code",
        "client_id": tx["client_id"],
        "code": code,
        "redirect_uri": tx["redirect"],
        "code_verifier": tx["verifier"],
        "resource": str(client.base_url).rstrip("/") + "/mcp",
    }
    body.update(changes)
    return await client.post("/token", data=body)


@pytest.mark.asyncio
async def test_discovery_public_only_registration_and_real_pkce_consent_flow(wire):
    client, app, store, cfg = wire
    unauthorized = await client.post("/mcp", json={})
    assert (
        unauthorized.status_code == 401
        and "offline_access" in unauthorized.headers["www-authenticate"]
    )
    prm = (await client.get("/.well-known/oauth-protected-resource/mcp")).json()
    assert prm["resource"] == str(client.base_url).rstrip("/") + "/mcp"
    am = (await client.get("/.well-known/oauth-authorization-server")).json()
    assert am["token_endpoint_auth_methods_supported"] == ["none"]
    assert am["revocation_endpoint_auth_methods_supported"] == ["none"]
    assert am["client_id_metadata_document_supported"] is True
    reg = await registered(client)
    tx = await authorize(client, reg)
    assert not store.list_grants()  # GETs never grant authority.
    code = await complete(client, cfg, tx)
    result = await token(client, tx, code)
    assert result.status_code == 200
    access, refresh = Secret(result.json()["access_token"]), Secret(result.json()["refresh_token"])
    assert store.verify_access(access, prm["resource"])
    assert (await token(client, tx, code)).status_code == 400
    rotated = await client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "client_id": reg["client_id"],
            "refresh_token": refresh,
            "resource": prm["resource"],
        },
    )
    assert rotated.status_code == 200
    # Replay revokes the real family, including the newly issued access token.
    replay = await client.post(
        "/token",
        data={
            "grant_type": "refresh_token",
            "client_id": reg["client_id"],
            "refresh_token": refresh,
            "resource": prm["resource"],
        },
    )
    assert replay.status_code == 400
    assert store.verify_access(Secret(rotated.json()["access_token"]), prm["resource"]) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "mode", [None, "client_secret_post", "client_secret_basic", "private_key_jwt", "unknown"]
)
async def test_confidential_or_omitted_registration_never_persists(wire, mode):
    client, app, store, cfg = wire
    body = metadata()
    if mode is None:
        del body["token_endpoint_auth_method"]
    else:
        body["token_endpoint_auth_method"] = mode
    response = await client.post("/register", json=body)
    assert response.status_code == 400 and response.json()["error"] == "invalid_client_metadata"


@pytest.mark.asyncio
async def test_raw_resource_duplicates_denied_before_consuming_code(wire):
    client, app, store, cfg = wire
    reg = await registered(client)
    tx = await authorize(client, reg)
    code = await complete(client, cfg, tx)
    for resource in (None, "https://wrong.invalid/mcp"):
        body = {
            "grant_type": "authorization_code",
            "client_id": reg["client_id"],
            "code": code,
            "redirect_uri": tx["redirect"],
            "code_verifier": tx["verifier"],
        }
        if resource:
            body["resource"] = resource
        response = await client.post("/token", data=body)
        assert response.status_code == 400 and response.json()["error"] == "invalid_target"
    encoded = urlencode(
        {
            "grant_type": "authorization_code",
            "client_id": reg["client_id"],
            "code": code,
            "redirect_uri": tx["redirect"],
            "code_verifier": tx["verifier"],
            "resource": str(client.base_url).rstrip("/") + "/mcp",
        }
    )
    response = await client.post(
        "/token",
        content=encoded + "&resource=wrong",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert response.status_code == 400
    assert (await token(client, tx, code)).status_code == 200


@pytest.mark.asyncio
async def test_csrf_origin_cookie_deny_and_offline_selection(wire):
    client, app, store, cfg = wire
    reg = await registered(client)
    tx = await authorize(client, reg)
    for headers, csrf in (
        ({"Origin": "https://evil.invalid"}, tx["csrf"]),
        ({"Origin": str(client.base_url).rstrip("/")}, "incorrect"),
    ):
        denied = await client.post(
            "/consent",
            headers=headers,
            data={
                "tx": tx["tx"],
                "csrf": csrf,
                "username": "admin",
                "password": cfg["repeater"]["security"]["admin_password"],
                "action": "approve",
            },
        )
        assert denied.status_code in (400, 403)
    await complete(client, cfg, tx, approve=False)
    assert not store.list_grants()
    tx = await authorize(client, reg)
    code = await complete(client, cfg, tx, offline=False)
    result = await token(client, tx, code)
    assert result.status_code == 200 and "refresh_token" not in result.json()


@pytest.mark.asyncio
async def test_loopback_port_variation_and_full_exchange_binding(wire):
    client, app, store, cfg = wire
    reg = await registered(client)
    tx = await authorize(client, reg, redirect="http://127.0.0.1:48391/callback")
    code = await complete(client, cfg, tx)
    assert (await token(client, tx, code, redirect_uri=reg["redirect_uris"][0])).status_code == 400
    assert (await token(client, tx, code)).status_code == 200


@pytest.mark.asyncio
async def test_public_client_revocation_and_cross_client_non_disclosure(wire):
    client, app, store, cfg = wire
    reg = await registered(client)
    tx = await authorize(client, reg)
    result = await token(client, tx, await complete(client, cfg, tx))
    access, refresh = Secret(result.json()["access_token"]), Secret(result.json()["refresh_token"])
    second = await registered(client)
    assert (
        await client.post("/revoke", data={"client_id": second["client_id"], "token": refresh})
    ).status_code == 200
    assert store.verify_access(access, app.settings.public_url)
    assert (
        await client.post("/revoke", data={"client_id": reg["client_id"], "token": refresh})
    ).status_code == 200
    assert store.verify_access(access, app.settings.public_url) is None


@pytest.mark.asyncio
async def test_effective_credential_change_revokes_all_authority(wire):
    client, app, store, cfg = wire
    reg = await registered(client)
    tx = await authorize(client, reg)
    code = await complete(client, cfg, tx)
    cfg["repeater"]["security"]["admin_password"] = secrets.token_urlsafe(32)
    assert (await token(client, tx, code)).status_code == 400


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "name,arguments",
    [
        ("get_neighbor_links", {"active_within_seconds": True}),
        ("get_neighbor_links", {"active_within_seconds": "90"}),
        ("get_traffic_summary", {"hours": True}),
        ("get_traffic_summary", {"hours": 1.0}),
    ],
)
async def test_sdk_does_not_coerce_invalid_numeric_tool_arguments(wire, name, arguments):
    client, app, store, cfg = wire
    registration = await registered(client)
    tx = await authorize(client, registration)
    issued = await token(client, tx, await complete(client, cfg, tx))
    client.headers["Authorization"] = f"Bearer {Secret(issued.json()['access_token'])}"
    async with streamable_http_client(app.settings.public_url, http_client=client) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=3) as session:
            await session.discover()
            response = await session.call_tool(name, arguments)
            assert response.is_error


@pytest.mark.asyncio
async def test_oauth_remains_read_only_and_never_escalates_to_control_tools(wire):
    client, app, store, cfg = wire
    registration = await registered(client)
    tx = await authorize(client, registration)
    issued = await token(client, tx, await complete(client, cfg, tx))
    assert "openhop:write" not in issued.json()["scope"].split()
    client.headers["Authorization"] = f"Bearer {Secret(issued.json()['access_token'])}"
    names = {
        "set_repeater_mode",
        "update_repeater_settings",
        "update_radio_settings",
        "set_duty_cycle",
        "send_advert",
        "restart_repeater",
    }
    async with streamable_http_client(app.settings.public_url, http_client=client) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=3) as session:
            await session.discover()
            assert not {tool.name for tool in (await session.list_tools()).tools} & names
            for name in names:
                denied = await session.call_tool(name, {})
                assert denied.is_error and denied.content[0].text == "forbidden"


@pytest.mark.asyncio
async def test_sdk_validation_errors_do_not_echo_arguments(wire, caplog):
    caplog.set_level("INFO", logger="mcp.server.mcpserver.server")
    client, app, store, cfg = wire
    registration = await registered(client)
    tx = await authorize(client, registration)
    issued = await token(client, tx, await complete(client, cfg, tx))
    client.headers["Authorization"] = f"Bearer {Secret(issued.json()['access_token'])}"
    marker = "synthetic-error-echo-marker"
    async with streamable_http_client(app.settings.public_url, http_client=client) as (read, write):
        async with ClientSession(read, write, read_timeout_seconds=3) as session:
            await session.discover()
            response = await session.call_tool("query_packets", {"limit": marker})
            assert response.is_error
            assert isinstance(response.content[0], TextContent)
            assert response.content[0].text == "invalid_arguments"
    assert marker not in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "changes,error",
    [
        ({"scope": "unsupported"}, "invalid_scope"),
        ({"response_type": "token"}, "unsupported_response_type"),
        ({"code_challenge_method": "plain"}, "invalid_request"),
        ({"code_challenge": "invalid"}, "invalid_request"),
    ],
)
@pytest.mark.parametrize("state", [None, "", "opaque + exact/%?é"])
async def test_safe_authorization_errors_return_callback_state_and_issuer(
    wire, changes, error, state
):
    client, app, store, cfg = wire
    reg = await registered(
        client, redirect_uris=["http://127.0.0.1:27890/callback?callback_id=kept"]
    )
    fields = {
        "client_id": reg["client_id"],
        "redirect_uri": reg["redirect_uris"][0],
        "response_type": "code",
        "resource": app.settings.public_url,
        "code_challenge_method": "S256",
        "code_challenge": "a" * 43,
        "scope": "openhop:read",
        **changes,
    }
    if state is not None:
        fields["state"] = state
    response = await client.get("/authorize", params=fields)
    assert response.status_code == 303
    callback = urlsplit(response.headers["location"])
    assert callback.scheme == "http" and callback.netloc == "127.0.0.1:27890"
    assert callback.path == "/callback"
    params = parse_qs(callback.query, keep_blank_values=True)
    assert params["callback_id"] == ["kept"]
    assert params["error"] == [error] and params["iss"] == [app.settings.issuer]
    assert params.get("state") == (None if state is None else [state])
    assert "code" not in params and "set-cookie" not in response.headers
    assert not store.list_grants()


@pytest.mark.asyncio
@pytest.mark.parametrize("unknown_client", [False, True])
async def test_authorization_errors_never_redirect_unvalidated_callbacks(wire, unknown_client):
    client, app, store, cfg = wire
    reg = await registered(client)
    response = await client.get(
        "/authorize",
        params={
            "client_id": "unregistered" if unknown_client else reg["client_id"],
            "redirect_uri": "https://attacker.invalid/callback",
            "resource": app.settings.public_url,
            "response_type": "code",
            "scope": "unsupported",
            "code_challenge_method": "S256",
            "code_challenge": "a" * 43,
            "state": "unchanged",
        },
    )
    assert response.status_code == 400
    assert "location" not in response.headers and "set-cookie" not in response.headers


@pytest.mark.asyncio
async def test_authorization_resource_rejection_precedes_client_lookup(wire, monkeypatch):
    client, app, store, cfg = wire
    called = []

    async def forbidden_lookup(*args, **kwargs):
        called.append(True)
        raise AssertionError("invalid raw resource must not cause client lookup")

    monkeypatch.setattr(app.oauth, "client", forbidden_lookup)
    for query in ("client_id=unknown", "resource=wrong", "resource=wrong&resource=wrong"):
        response = await client.get("/authorize?" + query)
        assert response.status_code == 400 and "location" not in response.headers
    assert not called


@pytest.mark.asyncio
async def test_pending_quota_error_returns_safe_callback_without_consuming_existing_transaction(
    wire,
):
    client, app, store, cfg = wire
    reg = await registered(client)
    store.max_pending = 1
    fields = {
        "client_id": reg["client_id"],
        "redirect_uri": reg["redirect_uris"][0],
        "response_type": "code",
        "resource": app.settings.public_url,
        "code_challenge_method": "S256",
        "code_challenge": "a" * 43,
        "scope": "openhop:read",
        "state": "exact + quota/state",
    }
    first = await client.get("/authorize", params=fields)
    assert first.status_code == 303
    tx = Secret(parse_qs(urlsplit(first.headers["location"]).query)["tx"][0])
    cookie = Secret(client.cookies.get(app.oauth.COOKIE))
    response = await client.get("/authorize", params=fields)
    assert response.status_code == 303
    params = parse_qs(urlsplit(response.headers["location"]).query)
    assert params == {
        "error": ["temporarily_unavailable"],
        "iss": [app.settings.issuer],
        "state": [fields["state"]],
    }
    assert "set-cookie" not in response.headers
    assert store.get_pending(tx, cookie) is not None


@pytest.mark.asyncio
async def test_real_mcp_preflight_error_cors_and_ordinary_options_contract(wire, monkeypatch):
    client, app, store, cfg = wire
    dispatched = []

    async def forbidden_tool(*args, **kwargs):
        dispatched.append(True)
        raise AssertionError("preflight must not dispatch tools")

    monkeypatch.setattr(app.runtime, "call", forbidden_tool)
    headers = {
        "Origin": "https://browser.example",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization, content-type, mcp-protocol-version",
    }
    response = await client.options("/mcp", headers=headers)
    assert response.status_code == 204
    assert response.headers["access-control-allow-origin"] == headers["Origin"]
    assert "access-control-allow-credentials" not in response.headers
    response = await client.post("/mcp", headers={"Origin": headers["Origin"]}, json={})
    assert response.status_code == 401
    assert response.headers["access-control-allow-origin"] == headers["Origin"]
    assert "WWW-Authenticate" in response.headers["access-control-expose-headers"]
    reg = await registered(client)
    tx = await authorize(client, reg)
    issued = await token(client, tx, await complete(client, cfg, tx))
    access = Secret(issued.json()["access_token"])
    response = await client.options(
        "/mcp", headers={"Origin": headers["Origin"], "Authorization": "Bearer " + access}
    )
    assert response.status_code == 405 and response.headers["allow"] == "POST"
    response = await client.post("/consent", headers={"Origin": headers["Origin"]}, data={})
    assert response.status_code == 403 and "access-control-allow-origin" not in response.headers
    response = await client.options(
        "/mcp", headers={**headers, "Origin": "https://attacker.invalid"}
    )
    assert response.status_code == 403 and "access-control-allow-origin" not in response.headers
    assert not dispatched
