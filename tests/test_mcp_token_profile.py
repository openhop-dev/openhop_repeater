"""LAN-only native MCP admission; tokens are not OAuth browser login."""

from types import SimpleNamespace

import pytest
from starlette.responses import JSONResponse

from repeater.mcp.config import ConfigError, parse_settings
from repeater.mcp.http import HTTPEdge


RESOURCE = "http://192.168.1.10:8001/mcp"


def settings(**updates):
    return parse_settings(
        {
            "http": {"enabled": False},
            "mcp": {
                "enabled": True,
                "public_url": RESOURCE,
                **updates,
            },
        }
    )


def test_token_is_default_and_direct_lan_http_needs_no_tls_exception():
    value = settings()
    assert value.auth.mode == "token"
    assert value.host == "0.0.0.0"
    assert value.public_url == RESOURCE
    assert not value.allow_insecure_loopback
    assert value.additional_lan_cidrs == ()
    assert parse_settings({}).enabled is False


@pytest.mark.parametrize(
    "url",
    [
        "http://8.8.8.8:8001/mcp",
        "https://1.1.1.1/mcp",
        "http://[2606:4700:4700::1111]/mcp",
        "http://0.0.0.0:8001/mcp",
    ],
)
def test_public_literals_are_not_silently_supported_token_resources(url):
    with pytest.raises(ConfigError):
        settings(public_url=url)


def test_explicit_oauth_keeps_strict_tls_policy():
    with pytest.raises(ConfigError):
        settings(auth={"mode": "oauth"})
    value = settings(
        auth={"mode": "oauth"},
        host="127.0.0.1",
        allow_insecure_loopback=True,
        public_url="http://127.0.0.1:8001/mcp",
    )
    assert value.auth.mode == "oauth"


@pytest.mark.parametrize(
    "cidrs",
    [
        ["0.0.0.0/0"],
        ["::/0"],
        ["0.0.0.0/1"],
        ["224.0.0.0/4"],
        ["not-a-network"],
        [None],
        "10.0.0.0/8",
    ],
)
def test_additional_prefixes_cannot_disable_lan_admission(cidrs):
    with pytest.raises(ConfigError):
        settings(additional_lan_cidrs=cidrs)


@pytest.mark.asyncio
async def test_token_response_cap_remains_enforced():
    async def inner(scope, receive, send):
        await JSONResponse({"oversized": "x" * 2048})(scope, receive, send)

    messages, _, _ = await request(
        edge_with(inner, limits={"max_response_bytes": 1024}), "192.168.1.5"
    )
    assert messages[0]["status"] == 503
    assert len(messages[-1]["body"]) < 1024


async def request(edge, peer, *, extra=(), path="/mcp", method="POST", body=b"{}"):
    messages, consumed = [], []
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "scheme": "http",
        "server": ("192.168.1.10", 8001),
        "client": (peer, 1234),
        "headers": [(b"host", b"192.168.1.10:8001"), *extra],
    }

    async def receive():
        consumed.append(True)
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        messages.append(message)

    await edge(scope, receive, send)
    return messages, consumed, scope


def edge_with(inner, **updates):
    application = SimpleNamespace(
        settings=settings(**updates), sdk_app=inner, daemon=SimpleNamespace(_stop_requested=False)
    )
    return HTTPEdge(application)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "peer",
    [
        "127.0.0.1",
        "::1",
        "10.8.0.5",
        "172.16.2.5",
        "192.168.1.5",
        "100.64.1.5",
        "fd12::5",
        "::ffff:192.168.1.5",
    ],
)
async def test_actual_private_socket_peer_can_use_token_http(peer):
    async def inner(scope, receive, send):
        await JSONResponse({"accepted": True})(scope, receive, send)

    messages, _, _ = await request(edge_with(inner), peer)
    assert messages[0]["status"] == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "peer", ["8.8.8.8", "203.0.113.4", "2001:db8::4", "::ffff:8.8.8.8", "unknown"]
)
async def test_forwarded_private_address_never_authorizes_public_socket_peer(peer):
    async def inner(*args):
        raise AssertionError("Public peer dispatched")

    messages, consumed, _ = await request(
        edge_with(inner),
        peer,
        extra=[
            (b"x-forwarded-for", b"192.168.1.5"),
            (b"x-forwarded-proto", b"https"),
            (b"x-forwarded-host", b"192.168.1.10:8001"),
        ],
    )
    assert messages[0]["status"] == 403
    assert not consumed


@pytest.mark.asyncio
async def test_explicit_extra_lan_prefix_and_ignored_forwarded_identity():
    async def inner(scope, receive, send):
        assert scope["mcp.peer"] == "203.0.113.5"
        await JSONResponse({})(scope, receive, send)

    edge = edge_with(inner, additional_lan_cidrs=["203.0.113.0/24"])
    messages, _, _ = await request(edge, "203.0.113.5", extra=[(b"x-forwarded-for", b"8.8.8.8")])
    assert messages[0]["status"] == 200


@pytest.mark.asyncio
async def test_token_profile_never_advertises_oauth_discovery_or_login():
    async def inner(*args):
        raise AssertionError("OAuth route dispatched in token mode")

    edge = edge_with(inner)
    for path in (
        "/authorize",
        "/consent",
        "/register",
        "/token",
        "/revoke",
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-protected-resource/mcp",
    ):
        messages, consumed, _ = await request(edge, "192.168.1.5", path=path)
        assert messages[0]["status"] == 404
        assert not consumed
