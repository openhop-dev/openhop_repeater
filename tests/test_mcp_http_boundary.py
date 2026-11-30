"""HTTP boundary tests keep unsafe bodies unread and proxy identity explicit."""

from types import SimpleNamespace
import pytest
from repeater.mcp.config import parse_settings, ConfigError
from repeater.mcp.http import HTTPEdge


def settings(**changes):
    cfg = {
        "mcp": {
            "enabled": True,
            "public_url": "https://public.example/mcp",
            "auth": {"mode": "oauth"},
            "trusted_proxy_cidrs": ["127.0.0.1/32"],
            **changes,
        },
        "http": {"enabled": False},
    }
    return parse_settings(cfg)


def test_health_route_is_reserved_not_a_broken_mcp_path():
    with pytest.raises(ConfigError):
        settings(path="/health", public_url="https://public.example/health")


async def request(
    edge, headers, peer="192.0.2.1", body=b"", *, method="POST", path="/token", scheme="http"
):
    messages = []
    consumed = []
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "scheme": scheme,
        "query_string": b"",
        "client": (peer, 1234),
        "headers": [(k.encode(), v.encode()) for k, v in headers],
    }

    async def receive():
        consumed.append(True)
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        messages.append(message)

    await edge(scope, receive, send)
    return messages, consumed


def edge_with(inner, **changes):
    app = SimpleNamespace(
        settings=settings(**changes), sdk_app=inner, daemon=SimpleNamespace(_stop_requested=False)
    )
    return HTTPEdge(app)


@pytest.mark.asyncio
async def test_plaintext_and_forged_untrusted_proxy_rejected_before_body():
    async def inner(*args):
        raise AssertionError("unsafe request admitted")

    edge = edge_with(inner)
    headers = [
        ("host", "public.example"),
        ("x-forwarded-proto", "https"),
        ("x-forwarded-host", "public.example"),
        ("x-forwarded-for", "1.1.1.1"),
    ]
    messages, consumed = await request(edge, headers)
    assert messages[0]["status"] == 403 and not consumed


@pytest.mark.asyncio
async def test_trusted_proxy_requires_correlated_single_values():
    async def inner(*args):
        raise AssertionError("ambiguous proxy admitted")

    edge = edge_with(inner)
    for headers in (
        [("host", "public.example"), ("x-forwarded-proto", "https")],
        [
            ("host", "public.example"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "other.example"),
            ("x-forwarded-for", "1.1.1.1"),
        ],
        [
            ("host", "public.example"),
            ("x-forwarded-proto", "https"),
            ("x-forwarded-host", "public.example"),
            ("x-forwarded-for", "1.1.1.1, 2.2.2.2"),
        ],
    ):
        messages, consumed = await request(edge, headers, peer="127.0.0.1")
        assert messages[0]["status"] == 403 and not consumed


@pytest.mark.asyncio
async def test_full_response_cap_and_error_cache_policy():
    async def inner(scope, receive, send):
        await receive()
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"x" * 2048})

    edge = edge_with(inner, limits={"max_response_bytes": 1024})
    headers = [
        ("host", "public.example"),
        ("x-forwarded-proto", "https"),
        ("x-forwarded-host", "public.example"),
        ("x-forwarded-for", "1.1.1.1"),
    ]
    messages, _ = await request(edge, headers, peer="127.0.0.1")
    assert messages[0]["status"] == 503
    assert len(messages[-1]["body"]) < 1024
    assert dict(messages[0]["headers"]).get(b"cache-control") == b"no-store"


@pytest.mark.asyncio
async def test_allowlisted_mcp_preflight_needs_no_bearer_body_or_dispatch():
    from starlette.responses import JSONResponse

    calls = []

    async def inner(*args):
        calls.append("dispatch")

    async def access_record(authorization):
        calls.append("auth")
        return None

    edge = edge_with(inner, allowed_origins=["https://browser.example"])
    edge.application.access_record = access_record
    edge.application.unauthorized = lambda: JSONResponse({}, status_code=401)
    messages, consumed = await request(
        edge,
        [
            ("host", "public.example"),
            ("origin", "https://browser.example"),
            ("access-control-request-method", "POST"),
            ("access-control-request-headers", "authorization, content-type, MCP-Protocol-Version"),
        ],
        method="OPTIONS",
        path="/mcp",
        scheme="https",
    )
    assert messages[0]["status"] == 204
    headers = dict(messages[0]["headers"])
    assert headers[b"access-control-allow-origin"] == b"https://browser.example"
    assert headers[b"access-control-allow-methods"] == b"POST"
    assert b"authorization" in headers[b"access-control-allow-headers"].lower()
    assert b"access-control-allow-credentials" not in headers
    assert not calls and not consumed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra,path",
    [
        ([("access-control-request-method", "DELETE")], "/mcp"),
        ([("access-control-request-method", "post")], "/mcp"),
        ([("access-control-request-headers", "X-API-Key")], "/mcp"),
        ([("access-control-request-headers", "authorization,,content-type")], "/mcp"),
        (
            [("access-control-request-method", "POST"), ("access-control-request-method", "POST")],
            "/mcp",
        ),
        ([], "/consent"),
        ([], "/authorize"),
    ],
)
async def test_preflight_never_accepts_unsupported_method_headers_or_browser_routes(extra, path):
    calls = []

    async def inner(*args):
        calls.append(True)

    # A rejected preflight must terminate before SDK dispatch or credential parsing.
    edge = edge_with(inner, allowed_origins=["https://browser.example"])
    supplied = {key for key, _ in extra}
    headers = [
        ("host", "public.example"),
        ("origin", "https://browser.example"),
        *(
            []
            if "access-control-request-method" in supplied
            else [("access-control-request-method", "POST")]
        ),
        *extra,
    ]
    messages, consumed = await request(edge, headers, method="OPTIONS", path=path, scheme="https")
    assert messages[0]["status"] in (400, 403, 405)
    assert not calls and not consumed
    assert b"access-control-allow-credentials" not in dict(messages[0]["headers"])


@pytest.mark.asyncio
async def test_allowlisted_origin_receives_cors_on_early_body_error():
    async def inner(*args):
        raise AssertionError("oversized body must not dispatch")

    edge = edge_with(inner, allowed_origins=["https://browser.example"])
    messages, consumed = await request(
        edge,
        [
            ("host", "public.example"),
            ("origin", "https://browser.example"),
            ("content-length", "99999999"),
        ],
        path="/mcp",
        scheme="https",
    )
    assert messages[0]["status"] == 413
    headers = dict(messages[0]["headers"])
    assert headers[b"access-control-allow-origin"] == b"https://browser.example"
    assert not consumed


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "preflight",
    [
        [("access-control-request-method", "POST")],
        [
            ("origin", "https://browser.example"),
            ("access-control-request-headers", "authorization"),
        ],
        [("origin", "https://browser.example"), ("access-control-request-method", "POST, DELETE")],
        [("origin", "https://attacker.invalid"), ("access-control-request-method", "POST")],
    ],
)
async def test_preflight_requires_one_allowed_origin_and_requested_method(preflight):
    called = []

    async def inner(*args):
        called.append(True)

    edge = edge_with(inner, allowed_origins=["https://browser.example"])
    messages, consumed = await request(
        edge,
        [("host", "public.example"), *preflight],
        method="OPTIONS",
        path="/mcp",
        scheme="https",
    )
    assert messages[0]["status"] == 403
    assert not called and not consumed
