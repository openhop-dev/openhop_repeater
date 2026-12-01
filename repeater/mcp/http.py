"""Explicit origin/TLS/proxy policy and bounded stateless HTTP request ownership."""

import asyncio
import ipaddress
import time
from urllib.parse import urlsplit

from starlette.responses import JSONResponse, Response

from .config import lan_peer
from .models import HTTP_RPC_DEADLINE


class HTTPEdge:
    CORS_HEADERS = ("Authorization", "Content-Type", "MCP-Protocol-Version")

    def __init__(self, application):
        self.application = application
        self.inner = application.sdk_app
        self.settings = application.settings
        self.authority = urlsplit(self.settings.public_url).netloc
        self.networks = tuple(
            ipaddress.ip_network(cidr) for cidr in self.settings.trusted_proxy_cidrs
        )
        self.auth_active = 0
        self.rpc_active = 0

    def _headers(self, scope):
        raw = scope.get("headers", [])
        if sum(len(key) + len(value) for key, value in raw) > 16384 or len(raw) > 64:
            return None
        headers = {}
        for key, value in raw:
            name = key.decode("latin1").lower()
            if name in headers:
                # Security parameters and framing are never dictionary-coerced.
                if name in {
                    "host",
                    "origin",
                    "authorization",
                    "cookie",
                    "content-length",
                    "content-type",
                    "transfer-encoding",
                    "x-forwarded-for",
                    "x-forwarded-proto",
                    "x-forwarded-host",
                    "forwarded",
                    "access-control-request-method",
                    "access-control-request-headers",
                }:
                    return None
            headers[name] = value.decode("latin1")
        return headers

    def _peer(self, scope, headers):
        peer = scope.get("client") or ("unknown", 0)
        peer = peer[0]
        if self.settings.auth.mode == "token":
            return peer if lan_peer(peer, self.settings.additional_lan_cidrs) else None
        try:
            address = ipaddress.ip_address(peer)
            trusted = any(address in network for network in self.networks)
        except ValueError:
            trusted = False
        scheme = scope.get("scheme", "http")
        forwarded = {
            key: headers.get(key)
            for key in ("x-forwarded-for", "x-forwarded-proto", "x-forwarded-host")
        }
        if trusted and any(value is not None for value in forwarded.values()):
            if (
                headers.get("forwarded")
                or any(value is None or "," in value for value in forwarded.values())
                or forwarded["x-forwarded-proto"] != "https"
                or forwarded["x-forwarded-host"] != self.authority
            ):
                return None
            try:
                peer = str(ipaddress.ip_address(forwarded["x-forwarded-for"]))
            except ValueError:
                return None
            scheme = "https"
        if not self.settings.allow_insecure_loopback and scheme != "https":
            return None
        return peer

    def _cors_methods(self, path):
        if self.settings.auth.mode == "token":
            return ("POST",) if path == self.settings.path else ()
        if path in (self.settings.path, "/token", "/revoke") or (
            path == "/register" and self.settings.auth.allow_dynamic_registration
        ):
            return ("POST",)
        if path in (
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource" + self.settings.path,
            "/health",
        ):
            return ("GET",)
        return ()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        original_send = send
        cors_headers = []

        async def secure_send(message):
            if message["type"] == "http.response.start":
                response_headers = list(message.get("headers", []))
                if cors_headers:
                    # One policy covers early errors as well as SDK responses.
                    response_headers = [
                        (key, value)
                        for key, value in response_headers
                        if not key.lower().startswith(b"access-control-")
                    ]
                    response_headers.extend(cors_headers)
                if not any(key.lower() == b"cache-control" for key, _ in response_headers):
                    response_headers.append((b"cache-control", b"no-store"))
                if not any(key.lower() == b"x-content-type-options" for key, _ in response_headers):
                    response_headers.append((b"x-content-type-options", b"nosniff"))
                message = dict(message, headers=response_headers)
            await original_send(message)

        send = secure_send
        headers = self._headers(scope)
        if headers is None:
            return await JSONResponse({"error": "invalid_request"}, status_code=400)(
                scope, receive, send
            )
        if headers.get("host") != self.authority:
            return await JSONResponse({"error": "invalid_host"}, status_code=421)(
                scope, receive, send
            )
        peer = self._peer(scope, headers)
        if peer is None:
            # Deliberately before reading even the first credential/body byte.
            error = "lan_peer_required" if self.settings.auth.mode == "token" else "https_required"
            return await JSONResponse({"error": error}, status_code=403)(scope, receive, send)
        scope["mcp.peer"] = peer
        if self.settings.auth.mode == "token" and scope["path"] != self.settings.path:
            return await JSONResponse({"error": "not_found"}, status_code=404)(scope, receive, send)
        browser = scope["path"] == "/consent"
        origin = headers.get("origin")
        allowed = {self.settings.issuer, *self.settings.allowed_origins}
        if (origin is not None and origin not in allowed) or (
            browser and origin is not None and origin != self.settings.issuer
        ):
            return await JSONResponse({"error": "invalid_origin"}, status_code=403)(
                scope, receive, send
            )
        if browser and scope["method"] == "POST" and origin != self.settings.issuer:
            return await JSONResponse({"error": "invalid_origin"}, status_code=403)(
                scope, receive, send
            )
        methods = self._cors_methods(scope["path"])
        if origin and methods:
            cors_headers = [
                (b"access-control-allow-origin", origin.encode("ascii")),
                (b"vary", b"Origin"),
                (b"access-control-allow-methods", ", ".join(methods).encode("ascii")),
                (b"access-control-allow-headers", ", ".join(self.CORS_HEADERS).encode("ascii")),
                (b"access-control-expose-headers", b"WWW-Authenticate, MCP-Protocol-Version"),
            ]
        if self.application.daemon._stop_requested:
            return await JSONResponse({"error": "temporarily_unavailable"}, status_code=503)(
                scope, receive, send
            )
        if scope["method"] == "OPTIONS" and any(
            name in headers
            for name in ("access-control-request-method", "access-control-request-headers")
        ):
            requested = headers.get("access-control-request-headers")
            names = (
                [name.strip().lower() for name in requested.split(",")]
                if requested is not None
                else []
            )
            if (
                not origin
                or headers.get("access-control-request-method") not in methods
                or len(set(names)) != len(names)
                or any(name not in {value.lower() for value in self.CORS_HEADERS} for name in names)
            ):
                return await JSONResponse({"error": "invalid_preflight"}, status_code=403)(
                    scope, receive, send
                )
            # Browser preflights never carry bearer authority or dispatch tools.
            return await Response(status_code=204)(scope, receive, send)
        limits = self.settings.limits
        rpc = scope["path"] == self.settings.path
        field = "rpc_active" if rpc else "auth_active"
        cap = (
            limits.max_concurrent_calls + limits.max_pending_calls
            if rpc
            else limits.max_concurrent_auth_requests
        )
        if getattr(self, field) >= cap:
            return await JSONResponse({"error": "temporarily_unavailable"}, status_code=503)(
                scope, receive, send
            )
        setattr(self, field, getattr(self, field) + 1)
        timeout = limits.request_timeout_seconds if rpc else limits.oauth_request_timeout_seconds
        deadline_token = HTTP_RPC_DEADLINE.set(time.monotonic() + timeout if rpc else None)
        try:
            await asyncio.wait_for(self._request(scope, receive, send, headers, rpc), timeout)
        except asyncio.TimeoutError:
            await JSONResponse({"error": "request_timeout"}, status_code=503)(scope, receive, send)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Neither arguments, credentials nor underlying exception text enters
            # logs/HTTP. The optional service remains available for later reads.
            await JSONResponse({"error": "temporarily_unavailable"}, status_code=503)(
                scope, receive, send
            )
        finally:
            HTTP_RPC_DEADLINE.reset(deadline_token)
            setattr(self, field, getattr(self, field) - 1)

    async def _request(self, scope, receive, send, headers, rpc):
        if rpc and scope["method"] != "POST":
            record = await self.application.access_record(headers.get("authorization", ""))
            if record is None:
                response = self.application.unauthorized()
            else:
                response = Response(status_code=405, headers={"Allow": "POST"})
            return await response(scope, receive, send)
        try:
            length = int(headers.get("content-length", "0"))
        except ValueError:
            return await JSONResponse({"error": "invalid_request"}, status_code=400)(
                scope, receive, send
            )
        if length < 0 or "transfer-encoding" in headers and "content-length" in headers:
            return await JSONResponse({"error": "invalid_request"}, status_code=400)(
                scope, receive, send
            )
        if (
            length > self.settings.limits.max_request_bytes
            or len(scope.get("query_string", b"")) > self.settings.limits.max_request_bytes
        ):
            return await JSONResponse({"error": "request_too_large"}, status_code=413)(
                scope, receive, send
            )
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.settings.limits.max_request_bytes:
                return await JSONResponse({"error": "request_too_large"}, status_code=413)(
                    scope, receive, send
                )
            body.extend(chunk)
            if not message.get("more_body", False):
                break
        consumed = False

        async def owned_receive():
            nonlocal consumed
            if not consumed:
                consumed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        output, start, too_large = bytearray(), None, False

        async def owned_send(message):
            nonlocal start, too_large
            if message["type"] == "http.response.start":
                start = message
            elif message["type"] == "http.response.body":
                chunk = message.get("body", b"")
                if len(output) + len(chunk) > self.settings.limits.max_response_bytes:
                    too_large = True
                if not too_large:
                    output.extend(chunk)

        await self.inner(scope, owned_receive, owned_send)
        if too_large:
            return await JSONResponse({"error": "response_too_large"}, status_code=503)(
                scope, receive, send
            )
        if start is None:
            return
        secure = [
            (b"cache-control", b"no-store"),
            (b"pragma", b"no-cache"),
            (b"x-content-type-options", b"nosniff"),
            (b"referrer-policy", b"no-referrer"),
            (
                b"content-security-policy",
                b"default-src 'none'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
            ),
            (b"x-frame-options", b"DENY"),
        ]
        blocked = {key for key, _ in secure}
        start["headers"] = [
            (key, value) for key, value in start.get("headers", []) if key.lower() not in blocked
        ]
        if start["status"] == 401 and rpc:
            start["headers"] = [
                (key, value)
                for key, value in start["headers"]
                if key.lower() != b"www-authenticate"
            ]
            start["headers"].append(
                (b"www-authenticate", self.application.challenge.encode("ascii"))
            )
        start["headers"].extend(secure)
        await send(start)
        await send({"type": "http.response.body", "body": bytes(output), "more_body": False})
