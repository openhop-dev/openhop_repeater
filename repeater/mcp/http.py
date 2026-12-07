"""Explicit direct LAN/origin policy and bounded stateless HTTP request ownership."""

import asyncio
import time
from urllib.parse import urlsplit

from starlette.responses import JSONResponse, Response

from .config import lan_peer
from .models import HTTP_RPC_DEADLINE
from .traffic import REQUEST_ACTIVITY, RequestActivity, outcome


class HTTPEdge:
    # Mcp-Method and Mcp-Name are sent by the pinned SDK's browser-capable client.
    CORS_HEADERS = (
        "Authorization",
        "Content-Type",
        "MCP-Protocol-Version",
        "Mcp-Method",
        "Mcp-Name",
    )

    def __init__(self, application):
        self.application = application
        self.inner = application.sdk_app
        self.settings = application.settings
        self.authority = urlsplit(self.settings.endpoint).netloc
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
        return peer if lan_peer(peer, self.settings.additional_lan_cidrs) else None

    def _cors_methods(self, path):
        return ("POST",) if path == self.settings.path else ()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not hasattr(self.application, "start_request_activity"):
            return await self._handle(scope, receive, send)
        request = RequestActivity.for_method(scope.get("method"))
        current = REQUEST_ACTIVITY.set(request)
        end = time.monotonic() + self.settings.limits.request_timeout_seconds
        deadline = HTTP_RPC_DEADLINE.set(end)
        started = False

        async def observed_send(message):
            nonlocal started
            if message["type"] == "http.response.start" and not started:
                recorded = await self.application.complete_request_activity(
                    request, message["status"]
                )
                self.application.report_request_activity(request)
                message = dict(
                    message,
                    headers=[
                        *message.get("headers", []),
                        (b"x-openhop-mcp-activity-recorded", b"true" if recorded else b"false"),
                        (
                            b"x-openhop-mcp-activity-state",
                            self.application.request_activity_state(request).encode("ascii"),
                        ),
                    ],
                )
                started = True
            await send(message)

        try:
            await self.application.start_request_activity(request)
            await self._handle(scope, receive, observed_send)
        finally:
            request.closed = True
            try:
                if not request.finalized:
                    await self.application.complete_request_activity(request, None)
                self.application.report_request_activity(request)
            finally:
                HTTP_RPC_DEADLINE.reset(deadline)
                REQUEST_ACTIVITY.reset(current)

    async def _handle(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        original_send = send
        cors_headers = []
        response_started = False

        async def secure_send(message):
            nonlocal response_started
            starting = message["type"] == "http.response.start"
            if starting:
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
            if starting:
                # Only after the owner accepted it: an interrupted start was not sent.
                response_started = True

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
            error = "lan_peer_required"
            request = REQUEST_ACTIVITY.get()
            if request is not None:
                request.result = outcome("rejected", error)
            return await JSONResponse({"error": error}, status_code=403)(scope, receive, send)
        scope["mcp.peer"] = peer
        if scope["path"] != self.settings.path:
            return await JSONResponse({"error": "not_found"}, status_code=404)(scope, receive, send)
        origin = headers.get("origin")
        allowed = {self.settings.origin, *self.settings.allowed_origins}
        if origin is not None and origin not in allowed:
            request = REQUEST_ACTIVITY.get()
            if request is not None:
                request.result = outcome("rejected", "invalid_origin")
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
                (
                    b"access-control-expose-headers",
                    b"WWW-Authenticate, MCP-Protocol-Version, X-OpenHop-MCP-Activity-Recorded, X-OpenHop-MCP-Activity-State",
                ),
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
        if self.rpc_active >= limits.max_concurrent_calls + limits.max_pending_calls:
            return await JSONResponse({"error": "temporarily_unavailable"}, status_code=503)(
                scope, receive, send
            )
        self.rpc_active += 1
        timeout = limits.request_timeout_seconds
        end = min(HTTP_RPC_DEADLINE.get() or float("inf"), time.monotonic() + timeout)
        deadline_token = HTTP_RPC_DEADLINE.set(end)
        try:
            await asyncio.wait_for(
                self._request(scope, receive, send, headers), max(0, end - time.monotonic())
            )
        except asyncio.TimeoutError:
            # A response which already started cannot be replaced by a second one.
            if not response_started:
                request = REQUEST_ACTIVITY.get()
                if request is not None and not request.finalized:
                    request.result = request.timeout_outcome()
                await JSONResponse({"error": "request_timeout"}, status_code=503)(
                    scope, receive, send
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            # Neither arguments, credentials nor underlying exception text enters
            # logs/HTTP. The optional service remains available for later reads.
            # This is also where an unreachable token decision ends: a retryable
            # 503, never the SDK's 401 invalid_token for a credential nobody judged.
            if not response_started:
                await JSONResponse({"error": "temporarily_unavailable"}, status_code=503)(
                    scope, receive, send
                )
        finally:
            HTTP_RPC_DEADLINE.reset(deadline_token)
            self.rpc_active -= 1

    async def _request(self, scope, receive, send, headers):
        if scope["method"] != "POST":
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
        if hasattr(self.application, "classify_request_activity"):
            await self.application.classify_request_activity(bytes(body))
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
        if hasattr(self.application, "classify_request_activity"):
            await self.application.classify_request_activity(bytes(output), response=True)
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
        if start["status"] == 401:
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
