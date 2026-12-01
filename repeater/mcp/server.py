"""Official MCP SDK resource-server integration (OAuth routes are assembled here)."""

from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import ValidationError
from starlette.responses import JSONResponse
from urllib.parse import urlsplit

from .http import HTTPEdge
from .controls import WRITE_TOOLS

from .store import StoreError
from .tools import register_tools
from .workers import WorkerError


class MonitoringMCPServer(MCPServer):
    """Keep SDK argument/error diagnostics out of responses and SDK info logs."""

    token_mode: bool = False

    async def list_tools(self):
        # MCPServer's actual on_list_tools hook delegates here in SDK 2.3.0.
        token = get_access_token()
        can_write = self.token_mode and token is not None and "openhop:write" in token.scopes
        return [
            tool for tool in await super().list_tools() if can_write or tool.name not in WRITE_TOOLS
        ]

    async def call_tool(self, name, arguments, context=None):
        token = get_access_token()
        if name in WRITE_TOOLS and (
            not self.token_mode or token is None or "openhop:write" not in token.scopes
        ):
            raise ToolError("forbidden")
        try:
            # The SDK otherwise ignores extra top-level kwargs. Never silently
            # accept a misspelled or credential-shaped mutation field.
            tool = next((tool for tool in await super().list_tools() if tool.name == name), None)
            if tool is not None and (
                type(arguments) is not dict
                or set(arguments) - set(tool.input_schema.get("properties", {}))
            ):
                raise ToolError("invalid_arguments")
            return await super().call_tool(name, arguments, context)
        except Exception as error:
            code = "unavailable"
            current = error
            for _ in range(6):
                if isinstance(current, ValidationError):
                    code = "invalid_arguments"
                    break
                if (
                    isinstance(current, ToolError)
                    and len(current.args) == 1
                    and isinstance(current.args[0], str)
                    and current.args[0]
                    in {
                        "invalid_arguments",
                        "forbidden",
                        "overloaded",
                        "timeout",
                        "cancelled",
                        "unavailable",
                        "response_too_large",
                    }
                ):
                    code = current.args[0]
                    break
                current = current.__cause__
                if current is None:
                    break
            raise ToolError(code) from None


class MCPApplication:
    def __init__(self, daemon, settings, store, auth_lane, runtime, cimd=None):
        self.daemon, self.settings, self.store = daemon, settings, store
        self.auth_lane, self.runtime = auth_lane, runtime
        self.token_mode = settings.auth.mode == "token"
        self.challenge = (
            'Bearer resource_metadata="'
            + settings.issuer
            + "/.well-known/oauth-protected-resource"
            + settings.path
            + '", scope="openhop:read offline_access"'
        )
        if self.token_mode:
            self.challenge = 'Bearer realm="openHop MCP", scope="openhop:read"'
        application = self

        class Verifier:
            async def verify_token(self, token):
                try:
                    record = await application.db(lambda: application.verify_access(token))
                except (StoreError, WorkerError):
                    return None
                return (
                    AccessToken(
                        token=token,
                        client_id=record["client_id"],
                        scopes=record["scopes"],
                        resource=record["resource"],
                        expires_at=int(record["expires_at"]),
                    )
                    if record
                    else None
                )

        self.sdk = MonitoringMCPServer(
            "openHop Repeater",
            token_verifier=Verifier(),
            auth=AuthSettings(
                issuer_url=settings.issuer,
                resource_server_url=None if self.token_mode else settings.public_url,
                validate_token_resource=not self.token_mode,
                required_scopes=["openhop:read"],
            ),
        )
        self.sdk_app = self.sdk.streamable_http_app(
            streamable_http_path=settings.path,
            json_response=True,
            stateless_http=True,
            max_request_body_size=settings.limits.max_request_bytes,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=[urlsplit(settings.public_url).netloc],
                allowed_origins=[settings.issuer, *settings.allowed_origins],
            ),
        )
        self.sdk.token_mode = self.token_mode
        register_tools(self)
        self.oauth = None
        if not self.token_mode:
            from .oauth import OAuthHTTP

            self.oauth = OAuthHTTP(self, cimd)
            self.sdk_app.router.routes[:0] = self.oauth.routes()
        self.app = HTTPEdge(self)

    def verify_access(self, token):
        if self.token_mode:
            desired = self.daemon.config.get("mcp")
            if not isinstance(desired, dict) or desired.get("enabled") is not True:
                return None
            permissions = desired.get("permissions", {})
            if not isinstance(permissions, dict) or permissions.get("monitoring", True) is not True:
                return None
            if not self.settings.permissions.monitoring:
                return None
            return self.store.verify(token, self.settings.public_url)
        return self.store.verify_access(token, self.settings.public_url)

    async def db(self, operation):
        # Preserve a safe OAuth reason across the generic worker's sanitization,
        # without moving SQLite/fsync/epoch work back onto the daemon event loop.
        def invoke(cancel, deadline):
            try:
                with self.store.bounded(cancel, deadline):
                    return True, operation()
            except StoreError as error:
                return False, error.code

        ok, result = await self.auth_lane.run(invoke)
        if not ok:
            raise StoreError(result)
        return result

    def unauthorized(self):
        return JSONResponse(
            {"error": "invalid_token"},
            status_code=401,
            headers={"WWW-Authenticate": self.challenge},
        )

    async def access_record(self, authorization):
        if not authorization.startswith("Bearer ") or len(authorization) > 4096:
            return None
        token = authorization[7:]
        if not token or any(char.isspace() for char in token):
            return None
        try:
            record = await self.db(lambda: self.verify_access(token))
            return record if record and "openhop:read" in record["scopes"] else None
        except (StoreError, WorkerError):
            return None
