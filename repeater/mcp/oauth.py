"""Public-client OAuth HTTP adapters over the private transactional store.

SDK 2.3's default DCR/revocation handlers implement a different client contract.
These adapters validate raw multi-values before any state transition, then use
SDK bearer/resource verification for the protected MCP transport.
"""

import hashlib
import hmac
import html
import json
import re
import secrets
from importlib.resources import files
from string import Template
from urllib.parse import parse_qsl, urlencode, urlsplit

from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from repeater.authentication import get_local_authentication
from .clients import CIMDFetcher, ClientError, _unique_object, redirect_matches, validate_metadata
from .store import StoreError
from .workers import WorkerError


class OAuthFailure(Exception):
    def __init__(self, code, status=400):
        self.code, self.status = code, status
        super().__init__(code)


def values(raw):
    try:
        if len(raw) > 65536:
            raise OAuthFailure("invalid_request")
        pairs = parse_qsl(
            raw.decode("utf-8"),
            keep_blank_values=True,
            max_num_fields=32,
            encoding="utf-8",
            errors="strict",
        )
        result = {}
        for key, value in pairs:
            if key in result or len(key) > 128 or len(value) > 4096:
                raise OAuthFailure("invalid_request")
            result[key] = value
        return result
    except (UnicodeError, ValueError):
        raise OAuthFailure("invalid_request") from None


def _csrf(cookie):
    return hmac.new(cookie.encode(), b"openhop-consent/v1", hashlib.sha256).hexdigest()


class OAuthHTTP:
    COOKIE = "oh_mcp_transaction"

    def __init__(self, application, cimd=None):
        self.application = application
        self.settings = application.settings
        self.authentication = get_local_authentication(application.daemon.config)
        self.cimd = cimd or CIMDFetcher()

    def routes(self):
        endpoints = [
            ("/.well-known/oauth-authorization-server", ["GET", "OPTIONS"]),
            ("/.well-known/oauth-protected-resource" + self.settings.path, ["GET", "OPTIONS"]),
            ("/.well-known/oauth-protected-resource", ["GET", "OPTIONS"]),
            ("/authorize", ["GET"]),
            ("/consent", ["GET", "POST"]),
            ("/token", ["POST", "OPTIONS"]),
            ("/revoke", ["POST", "OPTIONS"]),
            ("/health", ["GET"]),
        ]
        if self.settings.auth.allow_dynamic_registration:
            endpoints.append(("/register", ["POST", "OPTIONS"]))
        return [Route(path, self.handle, methods=methods) for path, methods in endpoints]

    async def db(self, operation):
        return await self.application.db(operation)

    async def handle(self, request):
        try:
            if request.method == "HEAD":
                return Response(status_code=405)
            path = request.url.path
            if request.method == "OPTIONS":
                return Response(status_code=204)
            if path == "/.well-known/oauth-authorization-server":
                return JSONResponse(self.metadata())
            if path.startswith("/.well-known/oauth-protected-resource"):
                return JSONResponse(
                    {
                        "resource": self.settings.public_url,
                        "authorization_servers": [self.settings.issuer],
                        "scopes_supported": ["openhop:read", "offline_access"],
                        "bearer_methods_supported": ["header"],
                        "resource_name": "openHop Repeater",
                    }
                )
            if path == "/health":
                return JSONResponse({"service": "mcp", "state": "running"})
            if path == "/register":
                return await self.register(request)
            if path == "/authorize":
                return await self.authorize(request)
            if path == "/consent":
                return await self.consent(request)
            if path == "/token":
                return await self.token(request)
            if path == "/revoke":
                return await self.revoke(request)
            return Response(status_code=404)
        except OAuthFailure as error:
            return JSONResponse({"error": error.code}, status_code=error.status)
        except ClientError as error:
            return JSONResponse(
                {"error": error.code},
                status_code=400 if error.code != "temporarily_unavailable" else 503,
            )
        except StoreError as error:
            status = 429 if error.code == "quota_exceeded" else 400
            if error.code in (
                "credential_unavailable",
                "state_invalid",
                "state_missing",
                "store_closed",
                "temporarily_unavailable",
            ):
                status = 503
            return JSONResponse(
                {"error": error.code if status == 400 else "temporarily_unavailable"},
                status_code=status,
            )
        except WorkerError:
            return JSONResponse({"error": "temporarily_unavailable"}, status_code=503)

    def metadata(self):
        origin = self.settings.issuer
        result = {
            "issuer": origin,
            "authorization_endpoint": origin + "/authorize",
            "token_endpoint": origin + "/token",
            "revocation_endpoint": origin + "/revoke",
            "scopes_supported": ["openhop:read", "offline_access"],
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "revocation_endpoint_auth_methods_supported": ["none"],
            "authorization_response_iss_parameter_supported": True,
            "client_id_metadata_document_supported": True,
        }
        if self.settings.auth.allow_dynamic_registration:
            result["registration_endpoint"] = origin + "/register"
        return result

    async def form(self, request):
        if (
            request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            != "application/x-www-form-urlencoded"
        ):
            raise OAuthFailure("invalid_request", 415)
        return values(await request.body())

    def resource(self, fields, *, required=True):
        if (required or "resource" in fields) and fields.get(
            "resource"
        ) != self.settings.public_url:
            raise OAuthFailure("invalid_target")
        if "issuer" in fields and fields["issuer"] != self.settings.issuer:
            raise OAuthFailure("invalid_request")

    @staticmethod
    def public_client(fields, request):
        if request.headers.get("authorization") or any(
            key in fields for key in ("client_secret", "client_assertion", "client_assertion_type")
        ):
            raise OAuthFailure("invalid_client")
        client_id = fields.get("client_id")
        if not isinstance(client_id, str) or not 1 <= len(client_id) <= 2048:
            raise OAuthFailure("invalid_client")
        return client_id

    async def register(self, request):
        if (
            request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            raise OAuthFailure("invalid_client_metadata", 415)
        try:
            document = json.loads(await request.body(), object_pairs_hook=_unique_object)
            metadata = validate_metadata(document)
        except (ValueError, TypeError, RecursionError):
            raise OAuthFailure("invalid_client_metadata") from None
        result = await self.db(lambda: self.application.store.register_client(metadata))
        return JSONResponse(result, status_code=201)

    async def client(self, client_id, *, metadata_fetch=False):
        if not isinstance(client_id, str) or not 1 <= len(client_id) <= 2048:
            raise OAuthFailure("invalid_client")
        if client_id.startswith("https://") and metadata_fetch:
            metadata = await self.cimd.get(client_id)
            existing = await self.db(lambda: self.application.store.get_client(client_id))
            if existing is None:
                return await self.db(
                    lambda: self.application.store.register_client(metadata, client_id)
                )
            # A fresh CIMD is authoritative for NEW transactions, never for an
            # already-bound code/grant. Updates are bounded, transactional records.
            await self.db(lambda: self.application.store.update_cimd(client_id, metadata))
            return dict(metadata, client_id=client_id)
        record = await self.db(lambda: self.application.store.get_client(client_id))
        if record is None or record.get("token_endpoint_auth_method") != "none":
            raise OAuthFailure("invalid_client")
        return record

    async def authorize(self, request):
        fields = values(request.scope.get("query_string", b""))
        self.resource(fields)  # No lookup/pending-state allocation before target validation.
        if not self.authentication.configured:
            raise OAuthFailure("temporarily_unavailable", 503)
        client_id = fields.get("client_id")
        record = await self.client(client_id, metadata_fetch=True)
        redirect = fields.get("redirect_uri")
        if not redirect or not any(
            redirect_matches(uri, redirect) for uri in record["redirect_uris"]
        ):
            raise OAuthFailure("invalid_request")
        # Only this verified client/callback boundary permits error redirects.
        try:
            return await self._begin_authorization(fields, record)
        except OAuthFailure as error:
            return self.authorization_response(redirect, fields.get("state"), error=error.code)
        except StoreError as error:
            code = (
                error.code
                if error.code
                in ("invalid_request", "invalid_scope", "invalid_target", "unauthorized_client")
                else "temporarily_unavailable"
            )
            return self.authorization_response(redirect, fields.get("state"), error=code)
        except WorkerError:
            return self.authorization_response(
                redirect, fields.get("state"), error="temporarily_unavailable"
            )

    def authorization_response(self, redirect, state, **params):
        params["iss"] = self.settings.issuer
        if state is not None:
            params["state"] = state
        return RedirectResponse(
            redirect + ("&" if "?" in redirect else "?") + urlencode(params), status_code=303
        )

    async def _begin_authorization(self, fields, record):
        if fields.get("response_type") != "code":
            raise OAuthFailure(
                "unsupported_response_type" if fields.get("response_type") else "invalid_request"
            )
        if fields.get("code_challenge_method") != "S256":
            raise OAuthFailure("invalid_request")
        challenge = fields.get("code_challenge", "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge):
            raise OAuthFailure("invalid_request")
        scope = fields.get("scope", "openhop:read")
        scopes = scope.split()
        if (
            "openhop:read" not in scopes
            or len(scope) > 256
            or set(scopes) - {"openhop:read", "offline_access"}
            or ("offline_access" in scopes and "refresh_token" not in record["grant_types"])
        ):
            raise OAuthFailure("invalid_scope")
        cookie = secrets.token_urlsafe(32)
        params = {
            "client_id": fields["client_id"],
            "redirect_uri": fields["redirect_uri"],
            "resource": self.settings.public_url,
            "scopes": list(dict.fromkeys(scopes)),
            "state": fields.get("state"),
            "challenge": challenge,
            "issuer": self.settings.issuer,
        }
        tx = await self.db(
            lambda: self.application.store.create_pending(params, cookie, _csrf(cookie))
        )
        response = RedirectResponse(
            self.settings.issuer + "/consent?" + urlencode({"tx": tx}), status_code=303
        )
        response.set_cookie(
            self.COOKIE,
            cookie,
            max_age=600,
            httponly=True,
            secure=not self.settings.allow_insecure_loopback,
            samesite="lax",
            path="/consent",
        )
        return response

    async def consent(self, request):
        fields = (
            values(request.scope.get("query_string", b""))
            if request.method == "GET"
            else await self.form(request)
        )
        tx, cookie = fields.get("tx", ""), request.cookies.get(self.COOKIE, "")
        if not tx or not cookie:
            raise OAuthFailure("invalid_request")
        pending = await self.db(lambda: self.application.store.get_pending(tx, cookie))
        if pending is None:
            raise OAuthFailure("invalid_grant")
        if request.method == "GET":
            client = await self.client(pending["client_id"])
            offline = "offline_access" in pending["scopes"]
            redirect = urlsplit(pending["redirect_uri"])
            text = (
                files("repeater.mcp").joinpath("templates/consent.html").read_text(encoding="utf-8")
            )
            content = Template(text).substitute(
                tx=html.escape(tx, quote=True),
                csrf=html.escape(_csrf(cookie), quote=True),
                client_name=html.escape(client.get("client_name", "Public client")),
                redirect_host=html.escape(redirect.netloc),
                loopback_warning=(
                    "Loopback callback: the client/browser must run on the callback host."
                    if redirect.scheme == "http"
                    else ""
                ),
                offline_control=(
                    '<label><input type="checkbox" name="scope_offline" value="1"> '
                    "Allow background access (rotating refresh token)</label>"
                    if offline
                    else ""
                ),
            )
            return HTMLResponse(content)
        if not hmac.compare_digest(fields.get("csrf", ""), _csrf(cookie)):
            raise OAuthFailure("invalid_request", 403)
        action = fields.get("action")
        if action not in ("approve", "deny"):
            raise OAuthFailure("invalid_request")
        if action == "approve":
            auth = self.authentication.authenticate(
                fields.get("username"),
                fields.get("password"),
                request.scope.get("mcp.peer", "unknown"),
            )
            if not auth.authenticated:
                response = JSONResponse(
                    {"error": "access_denied"}, status_code=429 if auth.retry_after else 401
                )
                if auth.retry_after:
                    response.headers["Retry-After"] = str(auth.retry_after)
                return response
        scopes = [
            scope
            for scope in pending["scopes"]
            if scope != "offline_access" or fields.get("scope_offline") == "1"
        ]
        result = await self.db(
            lambda: self.application.store.complete_pending(
                tx, cookie, fields["csrf"], action == "approve", scopes
            )
        )
        params = {"code": result["code"]} if action == "approve" else {"error": "access_denied"}
        response = self.authorization_response(
            result["redirect_uri"], result.get("state"), **params
        )
        response.delete_cookie(
            self.COOKIE,
            path="/consent",
            secure=not self.settings.allow_insecure_loopback,
            httponly=True,
            samesite="lax",
        )
        return response

    async def token(self, request):
        fields = await self.form(request)
        self.resource(fields)
        client_id = self.public_client(fields, request)
        await self.client(client_id)
        if fields.get("grant_type") == "authorization_code":
            result = await self.db(
                lambda: self.application.store.exchange_code(
                    fields.get("code", ""),
                    client_id,
                    fields.get("redirect_uri", ""),
                    self.settings.public_url,
                    fields.get("code_verifier", ""),
                )
            )
        elif fields.get("grant_type") == "refresh_token":
            scopes = fields["scope"].split() if "scope" in fields else None
            result = await self.db(
                lambda: self.application.store.refresh(
                    fields.get("refresh_token", ""), client_id, self.settings.public_url, scopes
                )
            )
        else:
            raise OAuthFailure("unsupported_grant_type")
        return JSONResponse(result)

    async def revoke(self, request):
        fields = await self.form(request)
        self.resource(fields, required=False)
        client_id = self.public_client(fields, request)
        await self.client(client_id)
        if not fields.get("token") or fields.get("token_type_hint") not in (
            None,
            "access_token",
            "refresh_token",
        ):
            raise OAuthFailure("invalid_request")
        await self.db(
            lambda: self.application.store.revoke(
                fields["token"], client_id, fields.get("token_type_hint")
            )
        )
        return Response(status_code=200)
