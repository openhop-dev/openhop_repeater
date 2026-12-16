"""
Authentication endpoints for login and token management
"""

import copy
import logging

import cherrypy

from repeater.authentication import (
    LocalAuthentication,
    _LoginThrottle as _LoginThrottle,  # Public compatibility re-export.
    admin_credential_state,
    get_local_authentication,
)
from repeater.config_manager import ConfigManager, _CONFIG_WRITE_LOCK
from repeater.passwords import password_matches, validate_password

from .auth.middleware import require_auth

logger = logging.getLogger(__name__)


class AuthAPIEndpoints:
    """Nested endpoint for /api/auth/* RESTful routes"""

    def __init__(self):
        # Create tokens nested endpoint for /api/auth/tokens
        self.tokens = TokensAPIEndpoint()


class TokensAPIEndpoint:
    """RESTful token management endpoints for /api/auth/tokens"""

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def index(self):
        # Handle CORS preflight
        if cherrypy.request.method == "OPTIONS":
            return {}

        # Get token manager from cherrypy config
        token_manager = cherrypy.config.get("token_manager")
        if not token_manager:
            cherrypy.response.status = 500
            return {"success": False, "error": "Token manager not available"}

        if cherrypy.request.method == "GET":
            try:
                tokens = token_manager.list_tokens()
                return {"success": True, "tokens": tokens}
            except Exception as e:
                logger.error(f"Token list error: {e}")
                cherrypy.response.status = 500
                return {"success": False, "error": "Failed to list tokens"}

        elif cherrypy.request.method == "POST":
            try:
                import json

                body = cherrypy.request.body.read().decode("utf-8")
                data = json.loads(body) if body else {}
                name = data.get("name", "").strip()

                if not name:
                    cherrypy.response.status = 400
                    return {"success": False, "error": "Token name is required"}

                # Create the token
                token_id, plaintext_token = token_manager.create_token(name)

                logger.info(
                    f"Generated API token '{name}' (ID: {token_id}) by user {cherrypy.request.user['username']}"
                )

                return {
                    "success": True,
                    "token": plaintext_token,
                    "token_id": token_id,
                    "name": name,
                    "warning": "Save this token securely - it will not be shown again",
                }

            except Exception as e:
                logger.error(f"Token generation error: {e}")
                cherrypy.response.status = 500
                return {"success": False, "error": "Failed to generate token"}
        else:
            raise cherrypy.HTTPError(405, "Method not allowed")

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def default(self, token_id=None):
        # Handle CORS preflight
        if cherrypy.request.method == "OPTIONS":
            return {}

        # Get token manager from cherrypy config
        token_manager = cherrypy.config.get("token_manager")
        if not token_manager:
            cherrypy.response.status = 500
            return {"success": False, "error": "Token manager not available"}

        if cherrypy.request.method == "DELETE":
            try:
                if not token_id:
                    cherrypy.response.status = 400
                    return {"success": False, "error": "Token ID is required"}

                # Convert to int
                try:
                    token_id_int = int(token_id)
                except ValueError:
                    cherrypy.response.status = 400
                    return {"success": False, "error": "Invalid token ID"}

                # Revoke the token
                success = token_manager.revoke_token(token_id_int)

                if success:
                    logger.info(
                        f"Revoked API token ID {token_id_int} by user {cherrypy.request.user['username']}"
                    )
                    return {"success": True, "message": "Token revoked successfully"}
                else:
                    cherrypy.response.status = 404
                    return {"success": False, "error": "Token not found"}

            except Exception as e:
                logger.error(f"Token revocation error: {e}")
                cherrypy.response.status = 500
                return {"success": False, "error": "Failed to revoke token"}
        else:
            raise cherrypy.HTTPError(405, "Method not allowed")


class AuthEndpoints:
    def __init__(
        self,
        config,
        jwt_handler,
        token_manager,
        config_manager=None,
        login_throttle=None,
    ):
        self.config = config
        self.jwt_handler = jwt_handler
        self.token_manager = token_manager
        self.config_manager = config_manager
        self.local_authentication = (
            LocalAuthentication(config, login_throttle)
            if login_throttle is not None
            else get_local_authentication(config)
        )
        self._login_throttle = self.local_authentication.throttle

    def _credential_state(self):
        with _CONFIG_WRITE_LOCK:
            return admin_credential_state(self.config)

    def _create_current_jwt(self, handler, username, client_id, credential):
        # Verification may overlap a committed rotation. Recheck and issue under
        # the writer's lock so old authority cannot acquire the replacement epoch.
        with _CONFIG_WRITE_LOCK:
            if admin_credential_state(self.config) != credential:
                return None
            return handler.create_jwt(username, client_id)

    @staticmethod
    def _get_request_ip() -> str:
        """Use the socket peer; untrusted forwarded headers cannot reset backoff."""
        remote = getattr(cherrypy.request, "remote", None)
        if remote and getattr(remote, "ip", None):
            return str(remote.ip)

        return "unknown"

    @cherrypy.expose
    def login(self, **kwargs):

        cherrypy.response.headers["Content-Type"] = "application/json"

        # Handle CORS preflight
        if cherrypy.request.method == "OPTIONS":
            cherrypy.response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
            cherrypy.response.headers["Access-Control-Allow-Headers"] = (
                "Content-Type, Authorization, X-API-Key"
            )
            return b""

        if cherrypy.request.method != "POST":
            raise cherrypy.HTTPError(405, "Method not allowed")

        try:
            # Parse JSON body manually since we can't use json_in decorator with OPTIONS
            import json

            body = cherrypy.request.body.read().decode("utf-8")
            data = json.loads(body) if body else {}
            if not isinstance(data, dict):
                data = {}

            username = data.get("username", "")
            password = data.get("password", "")
            client_id = data.get("client_id", "")
            username = username.strip() if type(username) is str else ""
            password = password if type(password) is str else ""
            client_id = client_id.strip() if type(client_id) is str else ""
            client_ip = self._get_request_ip()

            if not username or not password or not client_id:
                return json.dumps(
                    {
                        "success": False,
                        "error": "Missing required fields: username, password, client_id",
                    }
                ).encode("utf-8")

            with _CONFIG_WRITE_LOCK:
                credential = self._credential_state()
                result = self.local_authentication.authenticate(username, password, client_ip)
            retry_after = result.retry_after
            if retry_after > 0:
                cherrypy.response.status = 429
                cherrypy.response.headers["Retry-After"] = str(retry_after)
                logger.warning(
                    "Login throttled for user '%s' from %s (retry_after=%ss)",
                    username,
                    client_ip,
                    retry_after,
                )
                return json.dumps(
                    {
                        "success": False,
                        "error": "Too many login attempts. Please wait and try again.",
                        "retry_after": retry_after,
                    }
                ).encode("utf-8")

            # The shared service owns credential verification and throttling.
            if not result.configured:
                logger.warning("Login attempt rejected - password not configured")
                return json.dumps(
                    {
                        "success": False,
                        "error": "System not configured. Please complete setup wizard.",
                    }
                ).encode("utf-8")

            if result.authenticated:
                # Only the web adapter creates JWTs; these are not MCP tokens.
                token = self._create_current_jwt(self.jwt_handler, username, client_id, credential)
                if token is None:
                    cherrypy.response.status = 401
                    return json.dumps(
                        {"success": False, "error": "Admin credentials changed. Log in again."}
                    ).encode("utf-8")

                logger.info(
                    "Successful login for user '%s' from client '%s...' ip=%s",
                    username,
                    client_id[:8],
                    client_ip,
                )

                return json.dumps(
                    {
                        "success": True,
                        "token": token,
                        "expires_in": self.jwt_handler.expiry_minutes * 60,
                        "username": username,
                    }
                ).encode("utf-8")
            else:
                cherrypy.response.status = 401
                logger.warning("Failed login attempt for user '%s' from %s", username, client_ip)

                # Don't reveal which part was wrong
                return json.dumps(
                    {"success": False, "error": "Invalid username or password"}
                ).encode("utf-8")

        except Exception as e:
            logger.error(f"Login error: {e}")
            return json.dumps({"success": False, "error": "Internal server error"}).encode("utf-8")

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def verify(self):
        if cherrypy.request.method != "GET":
            raise cherrypy.HTTPError(405, "Method not allowed")

        return {"success": True, "authenticated": True, "user": cherrypy.request.user}

    @cherrypy.expose
    def refresh(self, **kwargs):

        cherrypy.response.headers["Content-Type"] = "application/json"

        # Handle CORS preflight
        if cherrypy.request.method == "OPTIONS":
            cherrypy.response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
            cherrypy.response.headers["Access-Control-Allow-Headers"] = (
                "Content-Type, Authorization, X-API-Key"
            )
            return b""

        if cherrypy.request.method != "POST":
            raise cherrypy.HTTPError(405, "Method not allowed")

        try:
            import json

            # Manual authentication check (can't use @require_auth since we need to handle OPTIONS).
            # Only an existing Web session may be extended. An API key must never
            # mint a JWT: /api/mcp/* treats a header JWT as the password-holding owner.
            auth_header = cherrypy.request.headers.get("Authorization", "")
            jwt_handler = cherrypy.config.get("jwt_handler")
            with _CONFIG_WRITE_LOCK:
                credential = self._credential_state()
                payload = None
                if jwt_handler and auth_header.startswith("Bearer "):
                    payload = jwt_handler.verify_jwt(auth_header[7:])

            if not payload:
                cherrypy.response.status = 401
                return json.dumps(
                    {"success": False, "error": "Unauthorized - Valid session token required"}
                ).encode("utf-8")

            user_info = {"username": payload["sub"], "client_id": payload.get("client_id")}

            # Parse request body
            body = cherrypy.request.body.read().decode("utf-8")
            data = json.loads(body) if body else {}

            client_id = data.get("client_id", user_info.get("client_id", "")).strip()

            if not client_id:
                return json.dumps({"success": False, "error": "Client ID is required"}).encode(
                    "utf-8"
                )

            # Create new JWT token (refreshes expiry time)
            new_token = self._create_current_jwt(
                self.jwt_handler, user_info["username"], client_id, credential
            )
            if new_token is None:
                cherrypy.response.status = 401
                return json.dumps(
                    {"success": False, "error": "Admin credentials changed. Log in again."}
                ).encode("utf-8")

            logger.info(
                f"Token refreshed for user '{user_info['username']}' from client '{client_id[:8]}...'"
            )

            return json.dumps(
                {
                    "success": True,
                    "token": new_token,
                    "expires_in": self.jwt_handler.expiry_minutes * 60,
                    "username": user_info["username"],
                }
            ).encode("utf-8")

        except Exception as e:
            logger.error(f"Token refresh error: {e}")
            return json.dumps({"success": False, "error": "Failed to refresh token"}).encode(
                "utf-8"
            )

    @cherrypy.expose
    def change_password(self):

        import json

        cherrypy.response.headers["Content-Type"] = "application/json"

        # Handle CORS preflight
        if cherrypy.request.method == "OPTIONS":
            cherrypy.response.headers["Access-Control-Allow-Methods"] = "POST, OPTIONS"
            cherrypy.response.headers["Access-Control-Allow-Headers"] = (
                "Content-Type, Authorization, X-API-Key"
            )
            return b""

        if cherrypy.request.method != "POST":
            raise cherrypy.HTTPError(405, "Method not allowed")

        # Require authentication for POST
        # Get auth handlers from global cherrypy config
        jwt_handler = cherrypy.config.get("jwt_handler")
        token_manager = cherrypy.config.get("token_manager")

        if not jwt_handler or not token_manager:
            logger.error("Auth handlers not configured")
            raise cherrypy.HTTPError(500, "Authentication not configured")

        # Try JWT authentication first
        auth_header = cherrypy.request.headers.get("Authorization", "")
        user = None

        if auth_header.startswith("Bearer "):
            token = auth_header[7:]  # Remove 'Bearer ' prefix
            payload = jwt_handler.verify_jwt(token)

            if payload:
                user = {
                    "username": payload["sub"],
                    "client_id": payload["client_id"],
                    "auth_type": "jwt",
                }

        # Try API token authentication if JWT failed
        if not user:
            api_key = cherrypy.request.headers.get("X-API-Key", "")
            if api_key:
                token_info = token_manager.verify_token(api_key)

                if token_info:
                    user = {
                        "username": "api_token",
                        "token_name": token_info["name"],
                        "token_id": token_info["id"],
                        "auth_type": "api_token",
                    }

        if not user:
            cherrypy.response.status = 401
            return json.dumps(
                {"success": False, "error": "Unauthorized - Valid JWT or API token required"}
            ).encode("utf-8")

        try:
            # Parse JSON body manually
            body = cherrypy.request.body.read().decode("utf-8")
            data = json.loads(body) if body else {}

            current_password = data.get("current_password", "")
            new_password = data.get("new_password", "")

            if not current_password or not new_password:
                cherrypy.response.status = 400
                return json.dumps(
                    {
                        "success": False,
                        "error": "Both current_password and new_password are required",
                    }
                ).encode("utf-8")

            # Validate new password strength
            try:
                validate_password(new_password)
            except ValueError:
                from repeater.credential_store import PasswordStorageError
                from repeater.password_diagnostics import set_storage_error

                set_storage_error(
                    self.config,
                    PasswordStorageError("invalid_password", "repeater.security.admin_password"),
                )
                cherrypy.response.status = 400
                return json.dumps(
                    {
                        "success": False,
                        "error": "Password must fit within 15 UTF-8 bytes and contain no NUL; previous settings remain active",
                    }
                ).encode("utf-8")
            if len(new_password) < 8:
                cherrypy.response.status = 400
                return json.dumps(
                    {"success": False, "error": "New password must be at least 8 characters long"}
                ).encode("utf-8")

            # Verify current password against one committed credential state.
            credential = self._credential_state()
            repeater_config = self.config.get("repeater", {})
            security_config = repeater_config.get("security", {})
            config_password = security_config.get("admin_password", "")

            if not config_password:
                cherrypy.response.status = 500
                return json.dumps({"success": False, "error": "System configuration error"}).encode(
                    "utf-8"
                )

            if not password_matches(current_password, config_password):
                cherrypy.response.status = 401
                return json.dumps(
                    {"success": False, "error": "Current password is incorrect"}
                ).encode("utf-8")

            if not self.config_manager:
                cherrypy.response.status = 500
                return json.dumps(
                    {"success": False, "error": "Config manager not available"}
                ).encode("utf-8")

            with _CONFIG_WRITE_LOCK:
                if admin_credential_state(self.config) != credential:
                    cherrypy.response.status = 401
                    return json.dumps(
                        {"success": False, "error": "Admin credentials changed. Log in again."}
                    ).encode("utf-8")
                # Look the section up again under the lock: a CLI password save
                # since the check above may have replaced it, and copying the
                # stale dict would write its old guest/ro passwords back.
                security_config = (self.config.get("repeater") or {}).get("security") or {}
                if isinstance(self.config_manager, ConfigManager):
                    security = copy.deepcopy(security_config)
                    security["admin_password"] = new_password
                    result = self.config_manager.update_and_save(
                        {"repeater": {"security": security}},
                        live_update=True,
                        live_update_sections=["repeater"],
                    )
                    saved = result.get("saved") is True
                else:
                    saved = False
                    security_config["admin_password"] = new_password
                    try:
                        saved = self.config_manager.save_to_file()
                    finally:
                        if not saved:
                            security_config["admin_password"] = config_password
            if not saved:
                cherrypy.response.status = 500
                return json.dumps(
                    {"success": False, "error": "Failed to save password to config file"}
                ).encode("utf-8")
            logger.info(f"Admin password changed successfully by user {user['username']}")
            return json.dumps(
                {
                    "success": True,
                    "message": "Password changed successfully. Please log in again with your new password.",
                }
            ).encode("utf-8")

        except Exception as e:
            logger.error(f"Password change error: {e}")
            cherrypy.response.status = 500
            return json.dumps({"success": False, "error": "Failed to change password"}).encode(
                "utf-8"
            )
