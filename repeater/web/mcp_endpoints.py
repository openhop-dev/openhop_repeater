"""Owner-only MCP configuration and credential management in the existing Web API.

This module remains importable without the optional MCP SDK. Agent credentials
are runtime state, never fields in the authoritative YAML configuration.
"""

import copy
import json
import unicodedata
from dataclasses import asdict

import cherrypy

from repeater.config import resolve_storage_dir
from repeater.mcp.config import ConfigError, MCPSettings, _url, parse_settings


def _error_page(status, message, traceback, version):
    """Keep pre-handler authentication/parser failures in the safe API envelope."""
    code = int(status.split()[0])
    cherrypy.response.headers["Content-Type"] = "application/json"
    cherrypy.response.headers["Cache-Control"] = "no-store"
    reason = "unauthorized" if code == 401 else "request_failed"
    return json.dumps(
        {
            "success": False,
            "error": "Authentication required."
            if code == 401
            else "MCP management request failed.",
            "error_code": reason,
        }
    )


class MCPAdminAPI:
    """Mounted only at /api/mcp; authority comes from a header Web JWT."""

    _cp_config = {
        "error_page.default": _error_page,
        "tools.require_auth.on": True,
        "tools.response_headers.on": True,
        "tools.response_headers.headers": [
            ("Cache-Control", "no-store"),
            ("Pragma", "no-cache"),
            ("X-Content-Type-Options", "nosniff"),
        ],
    }

    def __init__(self, config, config_manager, daemon=None, config_path=None):
        self.config = config
        self.config_manager = config_manager
        self.daemon = daemon
        self.config_path = config_path

    @staticmethod
    def _error(code, message, status=400):
        cherrypy.response.status = status
        return {"success": False, "error": message, "error_code": code}

    @staticmethod
    def _owner():
        user = getattr(cherrypy.request, "user", None)
        return (
            isinstance(user, dict)
            and user.get("auth_type") == "jwt"
            and cherrypy.request.headers.get("Authorization", "").startswith("Bearer ")
            and "token" not in cherrypy.request.params
        )

    @classmethod
    def _safe_overlay(cls, defaults, source):
        """Copy only schema-declared nonsecret fields, not arbitrary imported keys."""
        if not isinstance(source, dict):
            source = {}
        result = {}
        for key, default in defaults.items():
            value = source.get(key, default)
            if isinstance(default, dict):
                result[key] = cls._safe_overlay(default, value)
            elif isinstance(default, (list, tuple)):
                result[key] = (
                    list(value)
                    if isinstance(value, (list, tuple))
                    and len(value) <= 64
                    and all(type(item) is str and len(item) <= 2048 for item in value)
                    else list(default)
                )
            elif type(value) is type(default) and (
                not isinstance(value, str) or len(value) <= 4096
            ):
                result[key] = copy.deepcopy(value)
            else:
                result[key] = copy.deepcopy(default)
        return result

    def _settings(self):
        defaults = asdict(MCPSettings())
        defaults.pop("issuer", None)
        source = self.config.get("mcp")
        auth = source.get("auth") if isinstance(source, dict) else None
        if isinstance(auth, dict) and auth.get("mode") == "oauth":
            # A no-op WebUI save must preserve OAuth's existing loopback default.
            defaults["host"] = "127.0.0.1"
        result = self._safe_overlay(defaults, source)
        if result["public_url"]:
            try:
                _url(result["public_url"], "public_url", path=result["path"])
            except ConfigError:
                # Invalid manually edited URLs may contain credentials; never
                # reflect them into settings, connection snippets or prompts.
                result["public_url"] = ""
        return result

    def _runtime(self):
        wrapper = getattr(self.daemon, "mcp_service", None)
        health = (
            wrapper.health(details=True)
            if wrapper is not None
            else {
                "state": "unavailable",
                "reason": "daemon_unavailable",
                "effective_endpoint": None,
            }
        )
        service = getattr(wrapper, "service", None)
        effective = getattr(service, "settings", None)
        running = health.get("state") == "running" and effective is not None
        try:
            desired = parse_settings(self.config)
            restart = (
                not running or desired != effective
                if desired.enabled
                else service is not None and health.get("state") not in {"disabled", "stopped"}
            )
        except ConfigError:
            restart = True
        return {
            "state": health.get("state", "unavailable"),
            "reason": health.get("reason", "unavailable"),
            "effective_endpoint": health.get("effective_endpoint") if running else None,
            "auth_mode": effective.auth.mode if running else None,
            "restart_required": bool(restart),
        }

    @classmethod
    def _valid_shape(cls, defaults, update):
        if type(update) is not dict or set(update) - set(defaults):
            return False
        for key, value in update.items():
            default = defaults[key]
            if isinstance(default, dict):
                if not cls._valid_shape(default, value):
                    return False
            elif isinstance(default, (tuple, list)):
                if (
                    type(value) is not list
                    or len(value) > 64
                    or any(type(item) is not str or len(item) > 2048 for item in value)
                ):
                    return False
            elif type(value) is not type(default) or isinstance(value, str) and len(value) > 4096:
                return False
        return True

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @cherrypy.tools.json_in(force=False)
    def settings(self, **kwargs):
        if not self._owner():
            return self._error("owner_session_required", "Log in to the WebUI to manage MCP.", 403)
        if cherrypy.request.method == "GET":
            return {
                "success": True,
                "data": {"settings": self._settings(), "runtime": self._runtime()},
            }
        if cherrypy.request.method != "POST":
            cherrypy.response.headers["Allow"] = "GET, POST"
            return self._error("method_not_allowed", "This endpoint requires GET or POST.", 405)
        update = getattr(cherrypy.request, "json", None)
        defaults = asdict(MCPSettings())
        defaults.pop("issuer", None)
        if kwargs or not self._valid_shape(defaults, update):
            return self._error(
                "invalid_mcp_settings",
                "Provide supported MCP settings with the correct value types.",
            )
        candidate = copy.deepcopy(self.config)
        # The manager owns merging, validation and persistence under its write lock.
        self.config_manager._apply_updates(candidate, {"mcp": update})
        try:
            parse_settings(candidate)
        except ConfigError as error:
            return self._error(error.code, str(error))
        result = self.config_manager.update_and_save({"mcp": update}, live_update=False)
        if not result.get("saved"):
            if result.get("error_code", "").startswith("invalid_mcp_"):
                return self._error(
                    "invalid_mcp_settings", "The MCP settings could not be validated."
                )
            return self._error(
                "save_failed",
                "Could not save MCP settings. The previous configuration was retained.",
                500,
            )
        return {
            "success": True,
            "data": {
                "settings": self._settings(),
                "runtime": self._runtime(),
                "saved": True,
                "restart_required": True,
            },
        }

    @staticmethod
    def _require_post():
        if cherrypy.request.method != "POST":
            cherrypy.response.headers["Allow"] = "POST"
            raise cherrypy.HTTPError(405, "POST required")

    def _directory(self):
        wrapper = getattr(self.daemon, "mcp_service", None)
        store = getattr(getattr(wrapper, "service", None), "store", None)
        if store is not None and getattr(store, "directory", None) is not None:
            return store.directory
        return resolve_storage_dir(self.config, config_path=self.config_path) / "mcp"

    def _credential(self):
        try:
            value = self.config["repeater"]["security"]["admin_password"]
            return value if type(value) is str and value else None
        except (KeyError, TypeError):
            return None

    def _store_call(self, operation, absent):
        directory = self._directory()
        if not directory.exists():
            return absent
        # Pure stdlib token storage, not the SDK or the active listener owner.
        from repeater.mcp.tokens import MCPTokenStore

        database = directory / MCPTokenStore.DB_NAME
        if not database.exists() and not database.is_symlink():
            # An initialized authority losing its DB is not a fresh empty store.
            if any(
                (directory / name).exists() or (directory / name).is_symlink()
                for name in (
                    MCPTokenStore.MARKER_NAME,
                    MCPTokenStore.KEY_NAME,
                    MCPTokenStore.LOCK_NAME,
                )
            ):
                from repeater.mcp.store import StoreError

                raise StoreError("state_invalid")
            return absent
        service = getattr(getattr(self.daemon, "mcp_service", None), "service", None)
        effective = getattr(service, "settings", None)
        limit = (
            effective.limits.max_active_grants
            if effective is not None
            else MCPSettings().limits.max_active_grants
        )
        store = MCPTokenStore.open_existing(
            directory, self._credential, readonly=False, max_tokens=limit
        )
        try:
            return operation(store)
        finally:
            store.close()

    def _store_error(self, error):
        if getattr(error, "code", None) == "quota_exceeded":
            return self._error(
                "token_limit_reached", "Revoke an unused MCP token before creating another.", 409
            )
        return self._error(
            "mcp_state_unavailable",
            "MCP token storage is unavailable. Check the service before retrying.",
            503,
        )

    @cherrypy.expose
    @cherrypy.tools.json_out()
    def tokens(self, **kwargs):
        if not self._owner():
            return self._error("owner_session_required", "Log in to the WebUI to manage MCP.", 403)
        if cherrypy.request.method != "GET":
            cherrypy.response.headers["Allow"] = "GET"
            return self._error("method_not_allowed", "This endpoint requires GET.", 405)
        if kwargs:
            return self._error("invalid_request", "This endpoint takes no query parameters.")
        try:
            records = self._store_call(lambda store: store.list_tokens(), [])
        except Exception as error:
            return self._store_error(error)
        return {"success": True, "data": {"tokens": records}}

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @cherrypy.tools.json_in(force=False)
    def create_token(self, **kwargs):
        if not self._owner():
            return self._error("owner_session_required", "Log in to the WebUI to manage MCP.", 403)
        self._require_post()
        body = getattr(cherrypy.request, "json", None)
        if kwargs or type(body) is not dict or set(body) - {"name", "expires_days", "access"}:
            return self._error("invalid_request", "Provide a token name and expiry in days.")
        name, days = body.get("name"), body.get("expires_days", 365)
        access = body.get("access")
        if type(access) is not str or access not in ("read_only", "read_write"):
            return self._error("invalid_request", "Select access: read_only or read_write.")
        if (
            type(name) is not str
            or not name.strip()
            or len(name) > 128
            or any(unicodedata.category(char).startswith("C") for char in name)
            or type(days) is not int
            or not 1 <= days <= 365
        ):
            return self._error(
                "invalid_request", "Use a name of 1–128 characters and an expiry of 1–365 days."
            )
        runtime = self._runtime()
        if (
            runtime["state"] != "running"
            or runtime["auth_mode"] != "token"
            or runtime["restart_required"]
            or self._settings()["permissions"]["monitoring"] is not True
        ):
            return self._error(
                "mcp_not_ready",
                "Enable token-mode MCP with monitoring and restart Repeater to apply its settings before creating a token.",
                409,
            )
        try:
            result = self._store_call(
                lambda store: store.issue(
                    name.strip(), runtime["effective_endpoint"], access=access, expires_days=days
                ),
                None,
            )
            if result is None:
                return self._error(
                    "mcp_state_unavailable", "The running MCP token store is unavailable.", 503
                )
        except Exception as error:
            return self._store_error(error)
        # This is the sole endpoint that can return the new raw credential.
        return {"success": True, "data": result}

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @cherrypy.tools.json_in(force=False)
    def revoke_token(self, **kwargs):
        if not self._owner():
            return self._error("owner_session_required", "Log in to the WebUI to manage MCP.", 403)
        self._require_post()
        body = getattr(cherrypy.request, "json", None)
        if kwargs or type(body) is not dict or set(body) != {"id"}:
            return self._error("invalid_request", "Provide the token identifier to revoke.")
        identifier = body["id"]
        if (
            type(identifier) is not str
            or not identifier
            or len(identifier) > 128
            or not all(char.isascii() and (char.isalnum() or char in "-_") for char in identifier)
        ):
            return self._error("invalid_request", "Provide a valid token identifier.")
        try:
            revoked = self._store_call(lambda store: store.revoke(identifier), False)
            remaining = self._store_call(lambda store: store.list_tokens(), [])
            if any(record["id"] == identifier for record in remaining):
                return self._error(
                    "revocation_unconfirmed",
                    "Token revocation could not be confirmed. Refresh the token list before retrying.",
                    503,
                )
        except Exception as error:
            return self._store_error(error)
        return {"success": True, "data": {"revoked": bool(revoked)}}
