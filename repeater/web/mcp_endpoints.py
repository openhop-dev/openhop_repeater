"""Owner-only MCP configuration and credential management in the existing Web API.

This module remains importable without the optional MCP SDK. Agent credentials
are runtime state, never fields in the authoritative YAML configuration.
"""

import copy
import json
import unicodedata
from dataclasses import asdict, replace
from pathlib import Path

import cherrypy
import yaml

from repeater.authentication import admin_credential_state
from repeater.config import resolve_storage_dir
from repeater.config_manager import ConfigManager, _CONFIG_WRITE_LOCK
from repeater.mcp.config import ConfigError, MCPSettings, _url, parse_settings

from .auth.middleware import is_owner_session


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

    _owner = staticmethod(is_owner_session)

    def _current_owner(self):
        """Revalidate the header JWT while the configuration writer lock is held.

        Middleware classification can predate a committed password rotation;
        it must not authorize a mutation in the replacement credential epoch.
        """
        if not self._owner():
            return False
        handler = cherrypy.config.get("jwt_handler")
        return bool(handler and handler.verify_jwt(cherrypy.request.headers["Authorization"][7:]))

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

    def _settings(self, configuration=None):
        defaults = asdict(MCPSettings())
        defaults.pop("origin", None)
        source = (self.config if configuration is None else configuration).get("mcp")
        result = self._safe_overlay(defaults, source)
        if result["public_url"]:
            try:
                _url(result["public_url"], "public_url", path=result["path"])
            except ConfigError:
                # Invalid manually edited URLs may contain credentials; never
                # reflect them into settings, connection snippets or prompts.
                result["public_url"] = ""
        return result

    def _runtime(self, configuration=None):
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
            desired = parse_settings(self.config if configuration is None else configuration)
            loaded = parse_settings(self.config)
            # A disk-only restore can match startup while live admission remains
            # revoked. Saved, loaded and immutable runtime settings must agree.
            restart = desired != loaded or (
                not running or desired != replace(effective, origin=desired.origin)
                if desired.enabled
                else service is not None and health.get("state") not in {"disabled", "stopped"}
            )
        except ConfigError:
            restart = True
        return {
            "state": health.get("state", "unavailable"),
            "reason": health.get("reason", "unavailable"),
            "effective_endpoint": health.get("effective_endpoint") if running else None,
            "restart_required": bool(restart),
        }

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @cherrypy.tools.json_in(force=False)
    def settings(self, **kwargs):
        if not self._owner():
            return self._error("owner_session_required", "Log in to the WebUI to manage MCP.", 403)
        if cherrypy.request.method not in {"GET", "POST"}:
            cherrypy.response.headers["Allow"] = "GET, POST"
            return self._error("method_not_allowed", "This endpoint requires GET or POST.", 405)
        if kwargs:
            return self._error("invalid_request", "This endpoint takes no query parameters.")
        if cherrypy.request.method == "POST":
            return self._save_connection(getattr(cherrypy.request, "json", None))
        with _CONFIG_WRITE_LOCK:
            try:
                saved_config = self._read_saved_config()
            except (OSError, ValueError, yaml.YAMLError):
                return self._error(
                    "config_unavailable", "The saved configuration could not be read.", 503
                )
            return {"success": True, "data": self._snapshot(saved_config)}

    def _snapshot(self, configuration):
        return {
            "settings": self._settings(configuration),
            "runtime": self._runtime(configuration),
        }

    def _save_connection(self, body):
        if type(body) is not dict or set(body) != {"host", "public_url"}:
            return self._error(
                "invalid_request", "Provide only the bind address and connection URL."
            )
        with _CONFIG_WRITE_LOCK:
            if not self._current_owner():
                return self._error(
                    "owner_session_required", "Log in to the WebUI to manage MCP.", 403
                )
            source = self.config.get("mcp")
            if not isinstance(source, dict) or source.get("enabled") is not True:
                return self._error(
                    "mcp_disabled", "Enable MCP in config.yaml and restart first.", 409
                )
            candidate = copy.deepcopy(self.config)
            candidate["mcp"] = copy.deepcopy(source)
            candidate["mcp"].update(body)
            try:
                desired = parse_settings(candidate)
            except ConfigError as error:
                return self._error(error.code, str(error))
            canonical = {"host": desired.host, "public_url": desired.public_url}
            try:
                saved_config = self._read_saved_config()
                saved_settings = parse_settings(saved_config)
                loaded_settings = parse_settings(self.config)
                if saved_settings != loaded_settings:
                    return self._error(
                        "configuration_changed",
                        "MCP configuration changed on disk. Restart to load it before editing.",
                        409,
                    )
                # Validate against the actual saved web listener as well.
                candidate = copy.deepcopy(saved_config)
                candidate["mcp"] = copy.deepcopy(saved_config["mcp"])
                candidate["mcp"].update(canonical)
                parse_settings(candidate)
            except ConfigError as error:
                return self._error(error.code, str(error))
            except (OSError, ValueError, yaml.YAMLError):
                return self._error(
                    "config_unavailable", "The saved configuration could not be read.", 503
                )
            if (
                desired.host != loaded_settings.host
                or desired.public_url != loaded_settings.public_url
            ):
                # Stage from disk so an unrelated unloaded manual edit is not
                # overwritten by the daemon's older in-memory configuration.
                saved_config["mcp"] = copy.deepcopy(saved_config["mcp"])
                manager = ConfigManager(self.config_manager.config_path, saved_config)
                if not manager._persist_config(candidate, normalize_modem=False):
                    return self._error(
                        "save_failed", "Connection settings could not be saved.", 503
                    )
                # Break an optional YAML alias to an unrelated operator section.
                self.config["mcp"] = {**source, **canonical}
                try:
                    observed = self._read_saved_config()
                    if observed.get("mcp") != candidate["mcp"]:
                        raise ValueError("superseded")
                except (OSError, ValueError, yaml.YAMLError):
                    response = self._error(
                        "save_unconfirmed",
                        "Settings were saved, but current configuration could not be confirmed. Refresh before retrying.",
                        503,
                    )
                    response["data"] = {
                        "settings": self._settings(),
                        "runtime": self._runtime(),
                        "saved": True,
                    }
                    return response
                saved_config = observed
            return {
                "success": True,
                "data": {**self._snapshot(saved_config), "saved": True},
            }

    def _read_saved_config(self):
        value = yaml.safe_load(Path(self.config_manager.config_path).read_text(encoding="utf-8"))
        if type(value) is not dict:
            raise ValueError("invalid saved configuration")
        return value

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
        # Same resolved root as the listener: a linked storage root is allowed,
        # while the MCP leaves below it are still checked without following links.
        return resolve_storage_dir(self.config, config_path=self.config_path).resolve() / "mcp"

    def _credential(self):
        return admin_credential_state(self.config)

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
            effective.limits.max_agent_tokens
            if effective is not None
            else MCPSettings().limits.max_agent_tokens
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
    def activity(self, **kwargs):
        if not self._owner():
            return self._error("owner_session_required", "Log in to the WebUI to manage MCP.", 403)
        if cherrypy.request.method != "GET":
            cherrypy.response.headers["Allow"] = "GET"
            return self._error("method_not_allowed", "This endpoint requires GET.", 405)
        if set(kwargs) - {"limit", "before_id"}:
            return self._error("invalid_request", "Use only limit and before_id.")

        def positive(value, maximum):
            if (
                type(value) is not str
                or not 1 <= len(value) <= 19
                or not value.isascii()
                or not value.isdecimal()
            ):
                raise ValueError
            number = int(value)
            if not 1 <= number <= maximum:
                raise ValueError
            return number

        try:
            limit = positive(kwargs.get("limit", "20"), 50)
            before = (
                positive(kwargs["before_id"], 9223372036854775807)
                if "before_id" in kwargs
                else None
            )
        except ValueError:
            return self._error("invalid_request", "Use limit 1–50 and a positive before_id.")
        service = getattr(getattr(self.daemon, "mcp_service", None), "service", None)
        application = getattr(service, "application", None)
        buffer = getattr(application, "activity_buffer", None)
        try:
            from repeater.mcp.activity import ActivityStore

            page = (
                buffer.page(limit=limit, before_id=before)
                if buffer is not None
                else ActivityStore.existing_page(
                    self._directory() / "activity", limit=limit, before_id=before
                )
            )
            for entry in page["entries"]:
                entry.setdefault("recording_state", "durable")
        except Exception:
            return self._error("activity_unavailable", "MCP activity storage is unavailable.", 503)
        recording = (
            application.activity_health()
            if application is not None
            else {"available": None, "unconfirmed_requests": 0, "basis": "current-listener"}
        )
        return {"success": True, "data": {**page, "recording": recording}}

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
        with _CONFIG_WRITE_LOCK:
            if not self._current_owner():
                return self._error(
                    "owner_session_required", "Log in to the WebUI to manage MCP.", 403
                )
            return self._issue_token(name, access, days)

    def _issue_token(self, name, access, days):
        try:
            saved_config = self._read_saved_config()
        except (OSError, ValueError, yaml.YAMLError):
            return self._error(
                "config_unavailable", "The saved configuration could not be read.", 503
            )
        runtime = self._runtime(saved_config)
        if (
            runtime["state"] != "running"
            or runtime["restart_required"]
            or self._settings(saved_config)["permissions"]["monitoring"] is not True
            or self._settings()["enabled"] is not True
            or self._settings()["permissions"]["monitoring"] is not True
        ):
            return self._error(
                "mcp_not_ready",
                "MCP is not ready to issue a token. Refresh status and resolve the reported listener, monitoring or configuration restart issue.",
                409,
            )
        try:
            result = self._store_call(
                lambda store: store.issue(
                    name.strip(),
                    self.daemon.mcp_service.service.settings.resource,
                    access=access,
                    expires_days=days,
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
        with _CONFIG_WRITE_LOCK:
            if not self._current_owner():
                return self._error(
                    "owner_session_required", "Log in to the WebUI to manage MCP.", 403
                )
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
