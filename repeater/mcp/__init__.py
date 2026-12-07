"""Native optional service boundary. Disabled imports do not load the MCP extra."""

import logging

from .config import ConfigError, parse_settings

logger = logging.getLogger(__name__)


class OptionalMCPService:
    def __init__(self, daemon):
        self.daemon = daemon
        self.service = None
        self._health = {"state": "disabled", "reason": "disabled"}

    def health(self, *, details=False):
        service = self.service
        result: dict[str, object] = dict(service.health() if service is not None else self._health)
        if details:
            config = self.daemon.config.get("mcp")
            result["enabled"] = isinstance(config, dict) and config.get("enabled") is True
            result["effective_endpoint"] = None
            result["capability_groups"] = []
            if service is not None and result["state"] == "running":
                result["effective_endpoint"] = service.settings.endpoint
                config = self.daemon.config.get("mcp")
                config = config if isinstance(config, dict) else {}
                permissions = config.get("permissions") or {}
                if (
                    service.settings.permissions.monitoring
                    and config.get("enabled") is True
                    and isinstance(permissions, dict)
                    and permissions.get("monitoring", True) is True
                ):
                    result["capability_groups"] = ["monitoring"]
        return result

    async def start(self):
        try:
            settings = parse_settings(self.daemon.config)
        except ConfigError:
            self._health = {"state": "failed", "reason": "invalid_config"}
            return
        if not settings.enabled:
            return
        self._health = {"state": "starting", "reason": "starting"}
        try:
            from .service import MCPService

            self.service = MCPService(self.daemon, settings)
            await self.service.start()
        except ImportError:
            self._health = {"state": "failed", "reason": "missing_dependency"}
        except Exception:
            self._health = {"state": "failed", "reason": "startup_failed"}
        if self.service is not None and self.service.health()["state"] != "running":
            failed_health = None
            if self.service.health()["state"] == "failed":
                failed_health = self.service.health()
            elif self._health["state"] == "failed":
                failed_health = dict(self._health)
            try:
                await self.service.stop()
            except Exception:
                logger.warning(
                    "MCP startup cleanup did not finish cleanly; continuing repeater startup"
                )
            if failed_health is not None:
                self._health = failed_health
                if hasattr(self.service, "_health") and self.service.health()["state"] != "failed":
                    self.service._health = failed_health

    def stop_admission(self):
        if self.service is not None:
            self.service.stop_admission()

    async def stop(self):
        if self.service is not None:
            await self.service.stop()
