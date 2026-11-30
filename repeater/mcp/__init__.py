"""Native optional service boundary. Disabled imports do not load the MCP extra."""

from .config import ConfigError, parse_settings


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
                result["effective_endpoint"] = service.settings.public_url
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
            await self.service.stop()

    def stop_admission(self):
        if self.service is not None:
            self.service.stop_admission()

    async def stop(self):
        if self.service is not None:
            await self.service.stop()
