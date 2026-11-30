"""Explicit bounded monitoring catalog; no generic REST/command adapters."""

from typing import Annotated, Any, Literal

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, BeforeValidator, Field

from .models import RuntimeReadError
from .workers import WorkerError


def _integer_hours(value: Any) -> int:
    if type(value) is not int:
        raise ValueError("invalid_arguments")
    return value


HourWindow = Annotated[Literal[1, 6, 24, 48, 168], BeforeValidator(_integer_hours)]


class Source(BaseModel):
    public_key: str | None
    name: str | None


class MonitoringOutput(BaseModel):
    source: Source
    generated_at: str
    observed_at: str | None
    data_source: Literal["runtime-cache", "sqlite"]
    availability: Literal["available", "unavailable"]
    truncated: bool
    data: dict[str, Any]


def register_tools(application):
    sdk, settings = application.sdk, application.settings
    RowLimit = Annotated[int, Field(strict=True, ge=1, le=settings.limits.max_rows)]

    annotations = ToolAnnotations(
        read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
    )

    async def invoke(name, arguments):
        token = get_access_token()

        async def authorize():
            cfg = application.daemon.config.get("mcp") or {}
            permissions = cfg.get("permissions") or {}
            if (
                cfg.get("enabled") is not True
                or permissions.get("monitoring", True) is not True
                or token is None
                or "openhop:read" not in token.scopes
            ):
                return False
            record = await application.db(
                lambda: application.store.verify_access(token.token, settings.public_url)
            )
            return bool(record and "openhop:read" in record["scopes"])

        try:
            result = await application.runtime.call(name, arguments, authorize=authorize)
            return MonitoringOutput.model_validate(result)
        except (RuntimeReadError, WorkerError) as error:
            raise ToolError(error.code) from None
        except Exception:
            raise ToolError("unavailable") from None

    @sdk.tool(annotations=annotations, structured_output=True)
    async def get_repeater_status() -> MonitoringOutput:
        """Read this repeater's public identity, cached counters and radio state; never poll hardware."""
        return await invoke("get_repeater_status", {})

    @sdk.tool(annotations=annotations, structured_output=True)
    async def get_sensor_readings(
        names: list[str] | None = None, limit: RowLimit = min(50, settings.limits.max_rows)
    ) -> MonitoringOutput:
        """Select bounded cached sensor values with original observation times; never poll or install sensors."""
        return await invoke("get_sensor_readings", {"names": names, "limit": limit})

    @sdk.tool(annotations=annotations, structured_output=True)
    async def get_neighbor_links(
        active_within_seconds: Annotated[float, Field(strict=True, ge=0, le=604800)] = 90,
        limit: RowLimit = min(50, settings.limits.max_rows),
    ) -> MonitoringOutput:
        """Read observed link samples. Active labels recency, not reachability; inactive rows are retained."""
        return await invoke(
            "get_neighbor_links", {"active_within_seconds": active_within_seconds, "limit": limit}
        )

    @sdk.tool(annotations=annotations, structured_output=True)
    async def query_packets(
        start_time: str | None = None,
        end_time: str | None = None,
        packet_type: Annotated[int, Field(strict=True, ge=0, le=15)] | None = None,
        route: Annotated[int, Field(strict=True, ge=0, le=3)] | None = None,
        limit: RowLimit = min(50, settings.limits.max_rows),
    ) -> MonitoringOutput:
        """Read metadata only in a half-open aware RFC3339 window (default last hour); duplicates keep their row IDs."""
        return await invoke(
            "query_packets",
            {
                "start_time": start_time,
                "end_time": end_time,
                "packet_type": packet_type,
                "route": route,
                "limit": limit,
            },
        )

    @sdk.tool(annotations=annotations, structured_output=True)
    async def get_traffic_summary(
        hours: HourWindow | None = None,
    ) -> MonitoringOutput:
        """Read fresh coherent traffic aggregates. Local TX is not delivery; not-transmitted is not proven loss."""
        return await invoke("get_traffic_summary", {"hours": hours})
