"""Explicit scoped read/control catalog; no generic REST/command adapters."""

from typing import Annotated, Any, Literal

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, with_config
from typing_extensions import TypedDict

from .models import RuntimeReadError

from .radio_schemas import RadioChanges
from .controls import WRITE_TOOLS
from .workers import WorkerError
from .store import StoreError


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
    data_source: Literal["runtime-cache", "sqlite", "configuration", "runtime-cache+sqlite"]
    availability: Literal["available", "unavailable"]
    truncated: bool
    data: dict[str, Any]


@with_config(ConfigDict(extra="forbid", strict=True))
class PacketPosition(TypedDict):
    timestamp: Annotated[float, Field(allow_inf_nan=False)]
    id: Annotated[int, Field(ge=1, le=2**63 - 1)]


@with_config(ConfigDict(extra="forbid", strict=True))
class RepeaterSettingsPatch(TypedDict, total=False):
    node_name: Annotated[str, Field(max_length=31)]
    owner_info: Annotated[str, Field(max_length=1024)]
    latitude: Annotated[float, Field(ge=-90, le=90, allow_inf_nan=False)]
    longitude: Annotated[float, Field(ge=-180, le=180, allow_inf_nan=False)]
    max_flood_hops: Annotated[int, Field(ge=0, le=64)]
    send_advert_interval_hours: Annotated[int, Field(ge=0, le=168)]
    advert_interval_minutes: Annotated[int, Field(ge=0, le=10080)]
    direct_advert_interval_hours: Annotated[int, Field(ge=0, le=168)]


@with_config(ConfigDict(extra="forbid", strict=True))
class RadioSettingsPatch(TypedDict, total=False):
    frequency: Annotated[int, Field(ge=100000000, le=1000000000)]
    bandwidth: Annotated[int, Field(ge=7800, le=500000)]
    spreading_factor: Annotated[int, Field(ge=5, le=12)]
    coding_rate: Annotated[int, Field(ge=5, le=8)]
    tx_power: Annotated[int, Field(ge=2, le=30)]


@with_config(ConfigDict(extra="forbid", strict=True))
class DutyCyclePatch(TypedDict, total=False):
    enforcement_enabled: bool
    max_airtime_percent: Annotated[float, Field(ge=0.1, le=100, allow_inf_nan=False)]


class ControlOutput(BaseModel):
    status: Literal["applied", "saved", "accepted", "scheduled", "failed", "unknown"]
    saved: bool | None
    applied: bool | None
    restart_required: bool
    scheduled: bool | None
    error_code: str | None
    activity_id: int | None = Field(default=None, exclude_if=lambda value: value is None)
    activity_recorded: bool | None = Field(default=None, exclude_if=lambda value: value is None)


class RadioChangeOutput(ControlOutput):
    revision: str | None = None
    configuration: dict[str, Any] | None = None
    changes: list[str] = Field(default_factory=list)


def register_tools(application):
    sdk, settings = application.sdk, application.settings
    RowLimit = Annotated[int, Field(strict=True, ge=1, le=settings.limits.max_rows)]

    annotations = ToolAnnotations(
        read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False
    )

    async def invoke(name: str, arguments: dict) -> Any:
        token = get_access_token()
        write = name in WRITE_TOOLS
        scope = "openhop:write" if write else "openhop:read"

        credential = token.token if token is not None else ""

        def permitted():
            cfg = application.daemon.config.get("mcp")
            permissions = cfg.get("permissions", {}) if isinstance(cfg, dict) else None
            return bool(
                isinstance(cfg, dict)
                and cfg.get("enabled") is True
                and isinstance(permissions, dict)
                and permissions.get("monitoring", True) is True
                and token is not None
                and scope in token.scopes
            )

        async def authorize():
            if not permitted():
                return False
            record = await application.db(lambda: application.verify_access(credential))
            return bool(record and scope in record["scopes"])

        def admit(cancel, deadline):

            # Runs on the existing bounded tool worker, after ConfigManager's
            # lock wait. Never await the event loop while holding its write lock.
            if not permitted():
                raise RuntimeReadError("forbidden")
            try:
                with application.store.bounded(cancel, deadline):
                    record = application.verify_access(credential)
            except (StoreError, WorkerError):
                raise RuntimeReadError("forbidden") from None
            if not record or scope not in record["scopes"]:
                raise RuntimeReadError("forbidden")

        try:
            result = await application.runtime.call(
                name, arguments, authorize=authorize, admit=admit
            )

            output = (
                RadioChangeOutput
                if name == "apply_radio_changes"
                else (ControlOutput if write else MonitoringOutput)
            )
            return output.model_validate(result)
        except (RuntimeReadError, WorkerError) as error:
            raise ToolError(error.code) from None
        except Exception:
            raise ToolError("unavailable") from None

    @sdk.tool(annotations=annotations, structured_output=True)
    async def get_repeater_settings() -> MonitoringOutput:
        """Read allowlisted public node/settings and radio IDs before editing; no credentials or hardware polling."""
        return await invoke("get_repeater_settings", {})

    @sdk.tool(annotations=annotations, structured_output=True)
    async def get_radio_configuration() -> MonitoringOutput:
        """Inspect saved versus loaded radios/default/fabric and the current revision; no secrets or hardware polling."""
        return await invoke("get_radio_configuration", {})

    @sdk.tool(annotations=annotations, structured_output=True)
    async def get_radio_diagnostics(
        radio_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
        start_time: str | None = None,
        end_time: str | None = None,
        limit: RowLimit = min(20, settings.limits.max_rows),
    ) -> MonitoringOutput:
        """Read bounded loaded-radio caches and local physical-send history. No hardware probes; unknown readiness/freshness stays unknown. Local success is not remote delivery."""
        return await invoke(
            "get_radio_diagnostics",
            {
                "radio_id": radio_id,
                "start_time": start_time,
                "end_time": end_time,
                "limit": limit,
            },
        )

    @sdk.tool(annotations=annotations, structured_output=True)
    async def get_radio_capabilities(
        radio_id: Annotated[str | None, Field(min_length=1, max_length=128)] = None,
        limit: RowLimit = min(20, settings.limits.max_rows),
    ) -> MonitoringOutput:
        """Inspect loaded driver/configuration bounds and cached modem feature advertisements without probing. Input bounds are not hardware/regulatory approval; no extra write authority."""
        return await invoke("get_radio_capabilities", {"radio_id": radio_id, "limit": limit})

    @sdk.tool(annotations=annotations, structured_output=True)
    async def preview_radio_changes(operations: RadioChanges) -> MonitoringOutput:
        """Validate a complete radio/default/fabric change without saving, hardware I/O or restart. Inspect configuration first."""
        return await invoke(
            "preview_radio_changes", {"operations": [dict(op) for op in operations]}
        )

    @sdk.tool(
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=False,
        ),
        structured_output=True,
    )
    async def apply_radio_changes(
        expected_revision: Annotated[str, Field(min_length=1, max_length=128)],
        operations: RadioChanges,
    ) -> RadioChangeOutput:
        """Save validated radio/default/fabric changes for restart, using the current preview revision. Does not apply live or restart; never retry an uncertain result."""
        return await invoke(
            "apply_radio_changes",
            {
                "expected_revision": expected_revision,
                "operations": [dict(op) for op in operations],
            },
        )

    @sdk.tool(
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=True, idempotent_hint=True, open_world_hint=False
        ),
        structured_output=True,
    )
    async def set_repeater_mode(mode: Literal["forward", "monitor", "no_tx"]) -> ControlOutput:
        """Persist/apply repeater mode. Forward permits relaying; no_tx disables transmission. Requires write access."""
        return await invoke("set_repeater_mode", {"mode": mode})

    @sdk.tool(
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=True, idempotent_hint=True, open_world_hint=False
        ),
        structured_output=True,
    )
    async def update_repeater_settings(settings: RepeaterSettingsPatch) -> ControlOutput:
        """Persist/apply only public node/location/hop/advert settings. Empty/null/unknown fields are rejected; inspect settings first."""
        return await invoke("update_repeater_settings", {"settings": dict(settings)})

    @sdk.tool(
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=True, idempotent_hint=True, open_world_hint=False
        ),
        structured_output=True,
    )
    async def update_radio_settings(
        settings: RadioSettingsPatch, radio_id: str | None = None
    ) -> ControlOutput:
        """Save RF frequency(Hz), bandwidth(Hz), SF/CR/power(dBm). Requires restart; does not retune live. Null ID selects current default; inspect IDs first."""
        return await invoke(
            "update_radio_settings", {"settings": dict(settings), "radio_id": radio_id}
        )

    @sdk.tool(
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=True, idempotent_hint=True, open_world_hint=False
        ),
        structured_output=True,
    )
    async def set_duty_cycle(settings: DutyCyclePatch) -> ControlOutput:
        """Persist/apply duty-cycle enforcement and/or max airtime percent (0.1–100). Disabling enforcement may violate local regulations."""
        return await invoke("set_duty_cycle", {"settings": dict(settings)})

    @sdk.tool(
        annotations=ToolAnnotations(
            read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=True
        ),
        structured_output=True,
    )
    async def send_advert(mode: Literal["direct", "flood"]) -> ControlOutput:
        """Transmit one direct/flood advert via the normal send path. Local acceptance is not remote delivery. Never automatically retry an uncertain call."""
        return await invoke("send_advert", {"mode": mode})

    @sdk.tool(
        annotations=ToolAnnotations(
            read_only_hint=False,
            destructive_hint=True,
            idempotent_hint=False,
            open_world_hint=False,
        ),
        structured_output=True,
    )
    async def restart_repeater() -> ControlOutput:
        """Request service restart via the existing scheduler. Scheduled is not completed; disconnect is expected. Never automatically retry an uncertain result."""
        return await invoke("restart_repeater", {})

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
        packet_hash: Annotated[str, Field(min_length=1, max_length=64)] | None = None,
        before: PacketPosition | None = None,
    ) -> MonitoringOutput:
        """Read newest packet metadata by exact stored hash or other filters. To page, repeat the returned RFC3339 window and filters, passing the last row's timestamp and id as before."""
        return await invoke(
            "query_packets",
            {
                "start_time": start_time,
                "end_time": end_time,
                "packet_type": packet_type,
                "route": route,
                "limit": limit,
                "packet_hash": packet_hash,
                "before": before,
            },
        )

    @sdk.tool(annotations=annotations, structured_output=True)
    async def get_traffic_summary(
        hours: HourWindow | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        bucket_seconds: Annotated[int | None, Field(strict=True, ge=1, le=604800)] = None,
    ) -> MonitoringOutput:
        """Summarize rolling hours or a half-open RFC3339 interval, optionally in sparse time buckets. Local TX is not delivery; not-transmitted is not proven loss."""
        return await invoke(
            "get_traffic_summary",
            {
                "hours": hours,
                "start_time": start_time,
                "end_time": end_time,
                "bucket_seconds": bucket_seconds,
            },
        )
