"""Closed native MCP schemas for radio configuration, never credential values."""

from typing import Annotated, Literal

from pydantic import ConfigDict, Field, with_config
from typing_extensions import Required, TypedDict


@with_config(ConfigDict(extra="forbid", strict=True))
class RadioAirSettings(TypedDict, total=False):
    frequency: Annotated[int, Field(ge=100000000, le=1000000000)]
    bandwidth: Annotated[int, Field(ge=7800, le=500000)]
    spreading_factor: Annotated[int, Field(ge=5, le=12)]
    coding_rate: Annotated[int, Field(ge=5, le=8)]
    tx_power: Annotated[int, Field(ge=2, le=30)]
    preamble_length: Annotated[int, Field(ge=4, le=65535)]
    sync_word: Annotated[int, Field(ge=0, le=65535)]


@with_config(ConfigDict(extra="forbid", strict=True))
class TCPConnection(TypedDict, total=False):
    host: Annotated[str, Field(min_length=1, max_length=253)]
    port: Annotated[int, Field(ge=1, le=65535)]
    connect_timeout: Annotated[float, Field(ge=0.1, le=60, allow_inf_nan=False)]
    lbt_enabled: bool
    lbt_max_attempts: Annotated[int, Field(ge=1, le=100)]


@with_config(ConfigDict(extra="forbid", strict=True))
class USBConnection(TypedDict, total=False):
    port: Annotated[str, Field(min_length=1, max_length=256)]
    baudrate: Annotated[int, Field(ge=1200, le=4000000)]
    lbt_enabled: bool
    lbt_max_attempts: Annotated[int, Field(ge=1, le=100)]


@with_config(ConfigDict(extra="forbid", strict=True))
class KISSConnection(TypedDict, total=False):
    port: Annotated[str, Field(min_length=1, max_length=256)]
    baud_rate: Annotated[int, Field(ge=1200, le=4000000)]


Pin = Annotated[int, Field(ge=-1, le=4095)]


@with_config(ConfigDict(extra="forbid", strict=True))
class SX1262Hardware(TypedDict, total=False):
    bus_id: Annotated[int, Field(ge=0, le=255)]
    cs_id: Annotated[int, Field(ge=0, le=255)]
    cs_pin: Pin
    reset_pin: Pin
    busy_pin: Pin
    irq_pin: Pin
    txen_pin: Pin
    rxen_pin: Pin
    txled_pin: Pin
    rxled_pin: Pin
    en_pin: Pin | None
    en_pins: Annotated[list[Pin], Field(max_length=32)]
    use_dio3_tcxo: bool
    dio3_tcxo_voltage: Annotated[float, Field(ge=0, le=3.3, allow_inf_nan=False)]
    use_dio2_rf: bool
    is_waveshare: bool
    gpio_chip: Annotated[int, Field(ge=0, le=255)]
    use_gpiod_backend: bool
    radio_timing_delay: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
    register_patch: Annotated[int, Field(strict=True)] | Literal["none"] | None


@with_config(ConfigDict(extra="forbid", strict=True))
class CH341Hardware(TypedDict, total=False):
    vid: Annotated[int, Field(ge=0, le=65535)]
    pid: Annotated[int, Field(ge=0, le=65535)]
    bus: Annotated[int, Field(ge=0, le=255)]
    address: Annotated[int, Field(ge=0, le=255)]
    serial_number: Annotated[str, Field(max_length=128)]


@with_config(ConfigDict(extra="forbid", strict=True))
class FabricSettingsPatch(TypedDict, total=False):
    tx_mode: Literal["default", "sticky", "bridge"]
    repeat_on_ingress: bool
    origin_tx: Literal["default", "all"]


Identifier = Annotated[str, Field(min_length=1, max_length=128)]


@with_config(ConfigDict(extra="forbid", strict=True))
class AddRadio(TypedDict, total=False):
    action: Required[Literal["add"]]
    id: Required[Identifier]
    radio_type: Required[
        Literal["sx1262", "sx1262_ch341", "kiss", "modem_tcp", "modem_usb", "none"]
    ]
    connection_ref: Annotated[str, Field(min_length=1, max_length=128)]
    radio: RadioAirSettings
    sx1262: SX1262Hardware
    ch341: CH341Hardware
    kiss: KISSConnection
    modem_tcp: TCPConnection
    modem_usb: USBConnection


@with_config(ConfigDict(extra="forbid", strict=True))
class RemoveRadio(TypedDict):
    action: Literal["remove"]
    id: Identifier


@with_config(ConfigDict(extra="forbid", strict=True))
class RenameRadio(TypedDict):
    action: Literal["rename"]
    id: Identifier
    new_id: Identifier


@with_config(ConfigDict(extra="forbid", strict=True))
class UpdateRadio(TypedDict):
    action: Literal["update"]
    id: Identifier
    radio: RadioAirSettings


@with_config(ConfigDict(extra="forbid", strict=True))
class SetDefaultRadio(TypedDict):
    action: Literal["set_default"]
    id: Identifier


@with_config(ConfigDict(extra="forbid", strict=True))
class ConfigureFabric(TypedDict):
    action: Literal["configure_fabric"]
    settings: FabricSettingsPatch


@with_config(ConfigDict(extra="forbid", strict=True))
class RestoreLoaded(TypedDict):
    action: Literal["restore_loaded"]


RadioChange = Annotated[
    AddRadio
    | RemoveRadio
    | RenameRadio
    | UpdateRadio
    | SetDefaultRadio
    | ConfigureFabric
    | RestoreLoaded,
    Field(discriminator="action"),
]
RadioChanges = Annotated[list[RadioChange], Field(min_length=1, max_length=16)]
