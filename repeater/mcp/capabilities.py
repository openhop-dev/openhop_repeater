"""Pure cache/implementation capability projection; never opens a radio."""

from itertools import islice
import inspect

from repeater.radio_configuration import HARDWARE_FIELDS, RF_FIELDS

from .diagnostics import MAX_RADIOS, _check, _fields, _topology, _unwrap, _valid_id
from .models import RuntimeReadError


def _configuration_limits():
    # These are the application input contract, not measured radio limits.
    # A contract test compares every range to RadioAirSettings' real schema.
    ranges = {
        "frequency": (100000000, 1000000000, "Hz"),
        "bandwidth": (7800, 500000, "Hz"),
        "spreading_factor": (5, 12, None),
        "coding_rate": (5, 8, None),
        "tx_power": (2, 30, "dBm"),
        "preamble_length": (4, 65535, "symbols"),
        "sync_word": (0, 65535, None),
    }
    result = {}
    for field, (minimum, maximum, unit) in ranges.items():
        result[field] = {"type": "integer", "minimum": minimum, "maximum": maximum}
        if unit is not None:
            result[field]["unit"] = unit
    result["bandwidth"]["enum"] = [
        7800,
        10400,
        15600,
        20800,
        31250,
        41700,
        62500,
        125000,
        250000,
        500000,
    ]
    return result


def _backend(endpoint):
    endpoint = _unwrap(endpoint)
    kinds = {
        ("openhop_core.hardware.tcp_radio", "TCPLoRaRadio"): "modem_tcp",
        ("openhop_core.hardware.usb_radio", "USBLoRaRadio"): "modem_usb",
        ("openhop_core.hardware.kiss_modem_wrapper", "KissModemWrapper"): "kiss",
        ("openhop_core.hardware.kiss_serial_wrapper", "KissSerialWrapper"): "kiss",
        ("openhop_core.hardware.sx1262_wrapper", "SX1262Radio"): "sx1262",
        ("repeater.config", "NullRadio"): "none",
    }
    kind = next(
        (
            kinds[(cls.__module__, cls.__name__)]
            for cls in type(endpoint).__mro__[:16]
            if (cls.__module__, cls.__name__) in kinds
        ),
        None,
    )
    transport = _fields(endpoint).get("_spi_transport")
    if kind == "sx1262" and (type(transport).__module__, type(transport).__name__) == (
        "openhop_core.hardware.transports.ch341_spi_transport",
        "CH341SPITransport",
    ):
        kind = "sx1262_ch341"
    return kind


def _device_features(endpoint, kind):
    fields = _fields(endpoint)
    frame = kind in ("modem_tcp", "modem_usb")
    modern_kiss = any(
        cls.__module__ == "openhop_core.hardware.kiss_modem_wrapper"
        and cls.__name__ == "KissModemWrapper"
        for cls in type(endpoint).__mro__[:16]
    )
    not_implemented = kind == "none" or any(
        cls.__module__ == "openhop_core.hardware.kiss_serial_wrapper"
        and cls.__name__ == "KissSerialWrapper"
        for cls in type(endpoint).__mro__[:16]
    )
    key = "_rf_caps" if frame else "modem_capabilities"
    mask = fields.get(key) if frame or modern_kiss else None
    valid = type(mask) is int and 0 <= mask < 2**32
    bits = mask if type(mask) is int else 0
    result = {}
    for index, name in enumerate(
        ("agc_reset_interval", "fem_rx_gain", "fem_tx_gain", "rx_boosted_gain")
    ):
        result[name] = {
            "support": "not_implemented"
            if not_implemented
            else (
                ("supported" if bits & (1 << index) else "not_advertised") if valid else "unknown"
            ),
            "basis": "driver-implementation"
            if not_implemented
            else ("driver-capability-cache" if valid else "not-cached"),
            "observed_at": None,
            "current_link_verified": False,
            "mcp_write_exposed": False,
        }
    if frame or modern_kiss:
        result["agc_reset_interval"]["configuration_limits"] = {
            "minimum": 0,
            "maximum": 3600 if frame else 1020,
            "step": 1 if frame else 4,
            "unit": "seconds",
        }
    return result


def _row(identifier, endpoint):
    endpoint = _unwrap(endpoint)
    kind = _backend(endpoint)
    supported = kind is not None and kind != "none"
    legacy_kiss = any(
        cls.__module__ == "openhop_core.hardware.kiss_serial_wrapper"
        and cls.__name__ == "KissSerialWrapper"
        for cls in type(endpoint).__mro__[:16]
    )
    configuration_only = (
        ["preamble_length", "tx_power"]
        if legacy_kiss
        else ["sync_word"]
        if kind in ("sx1262", "sx1262_ch341", "kiss")
        else []
    )
    sections = ("sx1262", "ch341") if kind == "sx1262_ch341" else (kind,)
    power = inspect.getattr_static(type(endpoint), "max_tx_power_dbm", None)
    power = power if supported and type(power) is int and 0 <= power <= 100 else None
    return {
        "radio_id": identifier,
        "radio_type": kind,
        "identity_basis": "loaded-driver-type" if kind else "unknown-driver",
        "rf_settings": {
            "fields": sorted(RF_FIELDS - set(configuration_only)) if supported else [],
            "configuration_only_fields": configuration_only,
            "legacy_update_fields": sorted(RF_FIELDS - {"preamble_length", "sync_word"})
            if supported
            else [],
            "save_requires_restart": True,
            "live_apply": False,
        },
        "add_definition_fields": {
            section: sorted(HARDWARE_FIELDS[section] - {"device_address", "serial"})
            for section in sections
            if supported and section in HARDWARE_FIELDS
        },
        "existing_hardware_edit": "replace-definition-required" if supported else "unavailable",
        "configuration_limits": _configuration_limits() if supported else {},
        "limits_basis": "mcp-input-validation-not-hardware-or-regulatory-approval",
        "hardware_limits": {
            "driver_max_tx_power_dbm": power,
            "frequency_range_hz": None,
            "radiated_power_dbm": None,
            "basis": "driver-declared-chip-limit" if power is not None else "not-reported",
        },
        "device_features": _device_features(endpoint, kind),
        "observations": {"hardware_rf_readback": None},
    }


def snapshot(daemon, *, radio_id=None, limit=20, cancel_event, deadline):
    """Describe bounded loaded radio implementations, not desired config or RF state."""
    _check(cancel_event, deadline)
    if type(limit) is not int or not 1 <= limit <= MAX_RADIOS:
        raise RuntimeReadError("invalid_arguments")
    if radio_id is not None and not _valid_id(radio_id):
        raise RuntimeReadError("invalid_arguments")
    endpoints, default, source = _topology(_fields(daemon))
    if radio_id is not None:
        if radio_id not in endpoints:
            raise RuntimeReadError("invalid_arguments")
        selected = [(radio_id, endpoints[radio_id])]
    else:
        selected = list(islice(endpoints.items(), limit))
    rows = []
    for identifier, endpoint in selected:
        _check(cancel_event, deadline)
        if not _valid_id(identifier):
            raise RuntimeReadError("unavailable")
        rows.append(_row(identifier, endpoint))
    return {
        "availability": "available" if rows else "unavailable",
        "topology_source": source,
        "default_radio_id": default,
        "requested_radio_id": radio_id,
        "radios": rows,
        "truncated": radio_id is None and len(endpoints) > len(rows),
    }
