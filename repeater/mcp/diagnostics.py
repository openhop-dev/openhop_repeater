"""Bounded, cache-only radio diagnostics; never probe or configure hardware."""

import inspect
import math
import time
from collections import OrderedDict
from datetime import datetime, timezone
from itertools import islice
from types import GetSetDescriptorType, MemberDescriptorType

from repeater.data_acquisition.sqlite_handler import MonitoringStorageError, SQLiteHandler

from .models import RuntimeReadError, utc_string


MAX_RADIOS = 64
EGRESS_ROW_LIMIT = 10000


def _finite(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


def _valid_id(value):
    if type(value) is not str or not 0 < len(value) <= 128:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _check(cancel_event, deadline):
    if not _finite(deadline):
        raise RuntimeReadError("invalid_arguments")
    if cancel_event.is_set():
        raise RuntimeReadError("cancelled")
    if time.monotonic() >= deadline:
        raise RuntimeReadError("timeout")


def _fields(value) -> dict:
    """Read stored instance fields without invoking properties or __getattr__."""
    try:
        descriptor = inspect.getattr_static(value, "__dict__")
        if type(descriptor) not in (GetSetDescriptorType, MemberDescriptorType):
            return {}
        fields = object.__getattribute__(value, "__dict__")
    except (AttributeError, TypeError):
        return {}
    return fields if type(fields) is dict else {}


def _unwrap(radio):
    for _ in range(4):
        nested = _fields(radio).get("_radio")
        if nested is None or nested is radio:
            break
        radio = nested
    return radio


def _topology(daemon_fields) -> tuple[dict, str | None, str]:
    root = _unwrap(_fields(daemon_fields.get("dispatcher")).get("radio"))
    root_fields = _fields(root)
    fabric_fields = root_fields if "_radios" in root_fields else _fields(root_fields.get("fabric"))
    registered = fabric_fields.get("_radios")
    if isinstance(registered, dict) and type(registered) in (dict, OrderedDict):
        default = fabric_fields.get("_default_radio_id")
        if type(default) is not str or default not in registered:
            default = next(iter(registered), None)
        return registered, default if _valid_id(default) else None, "dispatcher-fabric"
    meta = daemon_fields.get("radio_stack_meta")
    meta = meta if type(meta) is dict else {}
    identifiers = meta.get("radio_ids")
    if root is not None and "fabric" not in root_fields and "_radios" not in root_fields:
        identifier = "radio0"
        if type(identifiers) is list and len(identifiers) == 1 and _valid_id(identifiers[0]):
            identifier = identifiers[0]
        return {identifier: root}, identifier, "dispatcher-single"
    if type(identifiers) is list:
        # Boot metadata names what was built, not what is alive. Keep its input
        # bounded too; never reconstruct endpoint identity from desired config.
        entries = {}
        for identifier in islice(identifiers, MAX_RADIOS + 1):
            if not _valid_id(identifier) or identifier in entries:
                raise RuntimeReadError("unavailable")
            entries[identifier] = None
        default = meta.get("default_radio")
        if type(default) is not str or default not in entries:
            default = None
        return entries, default, "boot-metadata"
    return {}, None, "unavailable"


def _boolean(value):
    return value if type(value) is bool else None


def _count(value):
    return value if type(value) is int and 0 <= value <= 2**63 - 1 else None


def _driver(endpoint):
    """Fixed public identities only; never export arbitrary module/class text."""
    identity = (type(endpoint).__module__, type(endpoint).__name__)
    known = {
        ("openhop_core.hardware.tcp_radio", "TCPLoRaRadio"): "modem_tcp",
        ("openhop_core.hardware.usb_radio", "USBLoRaRadio"): "modem_usb",
        ("openhop_core.hardware.kiss_modem_wrapper", "KissModemWrapper"): "kiss",
        ("openhop_core.hardware.kiss_serial_wrapper", "KissSerialWrapper"): "kiss",
        ("openhop_core.hardware.sx1262_wrapper", "SX1262Radio"): "sx1262",
        ("repeater.config", "NullRadio"): "none",
    }
    kind = known.get(identity)
    transport = _fields(endpoint).get("_spi_transport")
    if kind == "sx1262" and (type(transport).__module__, type(transport).__name__) == (
        "openhop_core.hardware.transports.ch341_spi_transport",
        "CH341SPITransport",
    ):
        kind = "sx1262_ch341"
    return {
        "radio_type": kind,
        "implementation": identity[1] if kind is not None else None,
        "basis": "loaded-driver-type" if kind is not None else "unknown-driver",
    }


def _connection(fields, driver):
    connected = _boolean(fields.get("is_connected"))
    basis = "is_connected-cache" if connected is not None else "not-cached"
    if connected is None:
        connected = _boolean(_fields(fields.get("_connected_event")).get("_flag"))
        if connected is not None:
            basis = "connected-event-cache"
    transport_open, transport_basis = None, "not-cached"
    if "_sock" in fields:
        if fields["_sock"] is None:
            transport_open, transport_basis = False, "tcp-socket-absent"
        else:
            # TCP stores the socket before connect/AUTH/configuration complete.
            # Its mere presence must never become a readiness assertion.
            transport_basis = "tcp-socket-present-unverified"
    else:
        serial_key = "_serial" if "_serial" in fields else "serial_conn"
        if serial_key in fields:
            serial = fields[serial_key]
            if serial is None:
                transport_open, transport_basis = False, "serial-handle-absent"
            else:
                transport_open = _boolean(_fields(serial).get("is_open"))
                transport_basis = "serial-instance-cache"
    if driver["radio_type"] in ("sx1262", "sx1262_ch341"):
        transport = fields.get("_spi_transport")
        if (type(transport).__module__, type(transport).__name__) in (
            ("openhop_core.hardware.transports.ch341_spi_transport", "CH341SPITransport"),
            ("openhop_core.hardware.transports.spidev_transport", "SPIDevTransport"),
        ):
            # This is only a handle-open cache, never evidence of chip health.
            transport_open = _boolean(_fields(transport).get("_is_open"))
            transport_basis = "spi-handle-cache"
    known = driver["radio_type"] in ("modem_tcp", "modem_usb", "kiss", "sx1262", "sx1262_ch341")
    reconnecting = _boolean(fields.get("_rf_reconnecting")) if known else None
    reconnecting_basis = "rf-reconnecting-cache"
    if known and reconnecting is None:
        reconnecting = _boolean(_fields(fields.get("_reconnecting_event")).get("_flag"))
        reconnecting_basis = "reconnecting-event-cache"
    shutting_down = _boolean(fields.get("_shutting_down")) if known else None
    configured = _boolean(fields.get("is_configured")) if known else None
    kiss_mode_active = (
        _boolean(fields.get("kiss_mode_active"))
        if driver["implementation"] == "KissSerialWrapper"
        else None
    )
    reason, reason_basis = "readiness_unknown", "not-cached"
    if known:
        if shutting_down is True:
            reason, reason_basis = "shutting_down", "shutting-down-cache"
        elif reconnecting is True:
            reason, reason_basis = "reconnecting", reconnecting_basis
        elif _boolean(fields.get("_degraded")) is True:
            reason, reason_basis = "link_degraded", "degraded-cache"
        elif _boolean(fields.get("_initialized")) is False:
            reason, reason_basis = "initialization_incomplete", "initialized-cache"
        elif configured is False:
            reason, reason_basis = "initialization_incomplete", "configured-cache"
        elif kiss_mode_active is False:
            reason, reason_basis = "initialization_incomplete", "kiss-mode-cache"
        elif transport_open is False:
            reason, reason_basis = "transport_closed", transport_basis
        elif connected is False:
            reason, reason_basis = "disconnected", basis
        elif driver["radio_type"] == "modem_tcp":
            reason_basis = "tcp-auth-not-cached"
        else:
            reason_basis = "connection-cache-no-current-health"
    return {
        "connected": connected,
        "connected_basis": basis,
        "degraded": _boolean(fields.get("_degraded")),
        "transport_open": transport_open,
        "transport_basis": transport_basis,
        # Current TCP Core retains no independent AUTH-accepted flag. Never
        # derive one from token presence, begin(), _initialized or socket state.
        "auth_ready": None,
        "auth_basis": "not-cached",
        "auth_state": "not_applicable"
        if driver["radio_type"] in ("modem_usb", "kiss", "sx1262", "sx1262_ch341")
        else "unknown",
        "configured": configured,
        "kiss_mode_active": kiss_mode_active,
        "shutting_down": shutting_down,
        "reconnecting": reconnecting,
        "reason_code": reason,
        "reason_basis": reason_basis,
        # A diagnostic read is not a producer-observed connection transition.
        "changed_at": None,
        "age_seconds": None,
    }


def _noise_floor(noise, observation):
    result = {
        "dbm": noise if _finite(noise) else None,
        "observed_at": None,
        "age_seconds": None,
        "basis": "sampler-cache-time-unknown",
    }
    if type(observation) is not dict or not all(
        _finite(observation.get(key)) for key in ("dbm", "observed_at", "observed_monotonic")
    ):
        return result
    try:
        observed_at = utc_string(datetime.fromtimestamp(observation["observed_at"], timezone.utc))
    except (ValueError, OverflowError, OSError):
        return result
    age = time.monotonic() - observation["observed_monotonic"]
    return {
        # Value and both clocks come from one accepted, detached producer record.
        "dbm": observation["dbm"],
        "observed_at": observed_at,
        "age_seconds": age if _finite(age) and age >= 0 else None,
        "basis": "accepted-sampler-cache",
    }


def _cached_runtime(endpoint, noise, observation=None):
    endpoint = _unwrap(endpoint)
    fields = _fields(endpoint)
    null_radio = (
        type(endpoint).__module__ == "repeater.config" and type(endpoint).__name__ == "NullRadio"
    )
    available = bool(fields) and not null_radio
    basis = "instance-cache" if available else "cache-unavailable"
    if endpoint is None:
        basis = "boot-metadata-only"
    elif null_radio:
        basis = "null-radio"
    stats = fields.get("stats")
    stats = stats if type(stats) is dict else {}
    driver = _driver(endpoint)
    connection = _connection(fields, driver)
    if not available:
        connection.update(reason_code="cache_unavailable", reason_basis=basis)
    return {
        "availability": "available" if available else "unavailable",
        "basis": basis,
        "observed_at": None,
        "driver": driver,
        "initialized": _boolean(fields.get("_initialized")),
        "connection": connection,
        "noise_floor": _noise_floor(noise, observation),
        "counters": {
            "rx": _count(fields.get("_rx_count", stats.get("rx_packets"))),
            "tx": _count(fields.get("_tx_count", stats.get("tx_packets"))),
            "driver_crc_errors": _count(fields.get("crc_error_count")),
        },
    }


def snapshot(
    daemon,
    *,
    radio_id=None,
    limit=20,
    start_timestamp: float,
    end_timestamp: float,
    cancel_event,
    deadline,
) -> dict:
    """Project loaded endpoints and cached observations on the owned worker."""
    _check(cancel_event, deadline)
    if type(limit) is not int or not 1 <= limit <= MAX_RADIOS:
        raise RuntimeReadError("invalid_arguments")
    if radio_id is not None and not _valid_id(radio_id):
        raise RuntimeReadError("invalid_arguments")
    if (
        not _finite(start_timestamp)
        or not _finite(end_timestamp)
        or not 0 < end_timestamp - start_timestamp <= 604800
    ):
        raise RuntimeReadError("invalid_arguments")
    try:
        window = {
            "start_time": utc_string(datetime.fromtimestamp(start_timestamp, timezone.utc)),
            "end_time": utc_string(datetime.fromtimestamp(end_timestamp, timezone.utc)),
            "bounds": "[start,end)",
        }
    except (ValueError, OverflowError, OSError):
        raise RuntimeReadError("invalid_arguments") from None
    daemon_fields = _fields(daemon)
    endpoints, default_id, topology_source = _topology(daemon_fields)
    if radio_id is not None:
        if radio_id not in endpoints:
            raise RuntimeReadError("invalid_arguments")
        selected = [(radio_id, endpoints[radio_id])]
    else:
        selected = list(islice(endpoints.items(), limit))
    handler_fields = _fields(daemon_fields.get("repeater_handler"))
    noise = handler_fields.get("_cached_noise_floor_by_radio")
    noise = noise if type(noise) is dict else {}
    observations = handler_fields.get("_cached_noise_floor_observations")
    observations = observations if type(observations) is dict else {}
    rows = []
    for identifier, endpoint in selected:
        _check(cancel_event, deadline)
        if not _valid_id(identifier):
            raise RuntimeReadError("unavailable")
        rows.append(
            {
                "radio_id": identifier,
                "runtime": _cached_runtime(
                    endpoint,
                    handler_fields.get("_cached_noise_floor")
                    if len(endpoints) == 1 and topology_source != "boot-metadata"
                    else noise.get(identifier),
                    observations.get(None if topology_source == "dispatcher-single" else identifier)
                    if topology_source != "boot-metadata"
                    else None,
                ),
                "egress": {"availability": "unavailable", "error_code": "unavailable"},
            }
        )
    storage = handler_fields.get("storage")
    store = (
        storage if isinstance(storage, SQLiteHandler) else _fields(storage).get("sqlite_handler")
    )
    history = {
        "availability": "unavailable",
        "basis": "physical-egress-records",
        "collection_policy": "multi-radio-only",
        "error_code": "unavailable",
        "rows_considered": None,
        "row_limit": EGRESS_ROW_LIMIT,
        "truncated": False,
        "unattributed_rows": "excluded",
        "counts_scope": "unavailable",
    }
    if isinstance(store, SQLiteHandler) and rows:
        try:
            recorded = store.get_monitoring_radio_egress(
                radio_ids=[row["radio_id"] for row in rows],
                start_timestamp=start_timestamp,
                end_timestamp=end_timestamp,
                row_limit=EGRESS_ROW_LIMIT,
                cancel_event=cancel_event,
                deadline=deadline,
            )
        except MonitoringStorageError as error:
            raise RuntimeReadError(error.code) from None
        except Exception:
            raise RuntimeReadError("unavailable") from None
        history.update(
            availability="available",
            error_code=None,
            rows_considered=recorded["rows_considered"],
            truncated=recorded["truncated"],
            counts_scope="latest-bounded-rows" if recorded["truncated"] else "selected-window",
        )
        for row in rows:
            egress = recorded["radios"][row["radio_id"]]
            # Earlier multi-radio records still count after a topology change.
            if not egress["local_send_count"] and (
                len(endpoints) == 1 or topology_source == "boot-metadata"
            ):
                row["egress"] = {
                    "availability": "unavailable",
                    "reason": "current-topology-unknown"
                    if topology_source == "boot-metadata"
                    else "current-topology-single-radio",
                }
                continue
            timestamp = egress.pop("last_timestamp")
            egress["last_time"] = (
                utc_string(datetime.fromtimestamp(timestamp, timezone.utc))
                if timestamp is not None
                else None
            )
            egress["availability"] = "available"
            egress["counts_complete"] = not recorded["truncated"]
            row["egress"] = egress
    _check(cancel_event, deadline)
    return {
        "topology_source": topology_source,
        "availability": "available"
        if any(row["runtime"]["availability"] == "available" for row in rows)
        else "unavailable",
        "default_radio_id": default_id,
        "requested_radio_id": radio_id,
        "window": window,
        "history": history,
        "radios": rows,
        "truncated": history["truncated"] or radio_id is None and len(endpoints) > len(rows),
    }
