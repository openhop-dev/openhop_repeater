"""SDK-free, credential-safe radio configuration inspection and transactions.

Saved radio configuration and the configuration loaded by this daemon are
separate. This module never constructs a radio or opens a modem connection.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import ipaddress
import json
import math
import re
import secrets
from pathlib import Path

import yaml

from repeater.config import (
    _merge_radio_entry,
    clear_other_enable_pin,
    validate_fabric_config,
    validate_register_patches,
)
from repeater.modem_config import normalize_modem_config
from repeater.radio_pending import (
    RADIO_CONFIG_KEYS,
    owned_radio_configuration,
    pending_radio_configuration,
    record_pending_radio_configuration,
    clear_pending_radio_configuration,
)

MAX_CONFIG_BYTES = 2 * 1024 * 1024
MAX_RADIOS = 32

RF_FIELDS = frozenset(
    {
        "frequency",
        "bandwidth",
        "spreading_factor",
        "coding_rate",
        "tx_power",
        "preamble_length",
        "sync_word",
    }
)
HARDWARE_FIELDS = {
    "sx1262": frozenset(
        {
            "bus_id",
            "cs_id",
            "cs_pin",
            "reset_pin",
            "busy_pin",
            "irq_pin",
            "txen_pin",
            "rxen_pin",
            "txled_pin",
            "rxled_pin",
            "en_pin",
            "en_pins",
            "use_dio3_tcxo",
            "dio3_tcxo_voltage",
            "use_dio2_rf",
            "is_waveshare",
            "gpio_chip",
            "use_gpiod_backend",
            "radio_timing_delay",
            "register_patch",
        }
    ),
    "ch341": frozenset(
        {"vid", "pid", "bus", "address", "device_address", "serial_number", "serial"}
    ),
    "kiss": frozenset({"port", "baud_rate"}),
    "modem_tcp": frozenset({"host", "port", "connect_timeout", "lbt_enabled", "lbt_max_attempts"}),
    "modem_usb": frozenset({"port", "baudrate", "lbt_enabled", "lbt_max_attempts"}),
}


class RadioConfigurationError(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _identifier(value):
    if (
        type(value) is not str
        or not value.strip()
        or len(value.encode("utf-8")) > 128
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise RadioConfigurationError("invalid_arguments")
    return value


def _host(value):
    if type(value) is not str or len(value) > 253:
        raise RadioConfigurationError("invalid_radio_configuration")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?", value):
            raise RadioConfigurationError("invalid_radio_configuration") from None
        return value.lower()


def _integer(value, minimum, maximum, *, hexadecimal=False):
    if type(value) is bool:
        raise RadioConfigurationError("invalid_radio_configuration")
    try:
        parsed = (
            int(value.strip(), 16)
            if hexadecimal and type(value) is str and value.strip().lower().startswith("0x")
            else int(value)
        )
    except (TypeError, ValueError, OverflowError):
        raise RadioConfigurationError("invalid_radio_configuration") from None
    if type(value) is float or not minimum <= parsed <= maximum:
        raise RadioConfigurationError("invalid_radio_configuration")
    return parsed


def read_saved_config(path):
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_CONFIG_BYTES + 1)
        if len(raw) > MAX_CONFIG_BYTES:
            raise RadioConfigurationError("configuration_too_large")
        value = yaml.safe_load(raw)
        if type(value) is not dict:
            raise RadioConfigurationError("configuration_unavailable")
        return value, raw
    except (OSError, ValueError, yaml.YAMLError):
        raise RadioConfigurationError("configuration_unavailable") from None


def _scalar_projection(section, fields):
    if type(section) is not dict:
        return {}
    result = {}
    for key in fields:
        value = section.get(key)
        if type(value) in (bool, int) or value is None and key in section:
            result[key] = value
        elif type(value) is float and math.isfinite(value):
            result[key] = value
        elif type(value) is str and len(value) <= 256:
            result[key] = value
        elif key == "en_pins" and type(value) is list and len(value) <= 32:
            if all(type(pin) is int for pin in value):
                result[key] = list(value)
    return result


def _canonical_radio_type(raw_type):
    radio_type = str(raw_type).strip().lower() if raw_type is not None else "none"
    return "kiss" if radio_type == "kiss-modem" else radio_type


def _fabric_mapping(configuration):
    fabric = configuration.get("fabric")
    if fabric is None:
        return {}
    if type(fabric) is not dict:
        raise RadioConfigurationError("invalid_fabric_configuration")
    return fabric


def radio_boards(configuration):
    config = normalize_modem_config(configuration, warn=False)
    entries = config.get("radios")
    if type(entries) is list and entries:
        if len(entries) > MAX_RADIOS:
            raise RadioConfigurationError("too_many_radios")
        try:
            if any(
                type(entry) is not dict
                or ("id" in entry and "radio_id" in entry and entry["id"] != entry["radio_id"])
                or type(entry.get("id") or entry.get("radio_id")) is not str
                for entry in entries
            ):
                raise RadioConfigurationError("invalid_radio_configuration")
            boards = [_merge_radio_entry(config, entry) for entry in entries]
        except (ValueError, TypeError, KeyError):
            raise RadioConfigurationError("invalid_radio_configuration") from None
        ids = [board["_radio_id"] for board in boards]
    else:
        fabric = _fabric_mapping(config)
        identifier = (
            (fabric.get("default_radio") or fabric.get("default_radio_id") or "radio0")
            if fabric.get("use_fabric")
            else "radio0"
        )
        ids, boards = [identifier], [config]
    if any(type(rid) is not str or not rid or len(rid) > 128 for rid in ids):
        raise RadioConfigurationError("invalid_radio_configuration")
    if len(set(ids)) != len(ids):
        raise RadioConfigurationError("invalid_radio_configuration")
    return config, ids, boards


def public_configuration(configuration):
    config, ids, boards = radio_boards(configuration)
    fabric = _fabric_mapping(config)
    default = fabric.get("default_radio") or fabric.get("default_radio_id") or ids[0]
    if default not in ids:
        raise RadioConfigurationError("invalid_radio_configuration")
    radios = []
    for identifier, board in zip(ids, boards):
        radio_type = _canonical_radio_type(board.get("radio_type"))
        radio = {
            "id": identifier,
            "radio_type": radio_type,
            "radio": _scalar_projection(board.get("radio"), RF_FIELDS),
        }
        for section in ("sx1262", "ch341") if radio_type.startswith("sx1262") else (radio_type,):
            if section in HARDWARE_FIELDS and type(board.get(section)) is dict:
                radio[section] = _scalar_projection(board[section], HARDWARE_FIELDS[section])
                if section == "modem_tcp" and "host" in radio[section]:
                    _host(radio[section]["host"])
        if radio_type == "modem_tcp":
            radio["credential_present"] = bool((board.get("modem_tcp") or {}).get("token"))
        radios.append(radio)
    return {
        "radios": radios,
        "default_radio_id": default,
        "fabric": {
            "use_fabric": bool(config.get("radios") or fabric.get("use_fabric", False)),
            "tx_mode": str(fabric.get("tx_mode") or "default").strip().lower(),
            "repeat_on_ingress": fabric.get("repeat_on_ingress", False),
            "origin_tx": str(fabric.get("origin_tx", fabric.get("local_tx_mode")) or "default")
            .strip()
            .lower(),
        },
    }


class RadioTopologyService:
    def __init__(self, daemon):
        self.daemon = daemon
        self.manager = getattr(daemon, "config_manager", None)
        self._loaded = copy.deepcopy(daemon.config)
        # An opaque, process-local MAC is not an offline password/config hash.
        self._revision_key = secrets.token_bytes(32)

    def _saved(self):
        if self.manager is None:
            raise RadioConfigurationError("configuration_unavailable")
        # Native calls hold the shared configuration lock. Observe supported
        # owner edits made since service construction, then freeze this basis
        # for the entire native pending interval (including uncertain saves).
        # It remains a daemon configuration snapshot, not hardware readback.
        if pending_radio_configuration(self.manager.config_path) is None:
            self._loaded = copy.deepcopy(self.daemon.config)
        return read_saved_config(self.manager.config_path)

    def revision(self, raw):
        return "radio-config-" + hmac.new(self._revision_key, raw, hashlib.sha256).hexdigest()

    def _restart_required(self, saved):
        # Compare privately: redacted projections deliberately hide rotations of
        # a modem credential, but those still need a new connection after restart.
        return owned_radio_configuration(normalize_modem_config(saved, warn=False)) != (
            owned_radio_configuration(normalize_modem_config(self._loaded, warn=False))
        )

    def snapshot(self):
        saved, raw = self._saved()
        desired, loaded = public_configuration(saved), public_configuration(self._loaded)
        return {
            "revision": self.revision(raw),
            "saved": desired,
            "loaded": loaded,
            "restart_required": self._restart_required(saved),
            "loaded_basis": "daemon-configuration-not-hardware-readback",
            "connections": self._connection_sources(saved)[0],
        }

    def _connection_sources(self, configuration):
        config, ids, boards = radio_boards(configuration)
        candidates = [("saved TCP defaults", config.get("modem_tcp"))]
        candidates.extend(
            (identifier, board.get("modem_tcp"))
            for identifier, board in zip(ids, boards)
            if board.get("radio_type") == "modem_tcp"
        )
        public, private = [], {}
        for label, connection in candidates:
            if type(connection) is not dict or not connection.get("host"):
                continue
            try:
                host = _host(connection["host"])
                port = _integer(connection.get("port", 5055), 1, 65535)
            except RadioConfigurationError:
                # Unused malformed defaults are not a usable credential source.
                continue
            token = connection.get("token")
            if token is not None and (type(token) is not str or len(token) > 4096):
                continue
            material = b"tcp-connection\0" + json.dumps([host, port, token]).encode()
            reference = (
                "tcp-connection-"
                + hmac.new(
                    self._revision_key,
                    material,
                    hashlib.sha256,
                ).hexdigest()
            )
            if reference in private:
                continue
            private[reference] = copy.deepcopy(connection)
            public.append(
                {
                    "ref": reference,
                    "label": label,
                    "radio_type": "modem_tcp",
                    "host": host,
                    "port": port,
                    "credential_present": bool(token),
                }
            )
        return public, private

    @staticmethod
    def _fabric_section(candidate, *, create=False):
        fabric = candidate.get("fabric")
        if fabric is None:
            if create:
                fabric = {}
                candidate["fabric"] = fabric
                return fabric
            return {}
        if type(fabric) is not dict:
            raise RadioConfigurationError("invalid_fabric_configuration")
        return fabric

    @staticmethod
    def _entries(candidate):
        if type(candidate.get("radios")) is list and candidate["radios"]:
            candidate["radios"] = copy.deepcopy(candidate["radios"])
            return candidate["radios"]
        _, ids, boards = radio_boards(candidate)
        entries = []
        for identifier, board in zip(ids, boards):
            entry = {"id": identifier, "radio_type": board.get("radio_type")}
            for section in ("radio", *HARDWARE_FIELDS):
                if section in board:
                    entry[section] = copy.deepcopy(board[section])
            entries.append(entry)
        candidate["radios"] = entries
        candidate["fabric"] = copy.deepcopy(_fabric_mapping(candidate))
        candidate["fabric"]["default_radio"] = ids[0]
        candidate["fabric"].pop("default_radio_id", None)
        return entries

    @staticmethod
    def _validate(candidate):
        try:
            validate_register_patches(candidate)
        except ValueError:
            raise RadioConfigurationError("invalid_radio_configuration") from None
        _, ids, boards = radio_boards(candidate)
        view = public_configuration(candidate)
        endpoints = set()
        for board in boards:
            air = board.get("radio") or {}
            if "bandwidth" in air and _integer(air["bandwidth"], 7800, 500000) not in (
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
            ):
                raise RadioConfigurationError("invalid_radio_configuration")
            kind = _canonical_radio_type(board.get("radio_type"))
            if kind in ("none", "null", "disabled", "off", "no_radio", ""):
                continue
            if kind not in ("sx1262", "sx1262_ch341", "kiss", "modem_tcp", "modem_usb"):
                raise RadioConfigurationError("invalid_radio_configuration")
            if kind == "modem_tcp":
                connection = board.get("modem_tcp") or {}
                endpoint = (
                    "tcp",
                    _host(connection.get("host")),
                    _integer(connection.get("port", 5055), 1, 65535),
                )
            elif kind in ("kiss", "modem_usb"):
                connection = board.get(kind) or {}
                port = connection.get("port")
                if (
                    type(port) is not str
                    or len(port) > 256
                    or ".." in port
                    or not re.fullmatch(
                        r"(?:/dev/(?:tty[^\s/]*|serial/by-(?:id|path)/[^\s/]+)|COM[1-9][0-9]{0,3})",
                        port,
                    )
                ):
                    raise RadioConfigurationError("invalid_radio_configuration")
                endpoint = ("serial", port)
            else:
                hardware = board.get("sx1262") or {}
                # Unlike TCP/USB/KISS factories, the SX1262 factory has no RF
                # defaults: it indexes every one of these effective fields.
                # Validate inherited input without constructing any driver.
                if any(
                    air.get(key) is None
                    for key in (
                        "frequency",
                        "tx_power",
                        "spreading_factor",
                        "bandwidth",
                        "coding_rate",
                        "preamble_length",
                    )
                ):
                    raise RadioConfigurationError("invalid_radio_configuration")
                for key in (
                    "bus_id",
                    "cs_id",
                    "cs_pin",
                    "reset_pin",
                    "busy_pin",
                    "irq_pin",
                    "txen_pin",
                    "rxen_pin",
                ):
                    _integer(hardware.get(key), -1, 4095, hexadecimal=True)
                endpoint = (
                    "spi",
                    *(
                        _integer(hardware[key], -1, 4095, hexadecimal=True)
                        for key in ("bus_id", "cs_id", "cs_pin")
                    ),
                )
                if kind == "sx1262_ch341":
                    adapter = board.get("ch341") or {}
                    if not adapter:
                        raise RadioConfigurationError("invalid_radio_configuration")
                    selectors = []
                    for key, alias, default, maximum in (
                        ("vid", "vid", 0x1A86, 65535),
                        ("pid", "pid", 0x5512, 65535),
                        ("bus", "bus", None, 255),
                        ("address", "device_address", None, 255),
                    ):
                        value = adapter.get(key, adapter.get(alias, default))
                        selectors.append(
                            None
                            if value is None
                            else _integer(
                                value,
                                0,
                                maximum,
                                hexadecimal=True,
                            )
                        )
                    serial = adapter.get("serial_number") or adapter.get("serial")
                    if serial is not None and type(serial) is not str:
                        raise RadioConfigurationError("invalid_radio_configuration")
                    endpoint = ("ch341", *selectors, serial.strip() or None if serial else None)
            if endpoint in endpoints:
                raise RadioConfigurationError("duplicate_radio_endpoint")
            endpoints.add(endpoint)
        try:
            validate_fabric_config(candidate)
        except (ValueError, TypeError, KeyError):
            raise RadioConfigurationError("invalid_fabric_configuration") from None
        if view["default_radio_id"] not in ids:
            raise RadioConfigurationError("invalid_radio_configuration")
        return view

    def _propose(self, saved, operations):
        if type(operations) is not list or not 1 <= len(operations) <= 16:
            raise RadioConfigurationError("invalid_arguments")
        candidate = copy.deepcopy(saved)
        # Detach edited YAML anchors from unrelated operator mappings.
        for key in RADIO_CONFIG_KEYS:
            if key in candidate:
                candidate[key] = copy.deepcopy(candidate[key])
        if operations == [{"action": "restore_loaded"}]:
            for key in RADIO_CONFIG_KEYS:
                candidate.pop(key, None)
                if key in self._loaded:
                    candidate[key] = copy.deepcopy(self._loaded[key])
            return candidate, self._validate(candidate), ["restore_loaded"]
        structural = bool(candidate.get("radios")) or any(
            op.get("action") in ("add", "remove", "rename", "configure_fabric")
            for op in operations
            if type(op) is dict
        )
        entries = self._entries(candidate) if structural else None
        changes = []
        for operation in operations:
            if type(operation) is not dict:
                raise RadioConfigurationError("invalid_arguments")
            action = operation.get("action")
            _, ids, boards = radio_boards(candidate)
            if action == "add":
                if set(operation) - {
                    "action",
                    "id",
                    "radio_type",
                    "radio",
                    "connection_ref",
                    *HARDWARE_FIELDS,
                }:
                    raise RadioConfigurationError("invalid_arguments")
                identifier = _identifier(operation.get("id"))
                if identifier in ids or len(ids) >= MAX_RADIOS:
                    raise RadioConfigurationError("invalid_arguments")
                kind = operation.get("radio_type")
                if kind not in ("sx1262", "sx1262_ch341", "kiss", "modem_tcp", "modem_usb", "none"):
                    raise RadioConfigurationError("invalid_arguments")
                entry = {"id": identifier, "radio_type": kind}
                for section in ("radio", *HARDWARE_FIELDS):
                    if section in operation:
                        if type(operation[section]) is not dict:
                            raise RadioConfigurationError("invalid_arguments")
                        allowed = RF_FIELDS if section == "radio" else HARDWARE_FIELDS[section]
                        if set(operation[section]) - allowed:
                            raise RadioConfigurationError("invalid_arguments")
                        entry[section] = copy.deepcopy(operation[section])
                        if section == "sx1262":
                            clear_other_enable_pin(entry[section], operation[section])
                if "connection_ref" in operation:
                    reference = operation["connection_ref"]
                    sources = self._connection_sources(saved)[1]
                    if kind != "modem_tcp" or reference not in sources:
                        raise RadioConfigurationError("invalid_connection_reference")
                    source = sources[reference]
                    connection = {**source, **entry.get("modem_tcp", {})}
                    if (
                        _host(connection.get("host")),
                        _integer(connection.get("port", 5055), 1, 65535),
                    ) != (_host(source.get("host")), _integer(source.get("port", 5055), 1, 65535)):
                        raise RadioConfigurationError("credential_endpoint_mismatch")
                    entry["modem_tcp"] = connection
                elif kind == "modem_tcp":
                    # A different modem must never inherit the default's token.
                    entry.setdefault("modem_tcp", {})["token"] = ""  # nosec B105 - no credential
                entries.append(entry)
                changes.append("add:" + identifier)
            elif action == "update":
                patch = operation.get("radio")
                if (
                    set(operation) != {"action", "id", "radio"}
                    or operation.get("id") not in ids
                    or type(patch) is not dict
                    or not patch
                    or set(patch) - RF_FIELDS
                ):
                    raise RadioConfigurationError("invalid_arguments")
                fabric = self._fabric_section(candidate)
                default = fabric.get("default_radio") or fabric.get("default_radio_id") or ids[0]
                if entries is not None and operation["id"] == default:
                    # The legacy root remains the default RF view. Freeze the
                    # other radios before changing values they could inherit.
                    for index, entry in enumerate(entries):
                        entry["radio"] = copy.deepcopy(boards[index].get("radio") or {})
                    candidate["radio"] = copy.deepcopy(candidate.get("radio") or {})
                    candidate["radio"].update(patch)
                target = entries[ids.index(operation["id"])] if entries is not None else candidate
                target["radio"] = copy.deepcopy(
                    boards[ids.index(operation["id"])].get("radio") or {}
                )
                target["radio"].update(patch)
                changes.append("update:" + operation["id"])
            elif action == "remove":
                if (
                    set(operation) != {"action", "id"}
                    or operation.get("id") not in ids
                    or len(ids) <= 1
                ):
                    raise RadioConfigurationError("invalid_arguments")
                entries.pop(ids.index(operation["id"]))
                changes.append("remove:" + operation["id"])
            elif action == "rename":
                if set(operation) != {"action", "id", "new_id"} or operation.get("id") not in ids:
                    raise RadioConfigurationError("invalid_arguments")
                previous = operation["id"]
                replacement = _identifier(operation.get("new_id"))
                if replacement in ids and replacement != previous:
                    raise RadioConfigurationError("invalid_arguments")
                entry = entries[ids.index(previous)]
                for key in ("id", "radio_id"):
                    if key in entry:
                        entry[key] = replacement
                fabric = self._fabric_section(candidate)
                for key in ("default_radio", "default_radio_id"):
                    if fabric.get(key) == previous:
                        fabric[key] = replacement
                changes.append("rename:" + previous + ":" + replacement)
            elif action == "set_default":
                if set(operation) != {"action", "id"} or operation.get("id") not in ids:
                    raise RadioConfigurationError("invalid_arguments")
                if entries is None:
                    continue
                fabric = self._fabric_section(candidate, create=True)
                fabric["default_radio"] = operation["id"]
                fabric.pop("default_radio_id", None)
                changes.append("default:" + operation["id"])
            elif action == "configure_fabric":
                settings = operation.get("settings")
                if (
                    set(operation) != {"action", "settings"}
                    or type(settings) is not dict
                    or not settings
                    or set(settings) - {"tx_mode", "repeat_on_ingress", "origin_tx"}
                ):
                    raise RadioConfigurationError("invalid_arguments")
                fabric = self._fabric_section(candidate, create=True)
                fabric.update(settings)
                if "origin_tx" in settings:
                    fabric.pop("local_tx_mode", None)
                changes.append("fabric")
            else:
                raise RadioConfigurationError("invalid_arguments")
        proposed = self._validate(candidate)
        return candidate, proposed, changes

    def preview(self, operations):
        saved, raw = self._saved()
        candidate, proposed, changes = self._propose(saved, operations)
        return {
            "revision": self.revision(raw),
            "proposed": proposed,
            "changes": changes,
            "restart_required": self._restart_required(candidate),
        }

    def update_rf(self, settings, identifier, before_commit):
        saved, raw = self._saved()
        if identifier not in radio_boards(saved)[1]:
            raise RadioConfigurationError("configuration_changed")
        return self.apply(
            [{"action": "update", "id": identifier, "radio": settings}],
            self.revision(raw),
            before_commit,
        )

    def apply(self, operations, expected_revision, before_commit):
        from repeater.web.radio_lease import RadioLeaseError, radio_operation

        try:
            with radio_operation(self.daemon):
                return self._apply(operations, expected_revision, before_commit)
        except RadioLeaseError as exc:
            raise RadioConfigurationError(exc.code) from exc

    def _apply(self, operations, expected_revision, before_commit):
        saved, raw = self._saved()
        if (
            type(expected_revision) is not str
            or len(expected_revision) > 128
            or not hmac.compare_digest(expected_revision, self.revision(raw))
        ):
            raise RadioConfigurationError("configuration_changed")
        candidate, proposed, changes = self._propose(saved, operations)
        # The shared configuration lock is held by the runtime. Recheck
        # cancellation, deadline and persisted token authority at the commit.
        before_commit()
        ok = self.manager._persist_config(
            candidate,
            normalize_modem=False,
            preserve_pending_radio=False,
        )
        result = {
            "status": "saved" if ok else "failed",
            "saved": bool(ok),
            "applied": False,
            "restart_required": bool(ok),
            "scheduled": False,
            "error_code": None if ok else "save_failed",
            "revision": None,
            "configuration": None,
            "changes": changes,
        }
        if not ok:
            return result
        record_pending_radio_configuration(self.manager, self._loaded)
        try:
            observed, observed_raw = self._saved()
            if owned_radio_configuration(observed) != owned_radio_configuration(candidate):
                raise RadioConfigurationError("configuration_changed")
        except RadioConfigurationError:
            result.update(status="unknown", error_code="save_unconfirmed")
            return result
        result.update(
            revision=self.revision(observed_raw),
            configuration=proposed,
            restart_required=self._restart_required(observed),
        )
        if owned_radio_configuration(observed) == owned_radio_configuration(self._loaded):
            clear_pending_radio_configuration(self.manager)
        return result
