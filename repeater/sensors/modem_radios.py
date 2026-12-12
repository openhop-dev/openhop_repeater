"""Fixed openHop modem radio fields. Never walk arbitrary arrays or export client IPs."""

from __future__ import annotations

import math
from collections.abc import Callable
from ipaddress import IPv4Address
from typing import Any

MAX_RADIOS = 4  # Firmware TCPServer::MAX_RADIOS. IDs do not compact on disable.
_STATES = ("RX/Idle", "Busy", "Standby", "Disabled", "Unavailable", "Error")
# Relative source path -> operator label, unit, kind, category.
_FIELDS = {
    "tcp_port": ("TCP port", None, "number", "configuration"),
    "present": ("Present", None, "boolean", "status"),
    "enabled": ("Enabled", None, "boolean", "status"),
    "ready": ("Ready", None, "boolean", "status"),
    "tx_ready": ("TX ready", None, "boolean", "status"),
    "busy": ("Busy", None, "boolean", "status"),
    "client_connected": ("Client connected", None, "boolean", "status"),
    "radio/standby": ("Standby", None, "boolean", "status"),
    "radio/auto_cad_enabled": ("Auto CAD", None, "boolean", "configuration"),
    "radio/frequency_hz": ("Frequency", "Hz", "number", "configuration"),
    "radio/frequency_mhz": ("Frequency", "MHz", "number", "configuration"),
    "radio/bandwidth_hz": ("Bandwidth", "Hz", "number", "configuration"),
    "radio/bandwidth_khz": ("Bandwidth", "kHz", "number", "configuration"),
    "radio/spreading_factor": ("Spreading factor", None, "number", "configuration"),
    "radio/coding_rate": ("Coding rate", None, "number", "configuration"),
    "radio/tx_power_dbm": ("TX power", "dBm", "number", "configuration"),
    "radio/syncword_value": ("Sync word", None, "number", "configuration"),
    "radio/preamble_len": ("Preamble length", None, "number", "configuration"),
    "counters/rx_packets": ("RX packets", None, "number", "diagnostic"),
    "counters/tx_packets": ("TX packets", None, "number", "diagnostic"),
    "counters/crc_errors": ("CRC errors", None, "number", "diagnostic"),
    "counters/last_rssi_dbm": ("Last RSSI", "dBm", "number", "measurement"),
    "counters/last_snr_db": ("Last SNR", "dB", "number", "measurement"),
    "counters/noise_floor_dbm": ("Noise floor", "dBm", "number", "measurement"),
}
_PRIMARY_NAMES = {"standby": "radio_standby", "preamble_len": "preamble_length"}


def index_radios(rows: Any) -> dict[int, dict]:
    """Reject ambiguous identities instead of assigning another radio's counters."""
    if not isinstance(rows, list) or len(rows) > MAX_RADIOS:
        return {}
    slots = {}
    for row in rows:
        index = row.get("id") if isinstance(row, dict) else None
        if type(index) is not int or not 0 <= index < MAX_RADIOS or index in slots:
            return {}
        slots[index] = row
    return slots


def supplement_radios(slots: dict[int, dict], response: Any) -> dict[int, dict]:
    """Keep one stats snapshot authoritative, filling only absent fields by ID."""
    extra = index_radios(response)
    if not slots:
        return extra
    if slots.keys() != extra.keys():
        return slots
    merged = {}
    for index, row in slots.items():
        other = extra[index]
        merged[index] = other | row
        for group in ("radio", "counters"):
            if isinstance(other.get(group), dict) and isinstance(row.get(group), dict):
                merged[index][group] = other[group] | row[group]
    return merged


def _connected(row: dict) -> bool | None:
    if "connected_client_ip" not in row:
        return None
    address = row["connected_client_ip"]
    if address is None:
        return False
    if not isinstance(address, str):
        return None
    try:
        return not IPv4Address(address).is_unspecified
    except ValueError:
        return None


def validate_bank(response: Any, slots: dict[int, dict]) -> list[int] | None:
    """None is unknown, [] is explicitly unsupported. Never compact an active bank."""
    if not isinstance(response, dict):
        return None
    ports = response.get("tcp_ports")
    if response.get("supported") is False and ports == []:
        return []
    if response.get("supported") is not True or not isinstance(ports, list):
        return None
    if not 2 <= len(ports) <= MAX_RADIOS or set(slots) != set(range(len(ports))):
        return None
    if not all(type(p) is int and 1 <= p <= 65535 and p != 80 for p in ports):
        return None
    return ports if len(set(ports)) == len(ports) else None


def _valid(value: Any, kind: str, field: str) -> bool:
    if kind == "boolean":
        return type(value) is bool
    if field == "tcp_port":
        return type(value) is int and 1 <= value <= 65535 and value != 80
    if type(value) is int:
        return value.bit_length() <= 64
    return type(value) is float and math.isfinite(value)


class RadioMetrics:
    """Remember only bounded descriptors, not measurements or controller identities."""

    def __init__(self, excluded: Callable[[str], bool]):
        self.excluded = excluded
        self._known: dict[str, dict] = {}

    def failed(self) -> list[dict]:
        return [dict(meta, available=False, reason="read_failed") for meta in self._known.values()]

    def project(self, slots: dict[int, dict], bank: list[int] | None, data: dict) -> list[dict]:
        """Attach descriptors to existing RF1 keys rather than making duplicate cards."""
        reasons: dict[str, str] = {}
        support = "/tcp-ports/supported"
        if bank is not None and not self.excluded(support):
            key = "modem:" + support
            self._known[support] = {
                "id": support,
                "source_path": support,
                "data_key": key,
                "label": "Per-radio TCP ports",
                "unit": None,
                "kind": "boolean",
                "category": "status",
            }
            data[key] = bool(bank)
        for index, row in sorted(slots.items()):
            self._project_slot(index, row, bank, data, reasons, single=len(slots) == 1)

        metrics = []
        for path, meta in self._known.items():
            value = data.setdefault(meta["data_key"], None)
            metric = dict(meta, available=value is not None)
            if value is None:
                metric["reason"] = reasons.get(path, "missing")
            metrics.append(metric)
        return metrics

    def _project_slot(
        self,
        index: int,
        row: dict,
        bank: list[int] | None,
        data: dict,
        reasons: dict[str, str],
        *,
        single: bool,
    ) -> None:
        prefix = f"/radios/{index}"
        if self.excluded(prefix):
            return
        radio = row.get("radio")
        state = radio.get("state") if isinstance(radio, dict) else None
        if state in _STATES and not self.excluded(prefix + "/radio/state"):
            data.setdefault("radio_state" if index == 0 else f"rf{index + 1}_radio_state", state)
        inactive = any(row.get(k) is False for k in ("enabled", "present", "ready"))
        for field, (title, unit, kind, category) in _FIELDS.items():
            path = f"{prefix}/{field}"
            if self.excluded(path):
                continue
            group, _, leaf = field.rpartition("/")
            source = row.get(group) if group else row
            if field == "tcp_port" and bank and not self.excluded(f"/tcp-ports/tcp_ports/{index}"):
                value = bank[index]
            elif field == "client_connected":
                if self.excluded(prefix + "/connected_client_ip"):
                    continue
                value = _connected(row)
            elif isinstance(source, dict) and leaf in source:
                value = source[leaf]
            else:
                continue
            key = "modem:" + path
            if index == 0 and (group or field == "tcp_port"):
                key = _PRIMARY_NAMES.get(leaf, leaf)
                # Single-radio boards keep their legacy cards and scalar port.
                if single:
                    if not (group and inactive) and _valid(value, kind, field):
                        data.setdefault(key, value)
                    continue
                if group:
                    value = data.get(key, value)
            self._known[path] = {
                "id": path,
                "source_path": path,
                "data_key": key,
                "label": f"RF{index + 1} {title}",
                "unit": unit,
                "kind": kind,
                "category": category,
            }
            if group and inactive:
                reasons[path] = "source_unavailable"
            elif not _valid(value, kind, field):
                reasons[path] = "null" if value is None else "invalid"
            data[key] = None if path in reasons else value
