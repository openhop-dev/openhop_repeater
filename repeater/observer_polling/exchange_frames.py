"""Decode authenticated MeshCore reply bodies without trusting an inner route."""

import struct

from openhop_core.protocol.cayenne_lpp import LPP_TEMPERATURE, LPP_VOLTAGE, TELEM_CHANNEL_SELF
from openhop_core.protocol.constants import PAYLOAD_TYPE_RESPONSE
from openhop_core.protocol.packet_utils import PathUtils

from .wire import _LPP_WIDTH


def unwrap(plain: bytes) -> bytes:
    if not plain or not PathUtils.is_valid_path_len(plain[0]):
        return b""
    offset = 1 + PathUtils.get_path_byte_len(plain[0])
    if offset >= len(plain) or plain[offset] & 0x0F != PAYLOAD_TYPE_RESPONSE:
        return b""
    return plain[offset + 1 :]


# RepeaterStats fields in wire order (see ProtocolRequestHelper's status reply).
_STATUS = (
    ("battery_mv", "H"),
    ("tx_queue", "H"),
    ("noise_floor", "h"),
    ("last_rssi", "h"),
    ("packets_recv", "I"),
    ("packets_sent", "I"),
    ("tx_air_secs", "I"),
    ("uptime_secs", "I"),
    ("sent_flood", "I"),
    ("sent_direct", "I"),
    ("recv_flood", "I"),
    ("recv_direct", "I"),
    ("err_events", "H"),
    ("last_snr", "h"),
    ("direct_dups", "H"),
    ("flood_dups", "H"),
    ("rx_air_secs", "I"),
    ("recv_errors", "I"),
)


def status(data: bytes) -> dict | None:
    # Older replies can end at any field. There is no explicit padding length.
    values = {}
    offset = 0
    for name, code in _STATUS:
        field = struct.Struct("<" + code)
        if offset + field.size > len(data):
            break
        (value,) = field.unpack_from(data, offset)
        values[name] = value / 4 if name == "last_snr" else value
        offset += field.size
    if not values:
        return None
    return {"battery_mv": values.pop("battery_mv"), "stats": values}


def telemetry(data: bytes, gps: bool) -> dict | None:
    """Only complete, known LPP records. Never search past an unknown width."""
    offset = 0
    records = bytearray()
    first = {}
    while offset + 2 <= len(data) and data[offset]:
        channel, kind = data[offset : offset + 2]
        width = _LPP_WIDTH.get(kind)
        if width is None or offset + 2 + width > len(data):
            break
        end = offset + 2 + width
        if kind != 136 or gps:
            if len(records) + 2 + width > 160:
                break
            records.extend(data[offset:end])
            if channel == TELEM_CHANNEL_SELF:
                first.setdefault(kind, data[offset + 2 : end])
        offset = end
    if not records:
        return None
    fields = {"lpp": records.hex()}
    if LPP_VOLTAGE in first:
        mv = 10 * int.from_bytes(first[LPP_VOLTAGE], "big")
        if mv <= 65535:
            fields["battery_mv"] = mv
    if LPP_TEMPERATURE in first:
        temp = int.from_bytes(first[LPP_TEMPERATURE], "big", signed=True)
        if -600 <= temp <= 1250:
            fields["temperature_c"] = temp / 10
    return fields
