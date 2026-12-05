"""Telemetry subscriptions on a repeater (MeshCore 1.19 REQ_TYPE_SUBSCRIBE).

A client with at least the read-only role subscribes to telemetry pushes with
a list of minimum deltas, LPP encoded as ``channel, type, value``. Every
``SENSOR_READ_INTERVAL_S`` the repeater reads its telemetry once and, for each
subscriber whose monitored values moved by more than their minimum, sends a
RESPONSE of ``push_tag + timestamp + LPP``: direct along a known path, else a
flood scoped to the region the subscription chose.

Mirrors ``examples/simple_repeater/MyMesh.cpp`` (``handleRequest``,
``telemHasChanged``, the push loop in ``loop()``) and ``LPPDataHelpers.h``.
The state lives on each ACL entry (firmware ``ClientInfo::extra.sensor``), so
one client key subscribed to two identities holds two subscriptions.
"""

from __future__ import annotations

import asyncio
import logging
import os
import struct
import time
from typing import Callable, Iterable, Optional, Tuple

from openhop_core.protocol.constants import PAYLOAD_TYPE_RESPONSE
from openhop_core.protocol.packet_builder import PacketBuilder
from openhop_core.protocol.packet_utils import PathUtils
from openhop_core.protocol.transport_keys import scope_packet

logger = logging.getLogger("TelemetrySubscriptions")

SENSOR_READ_INTERVAL_S = 60  # firmware SENSOR_READ_INTERVAL_SECS
TELEM_SUBSCRIBE_MAX_SECS = 3600
MIN_DELTAS_MAX = 14  # sizeof(ClientInfo::extra.sensor.min_deltas)
_ROLE_MASK = 0x03
_ROLE_READ_ONLY = 1
_ROLE_ADMIN = 3

# LPPDataHelpers.h type codes.
_LPP_ANALOG_INPUT = 2
_LPP_ANALOG_OUTPUT = 3
_LPP_GENERIC_SENSOR = 100
_LPP_LUMINOSITY = 101
_LPP_TEMPERATURE = 103
_LPP_RELATIVE_HUMIDITY = 104
_LPP_ACCELEROMETER = 113
_LPP_BAROMETRIC_PRESSURE = 115
_LPP_VOLTAGE = 116
_LPP_CURRENT = 117
_LPP_FREQUENCY = 118
_LPP_ALTITUDE = 121
_LPP_CONCENTRATION = 125
_LPP_POWER = 128
_LPP_DISTANCE = 130
_LPP_ENERGY = 131
_LPP_DIRECTION = 132
_LPP_UNIXTIME = 133
_LPP_GYROMETER = 134
_LPP_COLOUR = 135
_LPP_GPS = 136
_LPP_POLYLINE = 240

# LPPData::getDataSize. Firmware lists relative humidity as 2 bytes here,
# though its encoder writes 1. A subscription's min_deltas are encoded with
# this table, so they are read with it too.
_SIZE = {
    _LPP_GPS: 9,
    _LPP_POLYLINE: 8,
    _LPP_GYROMETER: 6,
    _LPP_ACCELEROMETER: 6,
    _LPP_GENERIC_SENSOR: 4,
    _LPP_FREQUENCY: 4,
    _LPP_DISTANCE: 4,
    _LPP_ENERGY: 4,
    _LPP_UNIXTIME: 4,
    _LPP_COLOUR: 3,
    **dict.fromkeys(
        (
            _LPP_ANALOG_INPUT,
            _LPP_ANALOG_OUTPUT,
            _LPP_LUMINOSITY,
            _LPP_TEMPERATURE,
            _LPP_CONCENTRATION,
            _LPP_BAROMETRIC_PRESSURE,
            _LPP_RELATIVE_HUMIDITY,
            _LPP_ALTITUDE,
            _LPP_VOLTAGE,
            _LPP_CURRENT,
            _LPP_DIRECTION,
            _LPP_POWER,
        ),
        2,
    ),
}
# LPPData::getMultiplier
_MULT = {
    _LPP_CURRENT: 1000,
    _LPP_DISTANCE: 1000,
    _LPP_ENERGY: 1000,
    _LPP_VOLTAGE: 100,
    _LPP_ANALOG_INPUT: 100,
    _LPP_ANALOG_OUTPUT: 100,
    _LPP_TEMPERATURE: 10,
    _LPP_BAROMETRIC_PRESSURE: 10,
    _LPP_RELATIVE_HUMIDITY: 10,
}
# LPPData::isSigned
_SIGNED = {
    _LPP_ALTITUDE,
    _LPP_TEMPERATURE,
    _LPP_GYROMETER,
    _LPP_ANALOG_INPUT,
    _LPP_ANALOG_OUTPUT,
    _LPP_GPS,
    _LPP_ACCELEROMETER,
}


# What the LPP encoders actually write, where it differs from the table:
# relative humidity is 1 byte of 0.5 %. Firmware's findTelemValue walks the
# emitted telemetry with the table, so a BME sensor's pressure after its
# humidity is never found there; here the telemetry is walked as written.
_WIRE_SPEC = {_LPP_RELATIVE_HUMIDITY: (1, 2, False)}


def _f32(value: float) -> float:
    return struct.unpack("<f", struct.pack("<f", value))[0]


def _spec(lpp_type: int) -> Tuple[int, int, bool]:
    return _SIZE.get(lpp_type, 1), _MULT.get(lpp_type, 1), lpp_type in _SIGNED


def _wire_spec(lpp_type: int) -> Tuple[int, int, bool]:
    return _WIRE_SPEC.get(lpp_type) or _spec(lpp_type)


def _get_float(buf: bytes, offset: int, lpp_type: int, spec=None) -> float:
    """LPPData::getFloat; bytes past the end read as zero (bounded parse)."""
    size, mult, signed = spec or _spec(lpp_type)
    raw = bytes(buf[offset : offset + size]).ljust(size, b"\x00")
    value = int.from_bytes(raw, "big")
    sign = 1
    if signed:
        bit = 1 << (size * 8 - 1)
        if value & bit:
            value = (bit << 1) - value
            sign = -1
    return _f32(sign * _f32(_f32(value) / mult))


def _put_float(dest: bytearray, offset: int, value: float, lpp_type: int) -> None:
    """LPPData::putFloat; bytes past the end of ``dest`` are dropped."""
    size, mult, signed = _spec(lpp_type)
    sign = value < 0
    if sign:
        value = -value
    v = int(_f32(_f32(value) * mult)) & 0xFFFFFFFF
    if signed and sign:
        mask = (1 << (size * 8)) - 1
        v = (mask - (v & mask) + 1) & mask
    for i, byte in enumerate(v.to_bytes(8, "big")[-size:]):
        if offset + i < len(dest):
            dest[offset + i] = byte


def find_telem_value(buf: bytes, channel: int, lpp_type: int, default: float = 0.0) -> float:
    """firmware ``findTelemValue``: the first ``(channel, type)`` entry, else ``default``.

    Walks ``buf`` at the widths the encoders write (see ``_WIRE_SPEC``).
    """
    i = 0
    while i + 2 < len(buf):
        ch, t = buf[i], buf[i + 1]
        i += 2
        spec = _wire_spec(t)
        if ch == channel and t == lpp_type:
            return _get_float(buf, i, t, spec)
        i += spec[0]
    return default


def _monitored(min_deltas: bytes) -> Iterable[Tuple[int, int, int]]:
    """``(offset, channel, type)`` of each monitored value, as firmware walks them."""
    i = 0
    while i + 2 < len(min_deltas):
        ch, t = min_deltas[i], min_deltas[i + 1]
        yield i, ch, t
        i += 2 + _spec(t)[0]


def telem_has_changed(client, telemetry: bytes) -> bool:
    """firmware ``telemHasChanged``: any monitored value moved by more than its minimum.

    On a change every monitored value is snapshotted into the baseline, not
    just the one that moved.
    """
    deltas = client.telem_min_deltas
    prev = client.telem_prev
    changed = False
    for i, ch, t in _monitored(deltas):
        min_delta = _get_float(deltas, i + 2, t)
        previous = _get_float(prev, i + 2, t)
        current = find_telem_value(telemetry, ch, t, 0.0)
        if abs(_f32(current - previous)) > min_delta:
            changed = True
    if changed:
        for i, ch, t in _monitored(deltas):
            if i + 1 < len(prev):
                prev[i] = ch
                prev[i + 1] = t
            _put_float(prev, i + 2, find_telem_value(telemetry, ch, t, 0.0), t)
    return changed


def _role(client) -> int:
    if client.is_admin():
        return _ROLE_ADMIN
    return (getattr(client, "permissions", 0) or 0) & _ROLE_MASK


def region_reply_name(region) -> str:
    """The name a subscription reply carries, as firmware's region names (no ``#``)."""
    name = (getattr(region, "name", "") or "").strip()
    return name[1:] if name.startswith("#") else name


def handle_subscribe(
    client,
    data: bytes,
    packet=None,
    *,
    default_region_fn: Callable[[], object],
    clock: Callable[[], float] = time.time,
) -> Optional[bytes]:
    """REQ_TYPE_SUBSCRIBE: ``push_tag[4] timeout[LE16] reserved deltas_len deltas``.

    No reply (None) below the read-only role or for a body under 8 bytes.
    Firmware stores the push tag before validating; on failure the rest of
    the subscription is left as it was and the reply is four zero bytes.
    """
    if _role(client) < _ROLE_READ_ONLY or len(data) < 8:
        return None
    client.telem_push_tag = bytes(data[0:4])
    timeout = struct.unpack_from("<H", data, 4)[0]
    deltas_len = data[7]

    region = getattr(packet, "_recv_region_entry", None) if packet is not None else None
    if region is None or region.is_wildcard():
        region = default_region_fn() if default_region_fn else None
    if region is None or not 3 <= deltas_len <= MIN_DELTAS_MAX:
        return b"\x00" * 4

    timeout = min(timeout, TELEM_SUBSCRIBE_MAX_SECS)
    client.telem_scope_region_id = int(region.id)
    client.telem_expiry = int(clock()) + timeout
    # Bounded parse: a declared length past the body reads zeros, never
    # whatever follows the request.
    client.telem_min_deltas = bytes(data[8 : 8 + deltas_len]).ljust(deltas_len, b"\x00")
    return struct.pack("<H", timeout) + b"\x00\x00" + region_reply_name(region).encode("utf-8")


def handle_unsubscribe(client, data: bytes) -> Optional[bytes]:
    """REQ_TYPE_UNSUBSCRIBE: clear the subscription, keep its baseline."""
    if _role(client) < _ROLE_READ_ONLY:
        return None
    clear_subscription(client)
    return b"\x00" * 8 + os.urandom(2)


def clear_subscription(client) -> None:
    client.telem_scope_region_id = 0
    client.telem_push_tag = b"\x00" * 4
    client.telem_expiry = 0
    client.telem_min_deltas = b""


class TelemetryPusher:
    """The repeater's once-a-minute telemetry read and subscriber pushes.

    ``targets_fn()`` yields ``(local_identity, acl)`` for each identity that
    takes subscriptions; ``telemetry_fn()`` returns the LPP snapshot;
    ``region_map_fn()`` the current RegionMap; ``injector(packet,
    wait_for_ack=False)`` sends.
    """

    def __init__(
        self,
        targets_fn: Callable[[], Iterable[tuple]],
        telemetry_fn: Callable[[], bytes],
        region_map_fn: Callable[[], object],
        injector: Callable,
        *,
        interval_s: float = SENSOR_READ_INTERVAL_S,
        clock: Callable[[], float] = time.time,
    ):
        self._targets_fn = targets_fn
        self._telemetry_fn = telemetry_fn
        self._region_map_fn = region_map_fn
        self._injector = injector
        self._interval_s = interval_s
        self._clock = clock
        self._last_ts = 0
        self._task: Optional[asyncio.Task] = None

    def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.get_running_loop().create_task(self._run(), name="telemetry-push")

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def _run(self) -> None:
        while True:
            await asyncio.sleep(self._interval_s)
            try:
                await self.tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Telemetry push tick failed")

    def _unique_time(self) -> int:
        """firmware ``getCurrentTimeUnique``."""
        now = int(self._clock())
        self._last_ts = now if now > self._last_ts else self._last_ts + 1
        return self._last_ts

    @staticmethod
    def _find_region(region_map, region_id: int):
        for region in getattr(region_map, "regions", ()) or ():
            if int(getattr(region, "id", 0) or 0) == region_id:
                return region
        return None

    def _subscribers(self) -> list:
        """``(identity, client)`` of every subscriber, read under each ACL's lock."""
        out = []
        for identity, acl in self._targets_fn() or ():
            for client in acl.get_all_clients():
                out.append((identity, client, acl))
        return out

    @staticmethod
    def _is_subscribed(client, now: int) -> bool:
        return bool(
            client.permissions
            and client.telem_scope_region_id
            and client.telem_min_deltas
            and now <= client.telem_expiry
        )

    async def tick(self) -> int:
        """Read telemetry once and push to every subscriber it moved. Returns pushes sent."""
        now = int(self._clock())
        subscribers = [entry for entry in self._subscribers() if self._is_subscribed(entry[1], now)]
        if not subscribers:
            return 0
        telemetry = bytes(self._telemetry_fn() or b"")
        sent = 0
        for identity, client, acl in subscribers:
            # An earlier send was awaited, and a send can wait for airtime:
            # skip an entry removed meanwhile, and read the subscription, the
            # clock and the region map afresh, so a lapsed subscription or a
            # removed or rekeyed region is not pushed under its old terms.
            if acl.get_client(client.id.get_public_key()) is not client:
                continue
            if not self._is_subscribed(client, int(self._clock())):
                continue
            region_map = self._region_map_fn()
            region = self._find_region(region_map, client.telem_scope_region_id)
            if region is None:
                continue
            baseline = bytes(client.telem_prev)
            if not telem_has_changed(client, telemetry):
                continue
            # The baseline has moved; a region with no usable key sends
            # nothing, even along a direct path, as firmware.
            key = region_map.first_key_for(region)
            if key is None:
                continue
            packet = self._build_push(identity, client, telemetry, key)
            try:
                if packet is None or await self._injector(packet, wait_for_ack=False) is False:
                    raise RuntimeError("not sent")
                sent += 1
            except Exception as e:
                logger.warning(f"Telemetry push to {client.id.get_public_key()[:6].hex()}: {e}")
                # Nothing went out: keep the old baseline so the change is
                # pushed on a later tick.
                client.telem_prev[: len(baseline)] = baseline
        return sent

    def _build_push(self, identity, client, telemetry: bytes, key: bytes):
        plaintext = (
            bytes(client.telem_push_tag[:4]).ljust(4, b"\x00")
            + struct.pack("<I", self._unique_time() & 0xFFFFFFFF)
            + telemetry
        )
        out_path_len = getattr(client, "out_path_len", -1)
        direct = (
            out_path_len is not None
            and out_path_len >= 0
            and PathUtils.is_valid_path_len(out_path_len)
        )
        try:
            packet = PacketBuilder.create_datagram(
                ptype=PAYLOAD_TYPE_RESPONSE,
                dest=client.id,
                local_identity=identity,
                secret=client.shared_secret,
                plaintext=plaintext,
                route_type="direct" if direct else "flood",
            )
        except Exception as e:
            logger.warning(f"Could not build a telemetry push: {e}")
            return None
        if direct:
            path = bytes(client.out_path or b"")[: PathUtils.get_path_byte_len(out_path_len)]
            packet.set_path(path, out_path_len)
        else:
            # sendFloodScoped(scope, ...): the dispatcher adds the path-hash
            # width, but must not re-scope it.
            scope_packet(packet, key)
            packet._flood_scope_applied = True
        return packet
