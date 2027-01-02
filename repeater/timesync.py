"""Time source for mesh nodes running meshcore-timesync.

When enabled, and only while the host clock is synchronised (NTP or similar), this node's
adverts carry the "my clock can be followed" flag, stratum 1. Nodes that trust its key set
their clock from the adverts they hear zero-hop. Nothing here ever sets the host clock.

Protocol: https://github.com/drmessano/meshcore-timesync
"""

import ctypes
import logging
import sys
import time

from openhop_core.protocol.constants import (
    PH_ROUTE_MASK,
    ROUTE_TYPE_DIRECT,
    ROUTE_TYPE_TRANSPORT_DIRECT,
)
from openhop_core.protocol.utils import decode_appdata, parse_advert_payload

logger = logging.getLogger("TimeSync")

# feat1 of an advert: bit 0 = authoritative time, bits 8-11 = hops from the real time source
FEAT1_AUTH = 0x0001
FEAT1_STRATUM_SHIFT = 8
SOURCE_FEAT1 = FEAT1_AUTH | (1 << FEAT1_STRATUM_SHIFT)

DEFAULT_INTERVAL_MINUTES = 60
MIN_INTERVAL_MINUTES = 10
MAX_INTERVAL_MINUTES = 120

# listeners ignore times outside this range
_MIN_EPOCH = 1735689600  # 2025-01-01
_MAX_EPOCH = 2524608000  # 2050-01-01

_DIRECT_ROUTES = (ROUTE_TYPE_DIRECT, ROUTE_TYPE_TRANSPORT_DIRECT)

_TIME_ERROR = 5  # adjtimex(2): the clock is not synchronised


def host_clock_synchronized() -> bool:
    """True when the Linux kernel reports the system clock as synchronised.

    ntpd and systemd-timesyncd set this, and chrony does with 'rtcsync'. It can be read without
    privileges, also inside a container. Anything else (not Linux, call failed) is False.
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # struct timex is about 210 bytes on 64-bit; all zero means "only read" (modes = 0)
        timex = ctypes.create_string_buffer(512)
        state = libc.adjtimex(timex)
    except (OSError, AttributeError):
        return False
    return state >= 0 and state != _TIME_ERROR


class HeardSources:
    """Nodes heard zero-hop that offer time, for `timesync.heard`.

    Same output as the firmware: the newest first, six at most, from the last 24 hours.
    """

    MAX = 6
    KEEP_SECONDS = 24 * 60 * 60

    def __init__(self):
        self._sources = {}  # first 16 hex characters of the public key -> (stratum, heard at)

    def note(self, packet, pubkey: str, contact_type: str, feature1, now: float = None) -> None:
        """Record an advert if it was heard zero-hop and offers time."""
        if not any(kind in contact_type.upper() for kind in ("REPEATER", "ROOM", "SENSOR")):
            return
        if not feature1 or not feature1 & FEAT1_AUTH:
            return
        if packet.header & PH_ROUTE_MASK not in _DIRECT_ROUTES or len(packet.path or b""):
            return
        if packet.has_transport_codes() and list(packet.transport_codes) == [0, 0]:
            return  # shared by another node, not sent by the source itself
        now = time.monotonic() if now is None else now
        stratum = (feature1 >> FEAT1_STRATUM_SHIFT) & 0x0F
        self._sources[pubkey[:16].upper()] = (stratum or 1, now)
        while len(self._sources) > self.MAX:
            del self._sources[min(self._sources, key=lambda k: self._sources[k][1])]

    def format(self, now: float = None) -> str:
        now = time.monotonic() if now is None else now
        recent = sorted(
            (
                (key, stratum, now - at)
                for key, (stratum, at) in self._sources.items()
                if now - at < self.KEEP_SECONDS
            ),
            key=lambda item: item[2],
        )
        lines = [f"{key} s{stratum} {min(int(age // 60), 999)}m" for key, stratum, age in recent]
        return "\n".join(lines) or "-none-"


heard = HeardSources()


def _settings(config) -> dict:
    settings = config.get("timesync") if isinstance(config, dict) else None
    return settings if isinstance(settings, dict) else {}


def is_enabled(config) -> bool:
    return _settings(config).get("enabled", False) is True


def interval_minutes(config) -> int:
    try:
        minutes = int(_settings(config).get("interval_minutes", DEFAULT_INTERVAL_MINUTES))
    except (TypeError, ValueError):
        return DEFAULT_INTERVAL_MINUTES
    return min(max(minutes, MIN_INTERVAL_MINUTES), MAX_INTERVAL_MINUTES)


def is_source(config) -> bool:
    """True while this node should present itself as a time source."""
    return (
        is_enabled(config) and _MIN_EPOCH <= time.time() < _MAX_EPOCH and host_clock_synchronized()
    )


def advert_feature1(config) -> int:
    """The feat1 value for an advert of this node or of one of its room servers."""
    return SOURCE_FEAT1 if is_source(config) else 0


def note_advert(packet, pubkey: str, contact_type: str) -> None:
    """Pass a received, valid advert to the heard list."""
    try:
        appdata = parse_advert_payload(bytes(packet.payload))["appdata"]
        heard.note(packet, pubkey, contact_type, decode_appdata(appdata).get("feature_1"))
    except Exception:  # the list is a convenience: it must never stop advert handling
        logger.debug("Advert not added to the heard list", exc_info=True)


def format_status(config) -> str:
    if not is_enabled(config):
        return "TimeSync: off"
    stratum = "1" if is_source(config) else "freewheeling"
    clock = "synced" if host_clock_synchronized() else "not synced"
    return (
        f"TimeSync: on, host clock: {clock}\n"
        f"Stratum: {stratum}, interval: {interval_minutes(config)}m"
    )
