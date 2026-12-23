"""Time source for mesh nodes running meshcore-timesync.

When enabled, and only while the host clock is synchronised (NTP or similar), this node's
adverts carry the "my clock can be followed" flag, stratum 1. Nodes that trust its key set
their clock from the adverts they hear zero-hop. Nothing here ever sets the host clock.

Protocol: https://github.com/drmessano/meshcore-timesync
"""

import ctypes
import sys
import time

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


def format_status(config) -> str:
    if not is_enabled(config):
        return "TimeSync: off"
    stratum = "1" if is_source(config) else "freewheeling"
    clock = "synced" if host_clock_synchronized() else "not synced"
    return (
        f"TimeSync: on, host clock: {clock}\n"
        f"Stratum: {stratum}, interval: {interval_minutes(config)}m"
    )
