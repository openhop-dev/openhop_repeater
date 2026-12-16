"""Observer MQTT messages and requested-target envelopes (polling protocol §§6–7).

The signatures cover the protocol's ASCII field sequences, not serialized JSON.
Message builders return JSON-ready dictionaries; malformed wire fields and
oversize compact messages raise ValueError without including the input.
"""

import hmac
import json
import math
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

# Core requires PyCryptodome (the maintained Crypto namespace), not PyCrypto.
from Crypto.Cipher import AES  # nosec B413
from openhop_core.protocol import Identity, LocalIdentity

from repeater import __version__

from .settings import coordinator, target_id

_ACCESS = ("guest", "read_only", "read_write")
_KEYS = ("own", "password")
_STATES = ("pending", "ok", "no_reply", "login_failed", "admin_stop", "not_direct")


def _integer(value, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid polling integer")
    return value


def _number(value) -> float:
    if type(value) in (int, float):
        try:
            if math.isfinite(value):
                return float(value)
        except OverflowError:
            pass
    raise ValueError("invalid polling number")


def _snr(value) -> float:
    return round(max(-30.0, min(30.0, _number(value))), 1)


def _iso(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:[0-5]\d)",
        value,
        re.ASCII,
    ):
        raise ValueError("expected an ISO timestamp with timezone")
    try:
        # %f accepts one to six fractional digits on Python 3.10 too.
        date = datetime.strptime(
            value, "%Y-%m-%dT%H:%M:%S" + (".%f" if "." in value else "") + "%z"
        )
        return date.astimezone(timezone.utc).isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        raise ValueError("invalid polling timestamp") from None


def _poll_key(msg: dict, key: str) -> str:
    key = target_id(key)
    if key == msg["origin_id"].lower():
        raise ValueError("poll_key must be a separate device key")
    return key


def _header(identity: LocalIdentity, origin: str, timestamp: float, version: int) -> dict:
    if not isinstance(origin, str):
        raise ValueError("invalid observer name")  # noqa: TRY004 - wire validation
    try:
        date = datetime.fromtimestamp(_number(timestamp), timezone.utc)
    except (OSError, OverflowError):
        raise ValueError("invalid polling timestamp") from None
    return {
        "v": version,
        "origin": origin,
        "origin_id": identity.get_public_key().hex().upper(),
        "timestamp": date.isoformat(timespec="microseconds"),
        "plugin": f"openhop_repeater/{__version__}",
    }


def _signature(signer: LocalIdentity, line: bytes) -> str:
    signature = signer.sign(line)
    if (
        not isinstance(signature, bytes)
        or len(signature) != 64
        or not signer.verify(line, signature)
    ):
        raise ValueError("observer polling signature check failed")
    return signature.hex()


def _finish(identity: LocalIdentity, msg: dict, line: bytes, limit: int) -> dict:
    msg["sig"] = _signature(identity, line)
    if len(json.dumps(msg, separators=(",", ":"), allow_nan=False).encode()) > limit:
        raise ValueError("observer message exceeds size limit")
    return msg


def binding(identity: LocalIdentity, device: LocalIdentity, origin: str, timestamp: float) -> dict:
    """Build a retained pollkey binding with both proofs of possession."""
    msg = _header(identity, origin, timestamp, 1)
    msg["poll_key"] = _poll_key(msg, device.get_public_key().hex())
    line = (
        f"corescope-poll-key/v1|{msg['origin_id'].lower()}|{msg['poll_key']}|{msg['timestamp']}"
    ).encode("ascii")
    msg["poll_key_sig"] = _signature(device, line)
    return _finish(identity, msg, line, 1184)


def _claim_node(node: dict) -> dict:
    if (
        not isinstance(node, dict)
        or node.get("key") not in _KEYS
        or node.get("state") not in _STATES
        or type(node.get("requested", False)) is not bool
    ):
        raise ValueError("invalid claim target")
    result = {
        "node_id": target_id(node.get("node_id")),
        "reply_hops": 0,
        "via": None,
        "key": node["key"],
        "snr": _snr(node["snr"]) if node.get("snr") is not None else None,
        "state": node["state"],
        "misses": _integer(node.get("misses"), 0, 255),
    }
    for name in ("last_attempt", "last_ok"):
        result[name] = _iso(node[name]) if node.get(name) is not None else None
    if node.get("requested"):
        result["requested"] = True
    if node.get("access") is not None:
        if node["access"] not in _ACCESS:
            raise ValueError("invalid claim access")
        result["access"] = node["access"]
    return result


def claim(
    identity: LocalIdentity,
    origin: str,
    timestamp: float,
    poll_url: str,
    poll_key: str,
    nodes: list[dict],
    *,
    policy_version: str,
    accepts_requests: bool,
    max_slots: int,
    poll_interval: int,
) -> dict:
    """Sign the current targets; only the HTTPS authority is published.

    Each target supplies node_id, state, misses and key, with optional access,
    requested, snr and timezone-aware ISO last_attempt / last_ok.
    """
    msg = _header(identity, origin, timestamp, 2)
    if not isinstance(poll_url, str) or not poll_url or not isinstance(policy_version, str):
        raise ValueError("invalid coordinator or policy version")
    host = urlsplit(coordinator(poll_url)).netloc.lower()
    poll_key = _poll_key(msg, poll_key)
    _integer(max_slots, 1, 8)
    _integer(poll_interval, 30, 1440)
    if type(accepts_requests) is not bool or not isinstance(nodes, list) or len(nodes) > 8:
        raise ValueError("invalid claim configuration")
    targets = sorted(map(_claim_node, nodes), key=lambda row: row["node_id"])
    if len({row["node_id"] for row in targets}) != len(targets):
        raise ValueError("duplicate claim target")
    seats = max(0, max_slots - len(targets)) if accepts_requests else 0
    msg.update(
        policy_version=policy_version[:15].encode()[:15].decode(errors="ignore"),
        community=True,
        accepts_requests=accepts_requests,
        request_slots=seats,
        max_slots=max_slots,
        poll_interval=poll_interval,
        poll_url=host,
        poll_key=poll_key,
        nodes=targets,
    )
    entries = ",".join(
        f"{row['node_id']}:{row['state']}:{row['misses']}:{int(row.get('requested', False))}:"
        f"{row['key']}:{row.get('access', '')}"
        for row in targets
    )
    line = (
        f"corescope-claim/v2|{msg['origin_id'].lower()}|{host}|{msg['timestamp']}|true|"
        f"{str(accepts_requests).lower()}|{seats}|{max_slots}|{poll_key}|{entries}"
    ).encode("ascii")
    return _finish(identity, msg, line, 3648)


# Fixed-width Cayenne LPP records only. In particular humidity is one byte;
# guessing a size or attempting to resync could expose position bytes.
_LPP_WIDTH = {
    **dict.fromkeys((0, 1, 102, 104, 120, 142), 1),
    **dict.fromkeys((2, 3, 101, 103, 115, 116, 117, 121, 125, 128, 132), 2),
    **dict.fromkeys((100, 118, 130, 131, 133), 4),
    113: 6,
    134: 6,
    135: 3,
    136: 9,
}


def _hex_bytes(value: object, size: int) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) != 2 * size
        or not re.fullmatch(r"[0-9a-fA-F]*", value)
    ):
        raise ValueError("invalid polling hex field")
    return bytes.fromhex(value)


def _lpp(value: str, gps: bool) -> str:
    if not isinstance(value, str) or len(value) > 320:
        raise ValueError("invalid LPP length")
    raw = _hex_bytes(value, len(value) // 2)
    if gps is True:
        return raw.hex()
    public = bytearray()
    start = 0
    while start + 2 <= len(raw) and raw[start] != 0:
        kind = raw[start + 1]
        width = _LPP_WIDTH.get(kind)
        if width is None or start + 2 + width > len(raw):
            break
        end = start + 2 + width
        if kind != 136:
            public.extend(raw[start:end])
        start = end
    return public.hex()


_STATS = (
    "direct_dups",
    "err_events",
    "flood_dups",
    "last_rssi",
    "last_snr",
    "noise_floor",
    "packets_recv",
    "packets_sent",
    "recv_direct",
    "recv_errors",
    "recv_flood",
    "rx_air_secs",
    "sent_direct",
    "sent_flood",
    "tx_air_secs",
    "tx_queue",
    "uptime_secs",
)


def _stats(values: dict) -> dict:
    if not isinstance(values, dict):
        raise ValueError("invalid polling stats")  # noqa: TRY004 - wire validation
    result = {}
    for name in _STATS:
        if values.get(name) is None:
            continue
        if name == "last_snr":
            snr = _number(values[name])
            if abs(snr) > 8192:
                raise ValueError("invalid status SNR")
            result[name] = round(snr, 2)
        else:
            result[name] = _integer(values[name], -(2**31), 2**32 - 1)
    return result


def _tenths(row: dict, field: str) -> str:
    return str(round(row[field] * 10)) if field in row else ""


def reading(
    identity: LocalIdentity,
    origin: str,
    timestamp: float,
    poll_key: str,
    sample: dict,
    *,
    gps: bool = False,
) -> dict:
    """Build a v2 message for a status or telemetry sample, redacting first.

    Require node_id, method, sampled_at (ISO with zone), tag and packet_hash.
    Omit unknown optional measurements; access and key are a pair.
    """
    msg = _header(identity, origin, timestamp, 2)
    if not isinstance(sample, dict) or sample.get("method") not in ("status", "telemetry"):
        raise ValueError("invalid polling sample method")
    if type(sample.get("requested", False)) is not bool:
        raise ValueError("invalid polling request flag")
    row: dict = {
        "node_id": target_id(sample.get("node_id")),
        "source": "poll",
        "method": sample["method"],
        "sampled_at": _iso(sample.get("sampled_at")),
        "tag": _integer(sample.get("tag"), 0, 2**32 - 1),
        "packet_hash": _hex_bytes(sample.get("packet_hash"), 8).hex().upper(),
        "poll_key": _poll_key(msg, poll_key),
    }
    for field, low, high in (("battery_mv", 0, 65535), ("reply_hops", 0, 255), ("rssi", -200, 0)):
        if sample.get(field) is not None:
            row[field] = _integer(sample[field], low, high)
    if sample.get("access") is not None or sample.get("key") is not None:
        if sample.get("access") not in _ACCESS or sample.get("key") not in _KEYS:
            raise ValueError("invalid polling access and key pair")
        row.update(access=sample["access"], key=sample["key"])
    if sample.get("snr") is not None:
        row["snr"] = _snr(sample["snr"])
    if sample.get("temperature_c") is not None:
        temperature = _number(sample["temperature_c"])
        if not -60 <= temperature <= 125:
            raise ValueError("invalid polling temperature")
        row["temperature_c"] = round(temperature, 1)
    if row["method"] == "telemetry" and sample.get("lpp") is not None:
        row["lpp"] = _lpp(sample["lpp"], gps)
    if row["method"] == "status" and sample.get("stats") is not None:
        row["stats"] = _stats(sample["stats"])
    stats = ",".join(
        f"{name}={round(value * 100) if name == 'last_snr' else value}"
        for name, value in sorted(row.get("stats", {}).items())
    )
    row["requested"] = sample.get("requested", False)
    msg["readings"] = [row]
    line = (
        f"corescope-reading/v2|2|{msg['origin_id'].lower()}|{msg['timestamp']}|{row['node_id']}|"
        f"{row['method']}|{row['sampled_at']}|{row.get('battery_mv', '')}|"
        f"{_tenths(row, 'temperature_c')}|{_tenths(row, 'snr')}|{row.get('rssi', '')}|"
        f"{row.get('reply_hops', '')}|{row['tag']}|{row['packet_hash'].lower()}|"
        f"{row.get('lpp', '')}|{stats}|{int(row['requested'])}|{row['poll_key']}|"
        f"{row.get('access', '')}|{row.get('key', '')}"
    ).encode("ascii")
    return _finish(identity, msg, line, 1800)


def open_password(identity: LocalIdentity, target: str, envelope: dict) -> bytes:
    """Authenticate a requested target's pw object with the observer (not device) key.

    Return 1–15 nonzero bytes, never decoded as text. A ValueError means the
    offer is unusable, not that the target accepts an empty password.
    """
    if not isinstance(envelope, dict):
        raise ValueError("invalid polling password envelope")  # noqa: TRY004 - wire validation
    target = target_id(target)
    version = _integer(envelope.get("ver", 0), 0, 2**32 - 1)
    ephemeral = _hex_bytes(envelope.get("epk"), 32)
    encrypted = _hex_bytes(envelope.get("ct"), 16)
    tag = _hex_bytes(envelope.get("tag"), 32)
    try:
        secret = Identity(ephemeral).calc_shared_secret(identity.get_private_key())
    except (ValueError, RuntimeError):  # libsodium rejects low-order points
        raise ValueError("invalid polling password envelope") from None
    if hmac.compare_digest(secret, bytes(32)):
        raise ValueError("invalid polling password envelope")
    context = (
        f"beacon-poll-pw/v1|{identity.get_public_key().hex()}|{target}|{ephemeral.hex()}|{version}"
    ).encode("ascii")
    material = hmac.digest(secret, context, "sha256")
    if not hmac.compare_digest(hmac.digest(material[16:], encrypted, "sha256"), tag):
        raise ValueError("invalid polling password envelope")
    # The protocol encrypts exactly one zero-padded, authenticated block.
    plain = AES.new(material[:16], AES.MODE_ECB).decrypt(encrypted)
    password = plain.rstrip(b"\x00")
    if not 1 <= len(password) <= 15 or b"\x00" in password:
        raise ValueError("invalid polling password envelope")
    return password
