"""Read-only HTTPS coordination. Only the v2 telemetry profile is supported."""

import asyncio
import json
import re
import ssl
from dataclasses import dataclass, field
from datetime import datetime
from typing import NoReturn
from urllib.parse import urlencode, urlsplit

from repeater import __version__
from .settings import coordinator, target_id

BODY_LIMIT = 6144


def _invalid(*_) -> NoReturn:
    raise ValueError("Invalid polling response")


def _unique(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        _invalid()
    return value


async def response(reader):
    """Bound all framing and body reads, including connection-close and chunked replies."""
    remaining = 8192

    async def line():
        nonlocal remaining
        raw = await reader.readline()
        remaining -= len(raw)
        # Some HTTPS edges send long Report-To URLs. Keep the aggregate
        # 8 KiB ceiling even for ignored fields rather than the MCU line limit.
        if remaining < 0 or not raw.endswith(b"\r\n"):
            _invalid()
        return raw[:-2]

    if not re.match(rb"HTTP/1\.[01] 200(?: |$)", await line()):
        _invalid()  # includes redirects; never send an identity to an alternate URL
    headers = {}
    while item := await line():
        key, sep, value = item.partition(b":")
        key = key.lower().strip()
        if (
            not key
            or not sep
            or (key in headers and key in (b"transfer-encoding", b"content-length"))
        ):
            _invalid()
        headers[key] = value.strip().lower()
    size = headers.get(b"content-length")
    transfer = headers.get(b"transfer-encoding")
    body = bytearray()
    if transfer is not None:
        if size is not None or transfer != b"chunked":
            _invalid()
        while True:
            token = (await line()).split(b";", 1)[0]
            if not re.fullmatch(rb"[0-9a-fA-F]+", token):
                _invalid()
            n = int(token, 16)
            if n > BODY_LIMIT - len(body):
                _invalid()
            if not n:
                while await line():
                    pass
                break
            body.extend(await reader.readexactly(n))
            if await line():
                _invalid()
    elif size is not None:
        if not size.isdigit() or int(size) > BODY_LIMIT:
            _invalid()
        body.extend(await reader.readexactly(int(size)))
    else:
        while chunk := await reader.read(BODY_LIMIT + 1 - len(body)):
            body.extend(chunk)
            if len(body) > BODY_LIMIT:
                _invalid()
    data = json.loads(body.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid)
    if not isinstance(data, dict):
        _invalid()
    return data


async def _get(base, resource, query, context):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(
            base.hostname, base.port or 443, ssl=context, server_hostname=base.hostname, limit=8192
        ),
        12,
    )
    try:
        request = (
            f"GET {base.path}/api/guest-polling/{resource}?{query} HTTP/1.1\r\n"
            f"Host: {base.netloc}\r\nUser-Agent: meshcore-observer/0.11.1\r\n"
            "Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
        )
        writer.write(request.encode("ascii"))
        await writer.drain()
        return await asyncio.wait_for(response(reader), 5)
    finally:
        writer.close()


async def fetch(url, observer):
    base = urlsplit(coordinator(url))
    query = urlencode(
        dict(
            observer=target_id(observer),
            plugin_version="0.11.1",
            client="openhop_repeater",
            client_version=__version__[:23],
        )
    )
    context = await asyncio.to_thread(ssl.create_default_context)
    owners = await _get(base, "owners", query, context)
    if not isinstance(owners.get("nodes"), dict):
        _invalid()
    if "policy" not in owners:
        owners["policy"] = await _get(base, "policy", query, context)
    return parse(owners)


def _time(value):
    if value in (None, ""):
        return 0.0
    if not isinstance(value, str):
        _invalid()
    # Python 3.10 only accepts three or six fractional digits. Normalize
    # RFC 3339 timestamps to datetime's microsecond precision on all runtimes.
    match = re.fullmatch(
        r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:[0-5]\d)",
        value,
        re.ASCII,
    )
    if not match:
        _invalid()
    stamp, fraction, offset = match.groups()
    micros = (fraction or "")[:6].ljust(6, "0")
    zone = "+00:00" if offset == "Z" else offset
    return datetime.fromisoformat(f"{stamp}.{micros}{zone}").timestamp()


def _flag(item, field, default=False):
    value = item.get(field, default)
    if type(value) is not bool:
        _invalid()
    return value


def _number(value, lo, hi):
    if type(value) is not int:
        _invalid()
    return max(lo, min(value, hi))


@dataclass
class Owner:
    role: str = "polling"
    rank: int = 1
    latest: float = 0
    requested: bool = False
    envelope: object = field(default=None, repr=False)
    has_password: bool = False


@dataclass
class Plan:
    nodes: dict[str, Owner] = field(default_factory=dict)
    hosts: tuple = ()
    excluded: set = field(default_factory=set)
    direct: int = 3600
    windows: dict = field(default_factory=dict)
    grace: int = 1800
    cap: int = 2
    version: str = ""
    gate: str = ""
    until: float = 0

    def window(self, key):
        return self.windows.get(key, self.direct)

    def role(self, key):
        return "excluded" if key in self.excluded else self.nodes.get(key, Owner()).role

    def blocked(self, now):
        if self.gate == "paused" and self.until and now >= self.until:
            return ""
        return self.gate

    def targets(self, configured, limit, requests):
        keys = list(configured)
        if requests:
            offers = [
                key for key, value in self.nodes.items() if value.requested and key not in keys
            ]
            offers.sort(
                key=lambda k: (
                    {"polling": 0, "standby": 1}.get(self.role(k), 2),
                    self.nodes[k].rank,
                    k,
                )
            )
            keys.extend(offers[: max(0, limit - len(keys))])
        return keys


def parse(body):
    p, nodes = body.get("policy"), body.get("nodes")
    if (
        not isinstance(p, dict)
        or not isinstance(nodes, dict)
        or p.get("reading_format") != "telemetry"
    ):
        _invalid()
    hosts = p.get("mqtt_hosts", [])
    windows = p.get("node_windows", {})
    excluded = p.get("excluded_nodes", [])
    if (
        not isinstance(hosts, list)
        or len(hosts) > 4
        or not all(isinstance(h, str) and h for h in hosts)
    ):
        _invalid()
    if (
        not isinstance(excluded, list)
        or len(excluded) > 16
        or not isinstance(windows, dict)
        or len(windows) > 8
    ):
        _invalid()
    plan = Plan(
        hosts=tuple(hosts),
        excluded={target_id(k) for k in excluded},
        direct=_number(p.get("direct_s", 3600), 1800, 86400),
        grace=_number(p.get("grace_s", 1800), 600, 7200),
        cap=_number(p.get("max_requests", 2), 1, 3),
        version=str(p.get("version", ""))[:15],
    )
    for k, n in windows.items():
        if type(n) is not int:
            _invalid()
        if n > 0:
            plan.windows[target_id(k)] = _number(n, 1800, 86400)
    if _flag(p, "observer_blocked"):
        plan.gate = "blocked"
    elif not _flag(p, "version_ok", not bool(p.get("min_plugin_version"))):
        plan.gate = "version"
    elif _flag(p, "paused"):
        plan.gate = "paused"
        plan.until = _time(p.get("paused_until"))
    for raw, entry in nodes.items():
        key = target_id(raw)
        if key in plan.nodes or not isinstance(entry, dict):
            _invalid()
        role = entry.get("role")
        if _flag(entry, "excluded") or role in ("paused", "disabled", "excluded"):
            role = "excluded"
        elif role in ("polling", "independent"):
            role = "polling"
        elif role != "standby":
            role = "polling" if _flag(entry, "mine") else "standby"
        plan.nodes[key] = Owner(
            role,
            _number(entry.get("standby_rank", 1), 1, 255),
            _time(entry.get("latest_ts")),
            _flag(entry, "requested"),
            entry.get("pw"),
            "pw" in entry,
        )
    return plan
