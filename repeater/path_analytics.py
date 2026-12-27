"""Bounded, read-only aggregation of recorded incoming flood paths.

Path segments are observations of packet metadata, not verified remote RF links.
Only the last hop carries the RSSI/SNR measured by this receiver.
"""

import hashlib
import json
import math
import re
import threading
import time
from collections import defaultdict

MAX_ROWS = 50000
MAX_PATHS = 50000
MAX_ADVERTS = 10000
QUERY_SECONDS = 5.0
_gate = threading.BoundedSemaphore(1)
_HASH = re.compile(r"(?:[0-9A-Fa-f]{2}){1,4}\Z")
_PACKET_HASH = re.compile(r"[0-9A-Fa-f]{16,64}\Z")


class PathAnalyticsUnavailable(Exception):
    """A report could not complete inside its bounded read budget."""


class _Stats:
    def __init__(self):
        self.ids = set()
        self.observations = 0
        self.unidentified = 0
        self.duplicates = 0
        self.first = None
        self.last = None
        self.rssi_sum = self.snr_sum = 0.0
        self.rssi_n = self.snr_n = 0

    def add(self, row, identity):
        self.observations += 1
        if identity is None:
            self.unidentified += 1
        else:
            self.ids.add(identity)
        self.duplicates += bool(row["is_duplicate"])
        stamp = row["timestamp"]
        self.first = stamp if self.first is None else min(self.first, stamp)
        self.last = stamp if self.last is None else max(self.last, stamp)
        for field in ("rssi", "snr"):
            value = row[field]
            if isinstance(value, (float, int)) and math.isfinite(value):
                setattr(self, field + "_sum", getattr(self, field + "_sum") + value)
                setattr(self, field + "_n", getattr(self, field + "_n") + 1)

    def public(self, *, signal=False):
        result = {
            "observations": self.observations,
            "unique_packets": len(self.ids) if not self.unidentified else None,
            "repeated_observations": (
                self.observations - len(self.ids) if not self.unidentified else None
            ),
            "unidentified_observations": self.unidentified,
            "flagged_duplicates": self.duplicates,
            "first_seen": self.first,
            "last_seen": self.last,
        }
        if signal:
            result.update(
                rssi_mean=self.rssi_sum / self.rssi_n if self.rssi_n else None,
                snr_mean=self.snr_sum / self.snr_n if self.snr_n else None,
            )
        return result


def _observer(ingress):
    return "observer:unknown" if ingress is None else "observer:radio:" + ingress


def _path(value):
    if not isinstance(value, str) or len(value) > 1024:
        return None
    try:
        hops = json.loads(value)
    except ValueError:
        return None
    if not isinstance(hops, list) or not 1 <= len(hops) <= 64:
        return None
    if any(not isinstance(hop, str) or not _HASH.fullmatch(hop) for hop in hops):
        return None
    if len({len(hop) for hop in hops}) != 1 or len(hops) * len(hops[0]) // 2 > 64:
        return None
    return tuple(hop.upper() for hop in hops)


def path_explorer(
    history,
    *,
    hours=1,
    end_timestamp=None,
    start_timestamp=None,
    radio_id=None,
    radio_profiles=None,
):
    if str(hours) not in ("1", "6", "24"):
        raise ValueError("hours must be 1, 6 or 24")
    hours = int(hours)
    now = time.time()
    end = now if end_timestamp is None else float(end_timestamp)
    if not math.isfinite(end) or not hours * 3600 <= end <= now + 5:
        raise ValueError("Invalid end_timestamp")
    start = end - hours * 3600 if start_timestamp is None else float(start_timestamp)
    if not math.isfinite(start) or not 0 <= start < end or end - start > hours * 3600:
        raise ValueError("Invalid start_timestamp")
    radios = [str(p["radio_id"]) for p in radio_profiles or [] if p.get("radio_id")]
    radio_id = None if radio_id in (None, "all", "") else str(radio_id)
    if radio_id is not None and radio_id not in radios:
        raise ValueError("Unknown radio_id")
    if not _gate.acquire(blocking=False):
        raise PathAnalyticsUnavailable("Path analytics is busy; retry shortly")
    try:
        return _report(history, start, end, hours, radio_id, radios)
    finally:
        _gate.release()


def _report(history, start, end, hours, radio_id, radios):
    deadline = time.monotonic() + QUERY_SECONDS
    counts = defaultdict(int)
    identities = {}
    ingresses = {}
    total = _Stats()
    buckets = [_Stats() for _ in range(60)]
    excluded = defaultdict(int)
    limited = None
    scanned = 0
    oldest = None
    single = radios[0] if len(radios) == 1 else None
    query = """SELECT id, timestamp, type, route, rssi, snr, is_duplicate,
            substr(packet_hash,1,65) AS packet_hash,
            substr(original_path,1,1025) AS original_path,
            substr(rx_radio_id,1,128) AS rx_radio_id
        FROM packets INDEXED BY idx_packets_timestamp
        WHERE timestamp >= ? AND timestamp < ?
            AND (? IS NULL OR rx_radio_id = ? OR (rx_radio_id IS NULL AND ? = ?))
        ORDER BY timestamp DESC, id DESC LIMIT ?"""
    parameters = (start, end, radio_id, radio_id, single, radio_id, MAX_ROWS + 1)

    def check_budget():
        if time.monotonic() >= deadline:
            raise PathAnalyticsUnavailable("Path analytics exceeded its read budget")

    def path_key(hops, row):
        ingress = row["rx_radio_id"] or single
        ingress = ingresses.setdefault(ingress, ingress)
        # One packed path per distinct group, not per-hop strings or packet bodies.
        return bytes([len(hops[0]) // 2]) + bytes.fromhex("".join(hops)), ingress

    def unpack(key):
        packed, ingress = key
        size = packed[0]
        return tuple(
            packed[i : i + size].hex().upper() for i in range(1, len(packed), size)
        ), ingress

    def packet_identity(row):
        value = row["packet_hash"]
        if isinstance(value, str) and _PACKET_HASH.fullmatch(value):
            return identities.setdefault(value.upper(), len(identities))
        return None

    with history.monitoring_read_connection(
        cancel_event=threading.Event(), deadline=deadline
    ) as conn:
        # Both passes share one read snapshot. Concurrent WAL writers remain independent.
        conn.execute("BEGIN")
        for row in conn.execute(query, parameters):
            if scanned == MAX_ROWS:
                limited = "row_limit"
                break
            if scanned % 256 == 0:
                check_budget()
            hops = (
                _path(row["original_path"]) if row["route"] in (0, 1) and row["type"] != 9 else None
            )
            key = path_key(hops, row) if hops else None
            if key is not None and key not in counts and len(counts) == MAX_PATHS:
                limited = "path_limit"
                break
            scanned += 1
            oldest = row["timestamp"]
            if row["route"] not in (0, 1):
                excluded["direct_or_other_route"] += 1
            elif row["type"] == 9:
                excluded["trace"] += 1
            elif key is None:
                excluded["missing_or_invalid_path"] += 1
            else:
                counts[key] += 1
                identity = packet_identity(row)
                total.add(row, identity)
                index = min(59, int((row["timestamp"] - start) / ((end - start) / 60)))
                buckets[index].add(row, identity)

        chosen = sorted(counts, key=lambda k: (-counts[k], k[0], k[1] or ""))[:24]
        unpacked = {key: unpack(key) for key in chosen}
        wanted = {f"{len(hop) // 2}:{hop}" for hops, _ in unpacked.values() for hop in hops}
        node_stats = {key: _Stats() for key in wanted}
        group_stats = {key: _Stats() for key in chosen}
        samples = {key: [] for key in chosen}
        wanted_edges = set()
        for hops, ingress in unpacked.values():
            keys = [f"{len(hop) // 2}:{hop}" for hop in hops]
            wanted_edges.update(zip(keys, keys[1:]))
            wanted_edges.add((keys[-1], _observer(ingress)))
        edge_stats = {key: _Stats() for key in wanted_edges}
        # Detailed accumulators only for returned paths/nodes/edges. Never fetchall().
        if chosen:
            for index, row in enumerate(conn.execute(query, parameters)):
                if index >= scanned:
                    break
                if index % 256 == 0:
                    check_budget()
                if row["route"] not in (0, 1) or row["type"] == 9:
                    continue
                hops = _path(row["original_path"])
                if not hops:
                    continue
                key = path_key(hops, row)
                identity = packet_identity(row)
                if key in group_stats:
                    group_stats[key].add(row, identity)
                    if len(samples[key]) < 3:
                        samples[key].append(
                            {
                                "id": row["id"],
                                "timestamp": row["timestamp"],
                                "type": row["type"],
                                "packet_hash": row["packet_hash"] if identity is not None else None,
                                "is_duplicate": bool(row["is_duplicate"]),
                            }
                        )
                keys = [f"{len(hop) // 2}:{hop}" for hop in hops]
                for node in set(keys) & wanted:
                    node_stats[node].add(row, identity)
                pairs = set(zip(keys, keys[1:]))
                pairs.add((keys[-1], _observer(key[1])))
                for pair in pairs & wanted_edges:
                    edge_stats[pair].add(row, identity)

        matches = {key: [] for key in wanted}
        seen_keys = set()
        catalog_limited = False
        sizes = {int(key.split(":")[0]) for key in wanted}
        # Names describe the current advert catalogue, not historical authenticated identities.
        adverts = (
            conn.execute("""SELECT substr(pubkey,1,65) AS pubkey, substr(node_name,1,80) AS node_name
            FROM adverts WHERE is_repeater = 1 ORDER BY timestamp DESC, id DESC""")
            if wanted
            else ()
        )
        for row in adverts:
            public_key = row["pubkey"]
            if not isinstance(public_key, str) or not re.fullmatch(r"[0-9A-Fa-f]{64}", public_key):
                continue
            public_key = public_key.upper()
            if public_key in seen_keys:
                continue
            if len(seen_keys) == MAX_ADVERTS:
                catalog_limited = True
                break
            seen_keys.add(public_key)
            for size in sizes:
                key = f"{size}:{public_key[: size * 2]}"
                if key in matches:
                    matches[key].append({"public_key": public_key, "name": row["node_name"]})

    nodes = []
    for key in sorted(wanted):
        size, hop = key.split(":")
        candidates = matches[key]
        resolved = len(candidates) == 1 and not catalog_limited
        nodes.append(
            {
                "id": key,
                "hash": hop,
                "hash_bytes": int(size),
                "name": candidates[0]["name"] if resolved else None,
                "candidate_count": len(candidates),
                "candidates": candidates[:5],
                "resolution": "matched"
                if resolved
                else "ambiguous"
                if len(candidates) > 1
                else "unknown",
                **node_stats[key].public(),
            }
        )
    paths = []
    for key in chosen:
        hops, ingress = unpacked[key]
        paths.append(
            {
                "id": hashlib.sha256(json.dumps([key[0].hex(), ingress]).encode()).hexdigest()[:16],
                "hops": [f"{len(hop) // 2}:{hop}" for hop in hops],
                "radio_id": ingress,
                **group_stats[key].public(signal=True),
                "samples": samples[key],
            }
        )
    return {
        "start_timestamp": start,
        "end_timestamp": end,
        "hours": hours,
        "radio_id": radio_id,
        "summary": {**total.public(), "path_count": len(counts)},
        "coverage": {
            "scanned_rows": scanned,
            "max_rows": MAX_ROWS,
            "limited": limited,
            "oldest_scanned_timestamp": oldest,
            "excluded": dict(excluded),
            "shown_paths": len(chosen),
            "omitted_paths": len(counts) - len(chosen),
            "identity_catalog_limited": catalog_limited,
        },
        "nodes": nodes,
        "paths": paths,
        "edges": [
            {
                "source": a,
                "target": b,
                "kind": "last_hop" if b.startswith("observer:") else "sequence",
                **stats.public(signal=b.startswith("observer:")),
            }
            for (a, b), stats in sorted(edge_stats.items())
        ],
        "timeline": [
            {"timestamp": start + i * (end - start) / 60, **bucket.public()}
            for i, bucket in enumerate(buckets)
        ],
    }
