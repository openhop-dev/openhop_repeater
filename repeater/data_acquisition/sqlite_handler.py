import base64
import json
import logging
import math
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from openhop_core.protocol.packet_utils import calculate_lora_airtime_ms

logger = logging.getLogger("SQLiteHandler")


def _validate_transport_region_name(name: str) -> None:
    if not isinstance(name, str) or not name:
        raise ValueError("Transport region name must be a non-empty string")
    # MeshCore RegionMap::is_name_char checks unsigned bytes, including UTF-8.
    if any(byte not in b"-$#0123456789" and byte < ord("A") for byte in name.encode("utf-8")):
        raise ValueError(f"Transport region name {name!r} contains characters MeshCore disallows")


_room_push_state_resets: set[tuple[Path, str]] = set()
_room_push_state_reset_lock = threading.Lock()

# Only this fixed expression is interpolated in MCP queries. Values are bound separately.
_MONITORING_DROP_REASON = """CASE
    WHEN drop_reason IS NULL OR drop_reason = '' THEN NULL
    WHEN drop_reason IN ('Duplicate', 'No TX mode', 'Repeat disabled', 'Duty cycle limit',
        'Empty payload', 'Path too long', 'Invalid advert packet', 'Direct: no path',
        'Direct: not for us', 'Max flood hops limit reached', 'Path hop count at maximum',
        'Marked do not retransmit', 'Unscoped flood policy disabled',
        'Transport code not allowed to flood', 'Multipart', 'Path would exceed MAX_PATH_SIZE',
        'FLOOD loop detected (minimal)', 'FLOOD loop detected (moderate)',
        'FLOOD loop detected (strict)', 'advert rate limit exceeded', 'trace_received')
        THEN drop_reason
    WHEN drop_reason GLOB 'Max flood hops limit reached (*)' THEN 'Max flood hops limit reached'
    WHEN drop_reason GLOB 'advert penalty box active (*)' THEN 'advert penalty box active'
    WHEN drop_reason GLOB 'advert min-interval hit (*)' THEN 'advert min-interval hit'
    ELSE 'Other recorded reason' END"""

# Every column the airtime charts read. idx_packets_airtime must hold all of
# them: on slow storage the difference between an index-only range scan and a
# heap lookup per row is what keeps a 24 h window inside the client timeout.
AIRTIME_INDEX_COLUMNS = (
    "timestamp",
    "length",
    "payload_length",
    "transmitted",
    "rx_radio_id",
    "tx_radio_id",
    "tx_radio_ids",
)

AIRTIME_BUCKETS_QUERY = (
    "SELECT timestamp, length, transmitted, rx_radio_id, tx_radio_id, tx_radio_ids "
    "FROM packets WHERE timestamp >= ? AND timestamp <= ? ORDER BY timestamp ASC"
)

# Grouped on the attribution columns (all in idx_packets_airtime), so a week of
# traffic comes back as a few rows per bucket rather than one per packet.
RADIO_PACKET_RATES_QUERY = (
    "SELECT CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts, rx_radio_id, transmitted, "
    "tx_radio_id, tx_radio_ids, COUNT(*) AS n FROM packets "
    "WHERE timestamp >= ? AND timestamp <= ? "
    "GROUP BY bucket_ts, rx_radio_id, transmitted, tx_radio_id, tx_radio_ids"
)

# One pass for both the legacy packet_stats totals and the per-radio breakdown.
# INDEXED BY for the same reason as the packet_types query in get_packet_stats.
PACKET_STATS_BY_RADIO_QUERY = """
    SELECT
        rx_radio_id, transmitted, tx_radio_id, tx_radio_ids,
        COUNT(*) AS n,
        SUM(is_duplicate) AS duplicates,
        SUM(rssi) AS rssi_sum, COUNT(rssi) AS rssi_n,
        SUM(snr) AS snr_sum, COUNT(snr) AS snr_n,
        SUM(score) AS score_sum, COUNT(score) AS score_n,
        SUM(payload_length) AS payload_sum, COUNT(payload_length) AS payload_n,
        SUM(tx_delay_ms) AS delay_sum, COUNT(tx_delay_ms) AS delay_n
    FROM packets INDEXED BY idx_packets_timestamp
    WHERE timestamp > ?
    GROUP BY rx_radio_id, transmitted, tx_radio_id, tx_radio_ids
"""

PATH_EXPLORER_PACKETS_QUERY = """SELECT id, timestamp, type, route, rssi, snr, is_duplicate,
        substr(packet_hash,1,65) AS packet_hash,
        substr(original_path,1,1025) AS original_path,
        substr(rx_radio_id,1,128) AS rx_radio_id
    FROM packets INDEXED BY idx_packets_timestamp
    WHERE timestamp >= ? AND timestamp < ?
        AND (? IS NULL OR rx_radio_id = ? OR (rx_radio_id IS NULL AND ? = ?))
    ORDER BY timestamp DESC, id DESC LIMIT ?"""

PATH_EXPLORER_ADVERTS_QUERY = """SELECT substr(pubkey,1,65) AS pubkey,
        substr(node_name,1,80) AS node_name
    FROM adverts WHERE is_repeater = 1 ORDER BY timestamp DESC, id DESC"""

# Neighbour history. A NULL radio parameter disables the rx_radio_id filter, so
# each variant stays one fixed query rather than SQL assembled per call.
NEIGHBOR_HISTORY_ROWS_QUERY = """
    SELECT
        timestamp,
        rssi,
        snr,
        score,
        is_duplicate,
        packet_hash,
        type,
        route,
        original_path,
        rx_radio_id
    FROM packets INDEXED BY idx_packets_upstream_time
    WHERE upstream_hash = ?
      AND upstream_hash_size = ?
      AND timestamp >= ?
      AND (? IS NULL OR rx_radio_id = ?)
    ORDER BY timestamp DESC
    LIMIT ?
"""

NEIGHBOR_HISTORY_BUCKETS_QUERY = """
    SELECT
        CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
        COUNT(*) AS n,
        SUM(is_duplicate) AS dup,
        MAX(timestamp) AS last_ts,
        AVG(score) AS score,
        AVG(rssi) AS rssi,
        AVG(snr) AS snr
    FROM packets INDEXED BY idx_packets_upstream_time
    WHERE upstream_hash = ?
      AND upstream_hash_size = ?
      AND timestamp >= ?
      AND (? IS NULL OR rx_radio_id = ?)
    GROUP BY bucket_ts
    ORDER BY bucket_ts DESC
    LIMIT ?
"""

NEIGHBOR_HISTORY_BUCKETS_BY_RADIO_QUERY = """
    SELECT
        CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
        rx_radio_id,
        COUNT(*) AS n,
        SUM(is_duplicate) AS dup,
        MAX(timestamp) AS last_ts,
        AVG(score) AS score,
        AVG(rssi) AS rssi,
        AVG(snr) AS snr
    FROM packets INDEXED BY idx_packets_upstream_time
    WHERE upstream_hash = ?
      AND upstream_hash_size = ?
      AND timestamp >= ?
      AND (? IS NULL OR rx_radio_id = ?)
    GROUP BY bucket_ts, rx_radio_id
    ORDER BY bucket_ts DESC, rx_radio_id DESC
    LIMIT ?
"""

# Noise floor and CRC error samples. Each variant is a fixed query: concatenating
# a radio filter trips bandit B608, and naming the radio in its own query also
# lets the planner reach for idx_noise_radio_time / idx_crc_radio_time instead of
# scanning the whole window and discarding the other radio's rows.
NOISE_FLOOR_HISTORY_QUERY = """
    SELECT timestamp, noise_floor_dbm, radio_id
    FROM noise_floor
    WHERE timestamp > ?
    ORDER BY timestamp DESC
    LIMIT ?
    OFFSET ?
"""

NOISE_FLOOR_HISTORY_BY_RADIO_QUERY = """
    SELECT timestamp, noise_floor_dbm, radio_id
    FROM noise_floor INDEXED BY idx_noise_radio_time
    WHERE radio_id = ?
      AND timestamp > ?
    ORDER BY timestamp DESC
    LIMIT ?
    OFFSET ?
"""

NOISE_FLOOR_STATS_QUERY = """
    SELECT
        COUNT(*) as measurement_count,
        AVG(noise_floor_dbm) as avg_noise_floor,
        MIN(noise_floor_dbm) as min_noise_floor,
        MAX(noise_floor_dbm) as max_noise_floor
    FROM noise_floor
    WHERE timestamp > ?
"""

NOISE_FLOOR_STATS_BY_RADIO_QUERY = """
    SELECT
        COUNT(*) as measurement_count,
        AVG(noise_floor_dbm) as avg_noise_floor,
        MIN(noise_floor_dbm) as min_noise_floor,
        MAX(noise_floor_dbm) as max_noise_floor
    FROM noise_floor INDEXED BY idx_noise_radio_time
    WHERE radio_id = ?
      AND timestamp > ?
"""

CRC_ERROR_HISTORY_QUERY = """
    SELECT timestamp, count, radio_id
    FROM crc_errors
    WHERE timestamp > ?
    ORDER BY timestamp DESC
    LIMIT ?
"""

CRC_ERROR_HISTORY_BY_RADIO_QUERY = """
    SELECT timestamp, count, radio_id
    FROM crc_errors INDEXED BY idx_crc_radio_time
    WHERE radio_id = ?
      AND timestamp > ?
    ORDER BY timestamp DESC
    LIMIT ?
"""

CRC_ERROR_COUNT_QUERY = "SELECT COALESCE(SUM(count), 0) FROM crc_errors WHERE timestamp > ?"

CRC_ERROR_COUNT_BY_RADIO_QUERY = (
    "SELECT COALESCE(SUM(count), 0) FROM crc_errors INDEXED BY idx_crc_radio_time "
    "WHERE radio_id = ? AND timestamp > ?"
)

# Per-radio LBT, read from packet_egress rather than packets: one row per
# physical send, so a packet fanned out across a bridge is counted on each radio
# it went out on, and a send that failed on one radio is counted there too.
# Written out in full rather than sharing a CTE constant: bandit B608 flags any
# query built by concatenation, even from literals.
LBT_EGRESS_BUCKETS_QUERY = """
    WITH egress AS (
        SELECT
            CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
            radio_id,
            CASE
                WHEN lbt_attempts IS NULL OR lbt_attempts < 0 THEN 1
                ELSE lbt_attempts + 1
            END AS attempts_total,
            CASE WHEN success = 1 THEN 1 ELSE 0 END AS tx_success,
            CASE WHEN COALESCE(lbt_channel_busy, 0) = 1 THEN 1 ELSE 0 END AS busy
        FROM packet_egress INDEXED BY idx_packet_egress_time_radio
        WHERE timestamp >= ?
          AND timestamp <= ?
    )
    SELECT
        bucket_ts,
        radio_id,
        COUNT(*) AS transmissions,
        SUM(attempts_total) AS total_attempts,
        SUM(CASE WHEN attempts_total = 1 THEN 1 ELSE 0 END) AS attempts_1,
        SUM(CASE WHEN attempts_total = 2 THEN 1 ELSE 0 END) AS attempts_2,
        SUM(CASE WHEN attempts_total = 3 THEN 1 ELSE 0 END) AS attempts_3,
        SUM(CASE WHEN attempts_total >= 4 THEN 1 ELSE 0 END) AS attempts_4_plus,
        SUM(CASE WHEN attempts_total > 1 THEN 1 ELSE 0 END) AS retry_packets,
        SUM(CASE WHEN tx_success = 1 AND attempts_total = 1 THEN 1 ELSE 0 END)
            AS first_attempt_success,
        SUM(CASE WHEN tx_success = 0 THEN 1 ELSE 0 END) AS failed_transmissions,
        SUM(busy) AS busy_channel_events,
        SUM(CASE WHEN attempts_total >= ? THEN 1 ELSE 0 END) AS severe_contention_count,
        MAX(attempts_total) AS max_attempts
    FROM egress
    GROUP BY bucket_ts, radio_id
    ORDER BY bucket_ts ASC
"""

LBT_EGRESS_DISTRIBUTION_QUERY = """
    WITH egress AS (
        SELECT
            CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
            radio_id,
            CASE
                WHEN lbt_attempts IS NULL OR lbt_attempts < 0 THEN 1
                ELSE lbt_attempts + 1
            END AS attempts_total,
            CASE WHEN success = 1 THEN 1 ELSE 0 END AS tx_success,
            CASE WHEN COALESCE(lbt_channel_busy, 0) = 1 THEN 1 ELSE 0 END AS busy
        FROM packet_egress INDEXED BY idx_packet_egress_time_radio
        WHERE timestamp >= ?
          AND timestamp <= ?
    )
    SELECT bucket_ts, radio_id, attempts_total, COUNT(*) AS cnt
    FROM egress
    GROUP BY bucket_ts, radio_id, attempts_total
    ORDER BY bucket_ts ASC, attempts_total ASC
"""

ROUTE_NAMES = {0: "Transport Flood", 1: "Flood", 2: "Direct", 3: "Transport Direct"}

# Tables that stay in repeater.db (attached as ``durable``). Everything else
# found in a pre-split repeater.db is volatile.
DURABLE_TABLES = frozenset(
    {
        "api_tokens",
        "acl_entries",
        "transport_keys",
        "companion_contacts",
        "companion_channels",
        "companion_prefs",
    }
)


def decode_tx_radio_ids(value) -> Optional[list]:
    """Return a stored ``tx_radio_ids`` value as a list, or None when it holds none."""
    if isinstance(value, list):
        return value
    if not isinstance(value, str):
        return None
    try:
        decoded = json.loads(value)
    except ValueError:
        return None
    return decoded if isinstance(decoded, list) else None


def packet_carriers(transmitted, rx_radio_id, tx_radio_id, tx_radio_ids) -> Tuple[list, list]:
    """Return ``(rx_ids, tx_ids)``: the stored radio ids one packet row occupied.

    A forwarded row is a reception on its ingress radio (none when this node
    originated the packet) plus one transmission per successful egress, falling
    back to the scalar ``tx_radio_id`` for rows written before fan-out. Any other
    row is a reception, duplicates included. Ids come back as stored; map them
    onto the active radios with ``RadioResolver``.
    """
    if not transmitted:
        return [rx_radio_id], []
    rx_ids = [rx_radio_id] if rx_radio_id is not None else []
    return rx_ids, decode_tx_radio_ids(tx_radio_ids) or [tx_radio_id]


def _lbt_weighted_percentile(attempt_counts: dict, q: float) -> Optional[float]:
    total = sum(int(v) for v in attempt_counts.values())
    if total <= 0:
        return None

    q = max(0.0, min(1.0, float(q)))
    # Use nearest-rank percentile so p95 on sparse samples doesn't
    # systematically under-report tail attempts.
    rank = max(1, int(math.ceil(total * q)))
    running = 0
    for attempt in sorted(int(k) for k in attempt_counts.keys()):
        running += int(attempt_counts.get(attempt, 0))
        if running >= rank:
            return float(attempt)
    return float(max(int(k) for k in attempt_counts.keys()))


def _lbt_distributions(dist_rows) -> Tuple[dict, dict]:
    """Fold attempt-count rows into per-bucket and overall distributions."""
    dist_by_bucket: dict = {}
    overall_dist: dict = {}
    for row in dist_rows:
        bucket_ts = int(row["bucket_ts"])
        attempt = int(row["attempts_total"])
        count = int(row["cnt"])
        bucket_dist = dist_by_bucket.setdefault(bucket_ts, {})
        bucket_dist[attempt] = bucket_dist.get(attempt, 0) + count
        overall_dist[attempt] = overall_dist.get(attempt, 0) + count
    return dist_by_bucket, overall_dist


def _lbt_bucket_series(
    aggregate_rows,
    dist_by_bucket: dict,
    start_timestamp: float,
    end_timestamp: float,
    bucket_seconds: int,
) -> list:
    """Expand grouped LBT counters onto every bucket in the window.

    Empty buckets are kept so a chart draws a gap rather than joining across
    hours of silence.
    """
    bucket_map: dict = {}
    start_bucket = int(float(start_timestamp) // bucket_seconds) * bucket_seconds
    end_bucket = int(float(end_timestamp) // bucket_seconds) * bucket_seconds
    for bucket_ts in range(start_bucket, end_bucket + 1, bucket_seconds):
        bucket_map[bucket_ts] = {
            "timestamp": bucket_ts,
            "transmissions": 0,
            "total_attempts": 0,
            "attempts_1": 0,
            "attempts_2": 0,
            "attempts_3": 0,
            "attempts_4_plus": 0,
            "retry_packets": 0,
            "first_attempt_success": 0,
            "failed_transmissions": 0,
            "busy_channel_events": 0,
            "severe_contention_count": 0,
            "max_attempts": 0,
        }

    for row in aggregate_rows:
        bucket_ts = int(row["bucket_ts"])
        if bucket_ts not in bucket_map:
            bucket_map[bucket_ts] = {
                "timestamp": bucket_ts,
                "transmissions": 0,
                "total_attempts": 0,
                "attempts_1": 0,
                "attempts_2": 0,
                "attempts_3": 0,
                "attempts_4_plus": 0,
                "retry_packets": 0,
                "first_attempt_success": 0,
                "failed_transmissions": 0,
                "busy_channel_events": 0,
                "severe_contention_count": 0,
                "max_attempts": 0,
            }
        bucket_map[bucket_ts].update(
            {
                "transmissions": int(row["transmissions"] or 0),
                "total_attempts": int(row["total_attempts"] or 0),
                "attempts_1": int(row["attempts_1"] or 0),
                "attempts_2": int(row["attempts_2"] or 0),
                "attempts_3": int(row["attempts_3"] or 0),
                "attempts_4_plus": int(row["attempts_4_plus"] or 0),
                "retry_packets": int(row["retry_packets"] or 0),
                "first_attempt_success": int(row["first_attempt_success"] or 0),
                "failed_transmissions": int(row["failed_transmissions"] or 0),
                "busy_channel_events": int(row["busy_channel_events"] or 0),
                "severe_contention_count": int(row["severe_contention_count"] or 0),
                "max_attempts": int(row["max_attempts"] or 0),
            }
        )

    buckets = []
    for bucket_ts in sorted(bucket_map.keys()):
        bucket = bucket_map[bucket_ts]
        transmissions = int(bucket["transmissions"])
        total_attempts = int(bucket["total_attempts"])
        attempts_3_plus = int(bucket["attempts_3"] + bucket["attempts_4_plus"])

        median_attempts = _lbt_weighted_percentile(dist_by_bucket.get(bucket_ts, {}), 0.5)
        p95_attempts = _lbt_weighted_percentile(dist_by_bucket.get(bucket_ts, {}), 0.95)

        retry_rate_pct = None
        first_attempt_success_rate_pct = None
        avg_attempts = None
        attempts_3_plus_pct = None
        attempts_4_plus_pct = None
        severe_contention_pct = None

        if transmissions > 0:
            retry_rate_pct = (bucket["retry_packets"] * 100.0) / transmissions
            first_attempt_success_rate_pct = (
                bucket["first_attempt_success"] * 100.0
            ) / transmissions
            avg_attempts = total_attempts / transmissions
            attempts_3_plus_pct = (attempts_3_plus * 100.0) / transmissions
            attempts_4_plus_pct = (bucket["attempts_4_plus"] * 100.0) / transmissions
            severe_contention_pct = (bucket["severe_contention_count"] * 100.0) / transmissions

        buckets.append(
            {
                "timestamp": bucket_ts,
                "transmissions": transmissions,
                "total_attempts": total_attempts,
                "first_attempt_success": int(bucket["first_attempt_success"]),
                "retry_packets": int(bucket["retry_packets"]),
                "retry_rate_pct": retry_rate_pct,
                "first_attempt_success_rate_pct": first_attempt_success_rate_pct,
                "avg_attempts": avg_attempts,
                "median_attempts": median_attempts,
                "p95_attempts": p95_attempts,
                "max_attempts": int(bucket["max_attempts"]),
                "attempts_1": int(bucket["attempts_1"]),
                "attempts_2": int(bucket["attempts_2"]),
                "attempts_3": int(bucket["attempts_3"]),
                "attempts_4_plus": int(bucket["attempts_4_plus"]),
                "attempts_3_plus": int(attempts_3_plus),
                "attempts_3_plus_pct": attempts_3_plus_pct,
                "attempts_4_plus_pct": attempts_4_plus_pct,
                "failed_transmissions": int(bucket["failed_transmissions"]),
                "busy_channel_events": int(bucket["busy_channel_events"]),
                "severe_contention_count": int(bucket["severe_contention_count"]),
                "severe_contention_pct": severe_contention_pct,
            }
        )
    return buckets


def _lbt_radio_series(
    bucket_rows,
    dist_rows,
    resolver: "RadioResolver",
    start_timestamp: float,
    end_timestamp: float,
    bucket_seconds: int,
    severe_attempt_threshold: int,
) -> Tuple[list, int]:
    """Split per-egress LBT rows into one bucket series and summary per radio.

    Returns ``(radios, unattributed)``. A row whose radio is no longer
    configured is counted as unattributed rather than folded into another
    radio's contention figures, which would blame the wrong band.
    """
    buckets_by_radio: dict = {radio_id: [] for radio_id in resolver.order}
    dists_by_radio: dict = {radio_id: [] for radio_id in resolver.order}
    unattributed = 0

    for row in bucket_rows:
        radio_id = resolver.resolve(row["radio_id"])
        if radio_id is None:
            unattributed += int(row["transmissions"] or 0)
            continue
        buckets_by_radio[radio_id].append(row)

    for row in dist_rows:
        radio_id = resolver.resolve(row["radio_id"])
        if radio_id is not None:
            dists_by_radio[radio_id].append(row)

    radios = []
    for radio_id in resolver.order:
        dist_by_bucket, overall_dist = _lbt_distributions(dists_by_radio[radio_id])
        buckets = _lbt_bucket_series(
            buckets_by_radio[radio_id],
            dist_by_bucket,
            start_timestamp,
            end_timestamp,
            bucket_seconds,
        )
        radios.append(
            {
                "radio_id": radio_id,
                "summary": _lbt_summary(buckets, overall_dist, severe_attempt_threshold),
                "buckets": buckets,
            }
        )
    return radios, unattributed


def _lbt_summary(buckets: list, overall_dist: dict, severe_attempt_threshold: int) -> dict:
    """Roll a bucket series up into the window summary."""
    total_transmissions = int(sum(b["transmissions"] for b in buckets))
    total_attempts = int(sum(b["total_attempts"] for b in buckets))
    first_attempt_success = int(sum(b["first_attempt_success"] for b in buckets))
    retry_packets = int(sum(b["retry_packets"] for b in buckets))
    attempts_1 = int(sum(b["attempts_1"] for b in buckets))
    attempts_2 = int(sum(b["attempts_2"] for b in buckets))
    attempts_3 = int(sum(b["attempts_3"] for b in buckets))
    attempts_4_plus = int(sum(b["attempts_4_plus"] for b in buckets))
    attempts_3_plus = int(attempts_3 + attempts_4_plus)
    failed_transmissions = int(sum(b["failed_transmissions"] for b in buckets))
    busy_channel_events = int(sum(b["busy_channel_events"] for b in buckets))
    severe_contention_count = int(sum(b["severe_contention_count"] for b in buckets))
    max_attempts = int(max([b["max_attempts"] for b in buckets], default=0))

    retry_rate_pct = None
    first_attempt_success_rate_pct = None
    avg_attempts = None
    attempts_3_plus_pct = None
    attempts_4_plus_pct = None
    severe_contention_pct = None

    if total_transmissions > 0:
        retry_rate_pct = (retry_packets * 100.0) / total_transmissions
        first_attempt_success_rate_pct = (first_attempt_success * 100.0) / total_transmissions
        avg_attempts = total_attempts / total_transmissions
        attempts_3_plus_pct = (attempts_3_plus * 100.0) / total_transmissions
        attempts_4_plus_pct = (attempts_4_plus * 100.0) / total_transmissions
        severe_contention_pct = (severe_contention_count * 100.0) / total_transmissions

    worst_bucket = None
    scored_buckets = [
        b
        for b in buckets
        if int(b.get("transmissions", 0)) > 0 and b.get("retry_rate_pct") is not None
    ]
    if scored_buckets:
        worst = max(scored_buckets, key=lambda item: float(item.get("retry_rate_pct") or 0.0))
        worst_bucket = {
            "timestamp": int(worst["timestamp"]),
            "retry_rate_pct": float(worst.get("retry_rate_pct") or 0.0),
            "attempts_3_plus_pct": float(worst.get("attempts_3_plus_pct") or 0.0),
            "max_attempts": int(worst.get("max_attempts") or 0),
            "transmissions": int(worst.get("transmissions") or 0),
        }

    summary = {
        "total_transmissions": total_transmissions,
        "total_attempts": total_attempts,
        "first_attempt_success": first_attempt_success,
        "retry_packets": retry_packets,
        "retry_rate_pct": retry_rate_pct,
        "first_attempt_success_rate_pct": first_attempt_success_rate_pct,
        "avg_attempts": avg_attempts,
        "median_attempts": _lbt_weighted_percentile(overall_dist, 0.5),
        "p95_attempts": _lbt_weighted_percentile(overall_dist, 0.95),
        "max_attempts": max_attempts,
        "attempts_1": attempts_1,
        "attempts_2": attempts_2,
        "attempts_3": attempts_3,
        "attempts_4_plus": attempts_4_plus,
        "attempts_3_plus": attempts_3_plus,
        "attempts_3_plus_pct": attempts_3_plus_pct,
        "attempts_4_plus_pct": attempts_4_plus_pct,
        "failed_transmissions": failed_transmissions,
        "busy_channel_events": busy_channel_events,
        "severe_contention_count": severe_contention_count,
        "severe_contention_pct": severe_contention_pct,
        "severe_attempt_threshold": severe_attempt_threshold,
        "has_lbt_data": total_transmissions > 0,
        "worst_bucket": worst_bucket,
    }
    return summary


class RadioResolver:
    """Map stored radio ids onto the active radios, in configured order.

    With one radio every row belongs to it, which keeps pre-Fabric history (whose
    radio id columns are NULL) attributed as before. With two or more, a missing
    id, or one that is no longer configured, resolves to None and is counted as
    unattributed rather than guessed onto the default radio.
    """

    def __init__(self, radio_profiles: Optional[list]):
        order: list = []
        for profile in radio_profiles or []:
            if not isinstance(profile, dict):
                continue
            radio_id = str(profile.get("radio_id") or "radio0")
            if radio_id not in order:
                order.append(radio_id)
        self.order = order or ["radio0"]
        self.multi = len(self.order) > 1

    def resolve(self, radio_id) -> Optional[str]:
        if not self.multi:
            return self.order[0]
        if radio_id is None:
            return None
        radio_id = str(radio_id)
        return radio_id if radio_id in self.order else None


def route_totals(counts: dict) -> dict:
    """Name per-route-type counts the way ``get_route_stats`` has always reported them."""
    totals = {}
    other = 0
    for route_type, count in sorted(counts.items()):
        if 0 <= route_type <= 3:
            totals[ROUTE_NAMES[route_type]] = count
        else:
            other += count
    if other > 0:
        totals["Other Routes (>3)"] = other
    return totals


def _mean(total: float, count: int) -> Optional[float]:
    return total / count if count else None


def _packet_stats_by_radio(groups, resolver: RadioResolver) -> Tuple[dict, dict]:
    """Fold ``PACKET_STATS_BY_RADIO_QUERY`` groups into legacy totals and per-radio stats.

    The legacy totals keep their meaning: every row counts once, and a relay sent
    on both radios is one transmitted packet. Per radio, ``transmissions`` counts
    physical sends, so that relay is one transmission on each radio.
    """
    total = transmitted_total = 0
    sums = {name: [0.0, 0] for name in ("rssi", "snr", "score", "payload", "delay")}
    per_radio = {
        radio_id: {
            "radio_id": radio_id,
            "received": 0,
            "duplicates": 0,
            "dropped": 0,
            "transmissions": 0,
            "rssi": [0.0, 0],
            "snr": [0.0, 0],
        }
        for radio_id in resolver.order
    }
    unattributed_rx = unattributed_tx = 0

    for row in groups:
        n = int(row["n"])
        transmitted = bool(row["transmitted"])
        total += n
        if transmitted:
            transmitted_total += n
        for name, pair in sums.items():
            if row[f"{name}_n"]:
                pair[0] += row[f"{name}_sum"]
                pair[1] += row[f"{name}_n"]

        rx_ids, tx_ids = packet_carriers(
            transmitted, row["rx_radio_id"], row["tx_radio_id"], row["tx_radio_ids"]
        )
        for stored_id in rx_ids:
            radio_id = resolver.resolve(stored_id)
            if radio_id is None:
                unattributed_rx += n
                continue
            entry = per_radio[radio_id]
            entry["received"] += n
            entry["duplicates"] += int(row["duplicates"] or 0)
            if not transmitted:
                entry["dropped"] += n
            for name in ("rssi", "snr"):
                if row[f"{name}_n"]:
                    entry[name][0] += row[f"{name}_sum"]
                    entry[name][1] += row[f"{name}_n"]
        for stored_id in tx_ids:
            radio_id = resolver.resolve(stored_id)
            if radio_id is None:
                unattributed_tx += n
            else:
                per_radio[radio_id]["transmissions"] += n

    stats = {
        # SUM() over an empty window is NULL; keep reporting it the same way.
        "total_packets": total,
        "transmitted_packets": transmitted_total if total else None,
        "dropped_packets": total - transmitted_total if total else None,
        "avg_rssi": _mean(*sums["rssi"]),
        "avg_snr": _mean(*sums["snr"]),
        "avg_score": _mean(*sums["score"]),
        "avg_payload_length": _mean(*sums["payload"]),
        "avg_tx_delay": _mean(*sums["delay"]),
    }
    radios = []
    for radio_id in resolver.order:
        entry = per_radio[radio_id]
        rssi = _mean(*entry.pop("rssi"))
        snr = _mean(*entry.pop("snr"))
        entry["avg_rssi"] = None if rssi is None else round(rssi, 1)
        entry["avg_snr"] = None if snr is None else round(snr, 1)
        radios.append(entry)
    return stats, {
        "radios": radios,
        "unattributed_rx_count": unattributed_rx,
        "unattributed_tx_count": unattributed_tx,
    }


class MonitoringStorageError(Exception):
    """Strict read failures, separate from legacy storage's empty-on-error APIs."""

    def __init__(self, code="unavailable"):
        self.code = code if code in ("unavailable", "timeout", "cancelled") else "unavailable"
        super().__init__(self.code)


class _PathExplorerSnapshot:
    """Stream metadata from one snapshot without retaining rows or packet bodies."""

    def __init__(self, connection, parameters):
        self._connection = connection
        self._parameters = parameters

    def packets(self):
        return self._connection.execute(PATH_EXPLORER_PACKETS_QUERY, self._parameters)

    def adverts(self):
        return self._connection.execute(PATH_EXPLORER_ADVERTS_QUERY)


class SQLiteHandler:
    def __init__(self, storage_dir: Path, volatile_dir: Optional[Path] = None):
        self.storage_dir = storage_dir
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.sqlite_path = self.storage_dir / "repeater.db"
        # volatile_dir lets the volatile database live elsewhere (e.g. tmpfs) than storage_dir.
        self.volatile_dir = Path(volatile_dir) if volatile_dir else self.storage_dir
        self.volatile_dir.mkdir(parents=True, exist_ok=True)
        self.volatile_path = self.volatile_dir / "repeater-volatile.db"
        self._api_token_last_used_updates = {}
        self._api_token_last_used_interval_sec = 300
        self._hot_cache_ttl_sec = 60
        self._packet_stats_cache = {}
        self._packet_type_stats_cache = {}
        self._neighbors_cache = {"timestamp": 0.0, "value": None}
        # Optional callback fired after any transport_keys (region) write, so the
        # daemon can rebuild the flood-reply RegionMap. Fired after commit, in the
        # writer's thread; see set_transport_keys_changed_callback.
        self._transport_keys_changed_cb = None
        # Counts purges of companion_message_history. A companion's writer stamps
        # each row with it as the row is queued, and companion_record_history
        # refuses a row queued before a purge that has committed since.
        self.history_generation = 0
        # Thread-local storage for persistent SQLite connections.
        # Opening a new connection on every DB call is expensive on SD-card
        # storage: each sqlite3.connect() call triggers file-system operations
        # and each subsequent PRAGMA runs as a round-trip.  Thread-local keeps
        # one long-lived connection per thread (typically one for the write
        # executor and one for the event-loop / HTTP threads), eliminating
        # repeated setup overhead while maintaining correct isolation.
        self._local = threading.local()
        self._import_legacy_volatile_tables()
        self._init_database()
        self._run_migrations()

    def _import_legacy_volatile_tables(self) -> None:
        """Carry the history of a pre-split ``repeater.db`` over to ``repeater-volatile.db``.

        Runs only when the volatile file sits next to ``repeater.db`` (no separate
        ``volatile_dir``) and does not exist yet, i.e. on the first start after an
        upgrade. With a ``volatile_dir`` on tmpfs the file is absent at every boot, and
        copying stale rows from the SD card each time would defeat the purpose, so
        nothing is imported there. The old tables stay in ``repeater.db``: removing them
        is a separate, explicit step. The import is built in a temporary file and
        renamed, so an interrupted import leaves no half-filled volatile database.
        """
        try:
            same_dir = self.volatile_path.parent.resolve() == self.sqlite_path.parent.resolve()
        except OSError:
            return
        if not same_dir or self.volatile_path.exists() or not self.sqlite_path.exists():
            return
        tmp_path = self.volatile_path.with_name(self.volatile_path.name + ".import")
        try:
            tmp_path.unlink(missing_ok=True)
            conn = sqlite3.connect(str(tmp_path))
            try:
                conn.execute("ATTACH DATABASE ? AS legacy", (str(self.sqlite_path),))
                tables = [
                    (name, sql)
                    for name, sql in conn.execute(
                        "SELECT name, sql FROM legacy.sqlite_master WHERE type='table' "
                        "AND name NOT LIKE 'sqlite_%' AND name != 'migrations'"
                    ).fetchall()
                    if name not in DURABLE_TABLES and sql
                ]
                if not tables:
                    tmp_path.unlink(missing_ok=True)
                    return
                logger.warning(
                    f"Starting migration of {len(tables)} volatile tables from legacy "
                    f"{self.sqlite_path} to {self.volatile_path}"
                )
                total_rows = 0
                for name, sql in tables:
                    conn.execute(sql)
                    # name comes from sqlite_master (not user input) and is quoted.
                    quoted = '"' + name.replace('"', '""') + '"'
                    sql = f"INSERT INTO main.{quoted} SELECT * FROM legacy.{quoted}"  # nosec B608
                    copied = conn.execute(sql).rowcount
                    total_rows += max(copied, 0)
                names = [name for name, _ in tables]
                for tbl, sql in conn.execute(
                    "SELECT tbl_name, sql FROM legacy.sqlite_master WHERE type='index' "
                    "AND sql IS NOT NULL"
                ).fetchall():
                    if tbl in names:
                        conn.execute(sql)
                conn.commit()
            finally:
                conn.close()
            os.replace(tmp_path, self.volatile_path)
            logger.info(
                f"Migration done: copied {total_rows} rows in {len(tables)} volatile tables "
                f"from {self.sqlite_path} to {self.volatile_path}; "
                f"the old tables were left in place"
            )
        except Exception as e:
            logger.warning(f"Could not import legacy history from {self.sqlite_path}: {e}")
            tmp_path.unlink(missing_ok=True)

    def _connect(self) -> sqlite3.Connection:
        """Return a persistent thread-local SQLite connection.

        The first call from a given thread opens the connection and configures
        it once.  Subsequent calls from the same thread return the cached
        connection, avoiding per-call connection overhead and repeated PRAGMA
        round-trips.

        WAL (Write-Ahead Logging) mode:
          Default journal mode (DELETE) takes an exclusive lock for every write,
          blocking all readers.  WAL allows one writer and multiple readers to
          operate concurrently — critical on SD-card storage where a single
          write can take 5–20 ms.

        synchronous (per database):
          ``main`` (volatile) uses NORMAL: WAL frames are flushed only at
          checkpoints, significantly faster on SD cards, and losing the last
          transactions is harmless for statistics.  ``durable`` uses FULL so
          that tokens, ACL and transport keys are flushed at every commit;
          those writes are rare, so the fsync cost is negligible.

        busy_timeout=5000:
          Under concurrent access SQLite would immediately raise
          'database is locked'.  5 s of automatic retry eliminates transient
          contention errors when the write executor and the HTTP thread
          briefly compete for the WAL write lock.
        """
        conn = getattr(self._local, "conn", None)
        if conn is None:
            # Two databases on one connection. ``main`` is repeater-volatile.db
            # (packets, stats; may live on tmpfs and start empty at every boot);
            # ``durable`` is repeater.db (tokens, ACL, transport keys, companion
            # contacts/channels/prefs; stays on disk). Unqualified table names
            # resolve in ``main`` first, then ``durable``, so queries are
            # unchanged; only the DDL of durable tables names its schema.
            conn = sqlite3.connect(str(self.volatile_path))
            conn.execute("ATTACH DATABASE ? AS durable", (str(self.sqlite_path),))
            conn.execute("PRAGMA main.journal_mode=WAL")
            conn.execute("PRAGMA durable.journal_mode=WAL")
            # NORMAL for volatile data (fast, losing the tail is harmless); FULL for
            # durable data so tokens, ACL and transport keys survive a power loss.
            conn.execute("PRAGMA main.synchronous=NORMAL")
            conn.execute("PRAGMA durable.synchronous=FULL")
            conn.execute("PRAGMA busy_timeout=5000")
            self._local.conn = conn
        return conn

    @contextmanager
    def monitoring_read_connection(self, *, cancel_event, deadline):
        """Own one existing-file-only connection in this worker, and always close it.

        No persistent/thread-local connection, schema creation, WAL-mode change or
        migration is permitted on this path. Busy waits and VM execution are bounded.
        """
        conn = None
        try:
            remaining = deadline - time.monotonic()
            if cancel_event.is_set():
                raise MonitoringStorageError("cancelled")
            if remaining <= 0:
                raise MonitoringStorageError("timeout")
            # Everything the monitoring tools read (packets, egress, network usage) is
            # volatile, so only repeater-volatile.db is opened.
            uri = Path(self.volatile_path).resolve().as_uri() + "?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=min(0.05, remaining))
            conn.row_factory = sqlite3.Row
            conn.set_progress_handler(
                lambda: int(cancel_event.is_set() or time.monotonic() >= deadline), 1000
            )
            conn.execute("PRAGMA query_only=ON")
            yield conn
            if cancel_event.is_set():
                raise MonitoringStorageError("cancelled")
            if time.monotonic() >= deadline:
                raise MonitoringStorageError("timeout")
        except (sqlite3.Error, OSError, ValueError):
            code = (
                "cancelled"
                if cancel_event.is_set()
                else "timeout"
                if time.monotonic() >= deadline
                else "unavailable"
            )
            raise MonitoringStorageError(code) from None
        finally:
            if conn is not None:
                # close rolls back any still-open read transaction, including on
                # progress-handler interrupts. It must run on the owning thread.
                conn.close()

    @contextmanager
    def path_explorer_snapshot(
        self,
        *,
        start_timestamp,
        end_timestamp,
        radio_id,
        single_radio_id,
        row_limit,
        cancel_event,
        deadline,
    ):
        """Keep both packet passes and the advert catalogue on one bounded read snapshot.

        The caller owns aggregation limits, including the extra packet row used
        to detect truncation and the count of distinct valid advert identities.
        """
        parameters = (
            start_timestamp,
            end_timestamp,
            radio_id,
            radio_id,
            single_radio_id,
            radio_id,
            row_limit,
        )
        with self.monitoring_read_connection(cancel_event=cancel_event, deadline=deadline) as conn:
            conn.execute("BEGIN")
            yield _PathExplorerSnapshot(conn, parameters)

    def query_packet_metadata(
        self,
        *,
        start_timestamp,
        end_timestamp,
        packet_type=None,
        route=None,
        packet_hash=None,
        before=None,
        limit=50,
        cancel_event,
        deadline,
    ) -> dict:
        """Strict half-open metadata-only SQL read; never deserialize packet bodies."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("invalid row limit")
        filters = " AND timestamp < ?"
        params = [start_timestamp, end_timestamp]
        if before is not None and before["timestamp"] < end_timestamp:
            # Make the cursor the index seek bound instead of rescanning earlier pages.
            filters = " AND (timestamp, id) < (?, ?)"
            params = [start_timestamp, before["timestamp"], before["id"]]
        if packet_hash is not None:
            filters += " AND packet_hash = ?"
            params.append(packet_hash)
        with self.monitoring_read_connection(cancel_event=cancel_event, deadline=deadline) as conn:
            # The query fragments are fixed; every caller-supplied value is bound.
            rows = conn.execute(
                f"""SELECT id, timestamp, type, route, length, rssi, snr, score,
                    transmitted, is_duplicate, payload_length,
                    substr(packet_hash,1,64) AS packet_hash,
                    substr(rx_radio_id,1,128) AS rx_radio_id,
                    substr(tx_radio_id,1,128) AS tx_radio_id,
                    {_MONITORING_DROP_REASON} AS drop_reason
                    FROM packets WHERE timestamp >= ?{filters}
                        AND (? IS NULL OR type = ?) AND (? IS NULL OR route = ?)
                    ORDER BY timestamp DESC, id DESC LIMIT ?""",  # nosec B608
                (*params, packet_type, packet_type, route, route, limit + 1),
            ).fetchall()
            return {"packets": [dict(row) for row in rows[:limit]], "truncated": len(rows) > limit}

    def get_monitoring_radio_egress(
        self,
        *,
        radio_ids,
        start_timestamp: float,
        end_timestamp: float,
        row_limit=10000,
        cancel_event,
        deadline,
    ) -> dict:
        """Bounded physical-send observations, never inferred from packet rows.

        Old writers persist zero both for an observed clear channel and for
        missing driver LBT metadata. Only positive stored contention is evidence;
        LBT sums are explicitly lower bounds, and zero remains unknown.
        """

        def finite(value):
            try:
                return type(value) in (int, float) and math.isfinite(value)
            except OverflowError:
                return False

        if (
            type(radio_ids) not in (list, tuple)
            or not 1 <= len(radio_ids) <= 64
            or any(type(rid) is not str or not 0 < len(rid) <= 128 for rid in radio_ids)
            or len(set(radio_ids)) != len(radio_ids)
            or type(row_limit) is not int
            or not 1 <= row_limit <= 10000
            or not finite(start_timestamp)
            or not finite(end_timestamp)
            or not finite(deadline)
            or not 0 < end_timestamp - start_timestamp <= 604800
        ):
            raise ValueError("invalid monitoring query")
        try:
            for identifier in radio_ids:
                identifier.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("invalid monitoring query") from None
        placeholders = ",".join("?" for _ in radio_ids)
        with self.monitoring_read_connection(cancel_event=cancel_event, deadline=deadline) as conn:
            conn.execute("BEGIN")
            rows = conn.execute(
                # Only '?' placeholder count varies; every data value stays bound.
                "SELECT timestamp, radio_id, success, lbt_attempts, lbt_backoff_ms_total, "  # nosec B608
                "lbt_channel_busy FROM packet_egress INDEXED BY idx_packet_egress_time_radio "
                "WHERE timestamp >= ? AND timestamp < ? "
                f"AND radio_id IN ({placeholders}) "
                "ORDER BY timestamp DESC, id DESC LIMIT ?",
                (start_timestamp, end_timestamp, *radio_ids, row_limit + 1),
            ).fetchall()
            conn.commit()
        summaries = {
            rid: {
                "local_send_count": 0,
                "local_success_count": 0,
                "local_failure_count": 0,
                "unknown_outcome_count": 0,
                "last_outcome": None,
                "last_timestamp": None,
                "lbt": {
                    "basis": "stored-nonzero-lower-bounds",
                    "extra_attempts_total": None,
                    "backoff_ms_total": None,
                    "busy_count": None,
                    "zero_or_unknown_count": 0,
                },
            }
            for rid in radio_ids
        }
        for row in rows[:row_limit]:
            if cancel_event.is_set():
                raise MonitoringStorageError("cancelled")
            if time.monotonic() >= deadline:
                raise MonitoringStorageError("timeout")
            summary = summaries[row["radio_id"]]
            summary["local_send_count"] += 1
            success = row["success"]
            if success == 1:
                summary["local_success_count"] += 1
                outcome = "local_send_succeeded"
            elif success == 0:
                summary["local_failure_count"] += 1
                outcome = "local_send_failed"
            else:
                summary["unknown_outcome_count"] += 1
                outcome = "unknown"
            if summary["last_timestamp"] is None:
                summary["last_timestamp"] = row["timestamp"]
                summary["last_outcome"] = outcome
            lbt = summary["lbt"]
            observed = False
            for field, raw in (
                ("extra_attempts_total", row["lbt_attempts"]),
                ("backoff_ms_total", row["lbt_backoff_ms_total"]),
                ("busy_count", 1 if row["lbt_channel_busy"] == 1 else 0),
            ):
                valid_type = type(raw) is int or (
                    field == "backoff_ms_total" and type(raw) is float
                )
                if valid_type and math.isfinite(raw) and 0 < raw <= 2**63 - 1:
                    lbt[field] = (lbt[field] or 0) + raw
                    observed = True
            if not observed:
                lbt["zero_or_unknown_count"] += 1
        return {
            "radios": summaries,
            "rows_considered": min(len(rows), row_limit),
            "row_limit": row_limit,
            "truncated": len(rows) > row_limit,
        }

    def get_monitoring_traffic(
        self,
        *,
        start_timestamp,
        end_timestamp,
        limit=50,
        bucket_seconds=None,
        cancel_event,
        deadline,
    ) -> dict:
        """Coherent uncached record counts; local TX is not end-to-end receipt."""
        if type(limit) is not int or not 1 <= limit <= 1000:
            raise ValueError("invalid row limit")
        params = (start_timestamp, end_timestamp)
        counts = """COUNT(*) AS record_count,
                    COALESCE(SUM(transmitted=1),0) AS local_tx_recorded_count,
                    COALESCE(SUM(transmitted=0),0) AS not_transmitted_count,
                    COALESCE(SUM(is_duplicate=1),0) AS duplicate_count"""
        window = "FROM packets WHERE timestamp >= ? AND timestamp < ?"
        with self.monitoring_read_connection(cancel_event=cancel_event, deadline=deadline) as conn:
            conn.execute("BEGIN")
            totals = dict(
                conn.execute(
                    f"SELECT {counts}, MAX(timestamp) AS last_observed_timestamp {window}", params
                ).fetchone()
            )
            series = {}
            if bucket_seconds is not None:
                # Compare against actual bucket edges; subtracting two REAL
                # timestamps can round an exact boundary into the previous bin.
                rows = conn.execute(
                    f"""WITH RECURSIVE bins(i) AS (
                            SELECT 0 UNION ALL SELECT i+1 FROM bins
                            WHERE i+1 < :limit AND :start + (i+1)*:step < :end
                        ) SELECT :start + i*:step AS start_timestamp, {counts}
                        FROM bins JOIN packets ON timestamp >= :start + i*:step
                            AND timestamp < MIN(:end, :start + (i+1)*:step)
                        GROUP BY i ORDER BY i""",  # nosec B608
                    {
                        "start": start_timestamp,
                        "end": end_timestamp,
                        "step": bucket_seconds,
                        "limit": limit,
                    },
                )
                series = {"bucket_seconds": bucket_seconds, "buckets": [dict(row) for row in rows]}
            types = conn.execute(
                """SELECT type AS packet_type, COUNT(*) AS record_count FROM packets
                    WHERE timestamp >= ? AND timestamp < ? GROUP BY type
                    ORDER BY record_count DESC, type LIMIT ?""",
                (*params, limit + 1),
            ).fetchall()
            drops = conn.execute(
                f"""SELECT COALESCE({_MONITORING_DROP_REASON}, 'No recorded reason') AS reason,
                    COUNT(*) AS record_count FROM packets
                    WHERE timestamp >= ? AND timestamp < ? AND transmitted=0
                    GROUP BY reason ORDER BY record_count DESC, reason LIMIT ?""",  # nosec B608
                (*params, limit + 1),
            ).fetchall()
            radios = conn.execute(
                """SELECT substr(rx_radio_id,1,128) AS rx_radio_id,
                    substr(tx_radio_id,1,128) AS tx_radio_id,
                    CASE WHEN transmitted=1 THEN 1 ELSE 0 END AS local_tx_recorded,
                    COUNT(*) AS record_count FROM packets
                    WHERE timestamp >= ? AND timestamp < ?
                    GROUP BY substr(rx_radio_id,1,128), substr(tx_radio_id,1,128), transmitted
                    ORDER BY record_count DESC, rx_radio_id, tx_radio_id, transmitted LIMIT ?""",
                (*params, limit + 1),
            ).fetchall()
            conn.commit()
            return {
                "totals": totals,
                **series,
                "packet_types": [dict(row) for row in types[:limit]],
                "not_transmitted_reasons": [dict(row) for row in drops[:limit]],
                "radios": [dict(row) for row in radios[:limit]],
                "truncated": any(len(rows) > limit for rows in (types, drops, radios)),
            }

    def store_usage_buckets(self, buckets: list) -> None:
        """Add a batch of minute deltas atomically; callers must not replay batches."""
        rows = [
            (
                row["bucket"],
                row["kind"],
                row["source"],
                row["upload_bytes"],
                row["download_bytes"],
                row["messages"],
            )
            for row in buckets
        ]
        with self._connect() as conn:
            conn.executemany(
                """INSERT INTO network_usage
                   (bucket, kind, source, upload_bytes, download_bytes, messages)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(kind, source, bucket) DO UPDATE SET
                   upload_bytes = upload_bytes + excluded.upload_bytes,
                   download_bytes = download_bytes + excluded.download_bytes,
                   messages = messages + excluded.messages""",
                rows,
            )

    def store_usage_batch(self, batch_id, rows, names, coverage, timestamp):
        """Replay-safe collector transaction; receipt and increments commit together."""
        with self._connect() as conn:
            if not conn.execute(
                "INSERT OR IGNORE INTO network_usage_batches(id, timestamp) VALUES (?, ?)",
                (batch_id, timestamp),
            ).rowcount:
                return
            conn.executemany(
                """INSERT INTO network_usage
                (bucket, kind, source, upload_bytes, download_bytes, messages)
                VALUES (:bucket, :kind, :source, :upload_bytes, :download_bytes, :messages)
                ON CONFLICT(kind, source, bucket) DO UPDATE SET
                upload_bytes=upload_bytes+excluded.upload_bytes,
                download_bytes=download_bytes+excluded.download_bytes,
                messages=messages+excluded.messages""",
                rows,
            )
            conn.executemany(
                "INSERT OR REPLACE INTO network_usage_names(kind, source, name) VALUES (?, ?, ?)",
                [(kind, source, name) for (kind, source), name in names.items()],
            )
            conn.executemany(
                "INSERT OR IGNORE INTO network_usage_coverage(bucket) VALUES (?)",
                [(bucket,) for bucket in coverage],
            )

    def get_usage_snapshot(self, start: int, end: int):
        """Read totals, coverage and labels from one WAL snapshot during concurrent flushes."""
        with self._connect() as conn:
            # sqlite3's implicit transactions begin on writes, not SELECTs.
            # An explicit BEGIN keeps all three reads on the same snapshot.
            conn.execute("BEGIN")
            rows = self.get_usage_totals(start, end)
            first, covered, names = self.get_usage_coverage(start, end)
            return rows, first, covered, names

    def get_usage_coverage(self, start, end):
        conn = self._connect()
        first = conn.execute("SELECT MIN(bucket) FROM network_usage_coverage").fetchone()[0]
        count = conn.execute(
            "SELECT COUNT(*) FROM network_usage_coverage WHERE bucket >= ? AND bucket < ?",
            (start, end),
        ).fetchone()[0]
        names = {
            (kind, source): name
            for kind, source, name in conn.execute(
                "SELECT kind, source, name FROM network_usage_names"
            )
        }
        return first, count, names

    def prune_usage_before(self, cutoff: int) -> None:
        """Delete expired usage buckets independently of packet-history retention."""
        with self._connect() as conn:
            conn.execute("DELETE FROM network_usage WHERE bucket < ?", (cutoff,))
            conn.execute("DELETE FROM network_usage_coverage WHERE bucket < ?", (cutoff,))
            conn.execute("DELETE FROM network_usage_batches WHERE timestamp < ?", (cutoff,))
            conn.execute("""DELETE FROM network_usage_names WHERE NOT EXISTS
                (SELECT 1 FROM network_usage u WHERE u.kind=network_usage_names.kind
                 AND u.source=network_usage_names.source)""")

    def get_usage_totals(self, start: int, end: int) -> list:
        """Return source totals for minute buckets in the half-open [start, end) range."""
        rows = (
            self._connect()
            .execute(
                """SELECT kind, source, SUM(upload_bytes), SUM(download_bytes), SUM(messages)
               FROM network_usage WHERE bucket >= ? AND bucket < ?
               GROUP BY kind, source ORDER BY kind, source""",
                (start, end),
            )
            .fetchall()
        )
        keys = ("kind", "source", "upload_bytes", "download_bytes", "messages")
        return [dict(zip(keys, row)) for row in rows]

    def _invalidate_hot_caches(self) -> None:
        self._packet_stats_cache.clear()
        self._packet_type_stats_cache.clear()
        self._neighbors_cache = {"timestamp": 0.0, "value": None}

    def set_transport_keys_changed_callback(self, callback) -> None:
        """Register a callback fired after any transport_keys (region) write.

        The daemon uses this to rebuild the flood-reply RegionMap when a named
        region is added, removed, or has its flood policy changed (CLI, web API,
        or Glass sync all funnel through the create/update/delete/sync methods
        below). The callback runs after the write commits, in the writer's
        thread; pass ``None`` to clear it.
        """
        self._transport_keys_changed_cb = callback

    def _notify_transport_keys_changed(self) -> None:
        callback = self._transport_keys_changed_cb
        if callback is None:
            return
        try:
            callback()
        except Exception as e:
            logger.error(f"transport_keys change callback failed: {e}", exc_info=True)

    def _init_database(self):
        try:
            with self._connect() as conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS network_usage_batches (id TEXT PRIMARY KEY, timestamp INTEGER NOT NULL)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_network_usage_batches_time ON network_usage_batches(timestamp)"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS network_usage_names (kind TEXT, source TEXT, name TEXT, PRIMARY KEY(kind, source))"
                )
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS network_usage_coverage (bucket INTEGER PRIMARY KEY)"
                )
                conn.execute(
                    """CREATE TABLE IF NOT EXISTS network_usage (
                        bucket INTEGER NOT NULL CHECK(typeof(bucket) = 'integer'
                            AND bucket >= 0 AND bucket % 60 = 0),
                        kind TEXT NOT NULL CHECK(kind IN ('interface', 'mqtt')),
                        source TEXT NOT NULL CHECK(length(source) BETWEEN 1 AND 256),
                        upload_bytes INTEGER NOT NULL CHECK(typeof(upload_bytes) = 'integer'
                            AND upload_bytes >= 0),
                        download_bytes INTEGER NOT NULL CHECK(typeof(download_bytes) = 'integer'
                            AND download_bytes >= 0),
                        messages INTEGER NOT NULL CHECK(typeof(messages) = 'integer'
                            AND messages >= 0),
                        PRIMARY KEY(kind, source, bucket)
                    )"""
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_network_usage_bucket ON network_usage(bucket)"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS packets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        type INTEGER NOT NULL,
                        route INTEGER NOT NULL,
                        length INTEGER NOT NULL,
                        rssi INTEGER,
                        snr REAL,
                        score REAL,
                        transmitted BOOLEAN NOT NULL,
                        is_duplicate BOOLEAN NOT NULL,
                        drop_reason TEXT,
                        src_hash TEXT,
                        dst_hash TEXT,
                        path_hash TEXT,
                        upstream_hash TEXT,
                        upstream_hash_size INTEGER,
                        header TEXT,
                        transport_codes TEXT,
                        payload TEXT,
                        payload_length INTEGER,
                        tx_delay_ms REAL,
                        rx_radio_id TEXT,
                        tx_radio_id TEXT,
                        tx_radio_ids TEXT,
                        packet_hash TEXT,
                        original_path TEXT,
                        forwarded_path TEXT,
                        raw_packet TEXT
                    )
                """
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS adverts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        pubkey TEXT NOT NULL,
                        node_name TEXT,
                        is_repeater BOOLEAN NOT NULL,
                        route_type INTEGER,
                        contact_type TEXT,
                        latitude REAL,
                        longitude REAL,
                        first_seen REAL NOT NULL,
                        last_seen REAL NOT NULL,
                        rssi INTEGER,
                        snr REAL,
                        advert_count INTEGER NOT NULL DEFAULT 1,
                        is_new_neighbor BOOLEAN NOT NULL,
                        zero_hop BOOLEAN NOT NULL DEFAULT FALSE
                    )
                """
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS noise_floor (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        noise_floor_dbm REAL NOT NULL,
                        radio_id TEXT
                    )
                """
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS crc_errors (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL NOT NULL,
                        count INTEGER NOT NULL DEFAULT 1,
                        radio_id TEXT
                    )
                """
                )

                # One row per physical transmission of a packet, written only on a
                # node with two or more radios. The packets table carries the
                # primary egress; a bridge fans one packet out across radios whose
                # LBT outcomes differ, and a send that failed on one radio leaves
                # no trace there at all.
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS packet_egress (
                        id INTEGER PRIMARY KEY,
                        packet_id INTEGER NOT NULL,
                        timestamp REAL NOT NULL,
                        radio_id TEXT,
                        success INTEGER NOT NULL DEFAULT 0,
                        lbt_attempts INTEGER NOT NULL DEFAULT 0,
                        lbt_backoff_ms_total REAL NOT NULL DEFAULT 0,
                        lbt_channel_busy INTEGER NOT NULL DEFAULT 0
                    )
                """
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS durable.transport_keys (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL UNIQUE,
                        flood_policy TEXT NOT NULL CHECK (flood_policy IN ('allow', 'deny')),
                        transport_key TEXT NOT NULL,
                        last_used REAL,
                        parent_id INTEGER,
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL,
                        FOREIGN KEY (parent_id) REFERENCES transport_keys(id)
                    )
                """
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS durable.api_tokens (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL,
                        token_hash TEXT NOT NULL UNIQUE,
                        created_at REAL NOT NULL,
                        last_used REAL
                    )
                """
                )

                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp)"
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_type ON packets(type)")
                # Retrieve recent packets of one type without sorting its entire history.
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_packets_type_timestamp "
                    "ON packets(type, timestamp)"
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_packets_hash ON packets(packet_hash)")
                # idx_packets_upstream_time is intentionally NOT created here.
                # It spans upstream_hash / upstream_hash_size, which only exist
                # on a pre-existing database once the add_upstream_hash_to_packets
                # migration has added them -- and migrations run after this. The
                # migration creates the index itself; see _run_migrations.
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_packets_transmitted ON packets(transmitted)"
                )
                # Covering index for the airtime/utilization charts. get_airtime_data
                # and get_airtime_buckets range-scan and order by timestamp, selecting
                # only indexed columns, so SQLite serves them index-only instead of
                # reading the (large) row heap. This creates the original four-column
                # shape, which is safe before the radio id columns exist; the
                # packets_airtime_index_radio_ids migration widens it to
                # AIRTIME_INDEX_COLUMNS.
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_packets_airtime "
                    "ON packets(timestamp, length, payload_length, transmitted)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_adverts_timestamp ON adverts(timestamp)"
                )
                conn.execute("CREATE INDEX IF NOT EXISTS idx_adverts_pubkey ON adverts(pubkey)")
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_noise_timestamp ON noise_floor(timestamp)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_crc_errors_timestamp ON crc_errors(timestamp)"
                )
                # Covering: the LBT aggregate reads only these columns, so a
                # window of egresses never touches the row heap.
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_packet_egress_time_radio ON packet_egress("
                    "timestamp, radio_id, success, lbt_attempts, lbt_channel_busy)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS durable.idx_transport_keys_name "
                    "ON transport_keys(name)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS durable.idx_transport_keys_parent "
                    "ON transport_keys(parent_id)"
                )

                # Room server tables
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS room_messages (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        room_hash TEXT NOT NULL,
                        author_pubkey TEXT NOT NULL,
                        post_timestamp REAL NOT NULL,
                        sender_timestamp REAL,
                        message_text TEXT NOT NULL,
                        txt_type INTEGER NOT NULL,
                        created_at REAL NOT NULL
                    )
                """
                )

                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS room_client_sync (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        room_hash TEXT NOT NULL,
                        client_pubkey TEXT NOT NULL,
                        sync_since REAL NOT NULL DEFAULT 0,
                        pending_ack_crc INTEGER DEFAULT 0,
                        push_post_timestamp REAL DEFAULT 0,
                        ack_timeout_time REAL DEFAULT 0,
                        push_failures INTEGER DEFAULT 0,
                        last_activity REAL NOT NULL,
                        updated_at REAL NOT NULL,
                        UNIQUE(room_hash, client_pubkey)
                    )
                """
                )

                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_room_messages_room ON room_messages(room_hash, post_timestamp)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_room_messages_author ON room_messages(author_pubkey)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_room_client_sync_room ON room_client_sync(room_hash, client_pubkey)"
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_room_client_sync_pending ON room_client_sync(pending_ack_crc)"
                )

                # Persistent ACL entries, firmware's /s_contacts. Rows are keyed
                # by the local identity's full public key rather than its 1-byte
                # hash, which collides between identities. identity_label
                # ("repeater", "room_server:<name>") names the owner; the
                # repeater, which is unique, adopts its rows by label after a
                # key change, as firmware's ACL survives a new private key.
                # Shared secrets are derived on load, not stored, so a key
                # change cannot leave stale ones on disk. last_login is the
                # time of the entry's last successful login, NULL until one;
                # firmware keeps it in RAM only, we keep it for the web UI.
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS durable.acl_entries (
                        identity_pubkey TEXT NOT NULL,
                        identity_label TEXT NOT NULL,
                        client_pubkey TEXT NOT NULL,
                        permissions INTEGER NOT NULL,
                        updated_at REAL NOT NULL,
                        last_login REAL,
                        PRIMARY KEY (identity_pubkey, client_pubkey)
                    )
                """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS durable.idx_acl_entries_label "
                    "ON acl_entries(identity_label)"
                )
                # Added to a table created before last_login, here rather than
                # in the migrations: the ACL load reads it, and a failed
                # earlier migration must not stop stored admins logging in.
                columns = [c[1] for c in conn.execute("PRAGMA durable.table_info(acl_entries)")]
                if "last_login" not in columns:
                    conn.execute("ALTER TABLE durable.acl_entries ADD COLUMN last_login REAL")
                    logger.info("Added last_login column to acl_entries table")

                conn.commit()
                logger.info(
                    f"SQLite databases initialized: durable={self.sqlite_path} "
                    f"volatile={self.volatile_path}"
                )

        except Exception as e:
            logger.error(f"Failed to initialize SQLite: {e}")

    def _run_migrations(self):
        """Run database migrations"""
        try:
            with self._connect() as conn:
                # Create migrations table if it doesn't exist
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS migrations (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        migration_name TEXT NOT NULL UNIQUE,
                        applied_at REAL NOT NULL
                    )
                """
                )

                # Migration 1: Add zero_hop column to adverts table
                migration_name = "add_zero_hop_to_adverts"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()

                if not existing:
                    # Check if zero_hop column already exists
                    cursor = conn.execute("PRAGMA table_info(adverts)")
                    columns = [column[1] for column in cursor.fetchall()]

                    if "zero_hop" not in columns:
                        conn.execute(
                            "ALTER TABLE adverts ADD COLUMN zero_hop BOOLEAN NOT NULL DEFAULT FALSE"
                        )
                        logger.info("Added zero_hop column to adverts table")

                    # Mark migration as applied
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 2: Add LBT metrics columns to packets table
                migration_name = "add_lbt_metrics_to_packets"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()

                if not existing:
                    # Check if columns already exist
                    cursor = conn.execute("PRAGMA table_info(packets)")
                    columns = [column[1] for column in cursor.fetchall()]

                    if "lbt_attempts" not in columns:
                        conn.execute(
                            "ALTER TABLE packets ADD COLUMN lbt_attempts INTEGER DEFAULT 0"
                        )
                        logger.info("Added lbt_attempts column to packets table")

                    if "lbt_backoff_delays_ms" not in columns:
                        conn.execute("ALTER TABLE packets ADD COLUMN lbt_backoff_delays_ms TEXT")
                        logger.info("Added lbt_backoff_delays_ms column to packets table")

                    if "lbt_channel_busy" not in columns:
                        conn.execute(
                            "ALTER TABLE packets ADD COLUMN lbt_channel_busy BOOLEAN DEFAULT FALSE"
                        )
                        logger.info("Added lbt_channel_busy column to packets table")

                    # Mark migration as applied
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 3: Add api_tokens table
                migration_name = "add_api_tokens_table"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()

                if not existing:
                    # Check if api_tokens table already exists
                    cursor = conn.execute(
                        "SELECT name FROM durable.sqlite_master "
                        "WHERE type='table' AND name='api_tokens'"
                    )

                    if not cursor.fetchone():
                        conn.execute(
                            """
                            CREATE TABLE durable.api_tokens (
                                id INTEGER PRIMARY KEY AUTOINCREMENT,
                                name TEXT NOT NULL,
                                token_hash TEXT NOT NULL UNIQUE,
                                created_at REAL NOT NULL,
                                last_used REAL
                            )
                        """
                        )
                        logger.info("Created api_tokens table")

                    # Mark migration as applied
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 4: Add companion tables for companion identity persistence
                migration_name = "add_companion_tables"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()

                if not existing:
                    # companion_contacts and companion_channels are durable;
                    # companion_messages (the delivery queue) is volatile and is
                    # recreated below on every boot.
                    cursor = conn.execute(
                        "SELECT name FROM durable.sqlite_master "
                        "WHERE type='table' AND name='companion_contacts'"
                    )
                    if not cursor.fetchone():
                        conn.execute(
                            """
                            CREATE TABLE durable.companion_contacts (
                                id INTEGER PRIMARY KEY AUTOINCREMENT,
                                companion_hash TEXT NOT NULL,
                                pubkey BLOB NOT NULL,
                                name TEXT NOT NULL,
                                adv_type INTEGER NOT NULL DEFAULT 0,
                                flags INTEGER NOT NULL DEFAULT 0,
                                out_path_len INTEGER NOT NULL DEFAULT -1,
                                out_path BLOB,
                                last_advert_timestamp INTEGER NOT NULL DEFAULT 0,
                                last_advert_packet BLOB,
                                lastmod INTEGER NOT NULL DEFAULT 0,
                                gps_lat REAL NOT NULL DEFAULT 0,
                                gps_lon REAL NOT NULL DEFAULT 0,
                                sync_since INTEGER NOT NULL DEFAULT 0,
                                updated_at REAL NOT NULL
                            )
                        """
                        )
                        conn.execute(
                            """
                            CREATE TABLE durable.companion_channels (
                                id INTEGER PRIMARY KEY AUTOINCREMENT,
                                companion_hash TEXT NOT NULL,
                                channel_idx INTEGER NOT NULL,
                                name TEXT NOT NULL,
                                secret BLOB NOT NULL,
                                updated_at REAL NOT NULL
                            )
                        """
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS durable.idx_companion_contacts_hash "
                            "ON companion_contacts(companion_hash)"
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS durable.idx_companion_contacts_pubkey "
                            "ON companion_contacts(companion_hash, pubkey)"
                        )
                        conn.execute(
                            "CREATE INDEX IF NOT EXISTS durable.idx_companion_channels_hash "
                            "ON companion_channels(companion_hash)"
                        )
                        logger.info("Created companion_contacts, companion_channels tables")

                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS companion_messages (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            companion_hash TEXT NOT NULL,
                            sender_key BLOB NOT NULL,
                            txt_type INTEGER NOT NULL DEFAULT 0,
                            timestamp INTEGER NOT NULL DEFAULT 0,
                            text TEXT NOT NULL,
                            is_channel INTEGER NOT NULL DEFAULT 0,
                            channel_idx INTEGER NOT NULL DEFAULT 0,
                            path_len INTEGER NOT NULL DEFAULT 0,
                            sender_prefix TEXT NOT NULL DEFAULT '',
                            snr REAL,
                            rssi INTEGER,
                            channel_data_type INTEGER,
                            channel_data_payload BLOB,
                            packet_hash TEXT,
                            created_at REAL NOT NULL
                        )
                    """
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_companion_messages_hash "
                        "ON companion_messages(companion_hash)"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_companion_messages_hash_packet "
                        "ON companion_messages(companion_hash, packet_hash)"
                    )

                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 5: Add UNIQUE index on companion_contacts(companion_hash, pubkey)
                # Required for ON CONFLICT upsert in companion_upsert_contact.
                migration_name = "unique_companion_contacts_pubkey"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()

                if not existing:
                    # Replace the non-unique index with a UNIQUE one
                    conn.execute("DROP INDEX IF EXISTS durable.idx_companion_contacts_pubkey")
                    conn.execute(
                        "CREATE UNIQUE INDEX IF NOT EXISTS durable.idx_companion_contacts_hash_pubkey "
                        "ON companion_contacts (companion_hash, pubkey)"
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 6: Normalize companion_hash to 0x-prefixed hex (match room_hash pattern)
                migration_name = "companion_hash_0x_prefix"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()

                if not existing:
                    conn.execute(
                        "UPDATE durable.companion_contacts SET companion_hash = '0x' || companion_hash "
                        "WHERE companion_hash NOT LIKE '0x%'"
                    )
                    conn.execute(
                        "UPDATE durable.companion_channels SET companion_hash = '0x' || companion_hash "
                        "WHERE companion_hash NOT LIKE '0x%'"
                    )
                    conn.execute(
                        "UPDATE companion_messages SET companion_hash = '0x' || companion_hash "
                        "WHERE companion_hash NOT LIKE '0x%'"
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 7: Add companion_prefs table (JSON blob for full NodePrefs persistence)
                migration_name = "add_companion_prefs"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()

                if not existing:
                    cursor = conn.execute(
                        "SELECT name FROM durable.sqlite_master "
                        "WHERE type='table' AND name='companion_prefs'"
                    )
                    if not cursor.fetchone():
                        conn.execute(
                            """
                            CREATE TABLE durable.companion_prefs (
                                companion_hash TEXT PRIMARY KEY,
                                prefs_json TEXT NOT NULL
                            )
                            """
                        )
                        logger.info("Created companion_prefs table")
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 8: UNIQUE index on companion_messages for dedup by
                # (companion_hash, packet_hash).  Enables INSERT OR IGNORE
                # deduplication in companion_push_message, replacing the
                # Python-level SELECT + INSERT round-trip.
                migration_name = "companion_messages_packet_hash_unique"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    conn.execute(
                        """
                        CREATE UNIQUE INDEX IF NOT EXISTS idx_companion_messages_dedup
                        ON companion_messages(companion_hash, packet_hash)
                        WHERE packet_hash IS NOT NULL
                        """
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 9: Deduplicate adverts and enforce UNIQUE on pubkey.
                # Without this index store_advert's ON CONFLICT clause cannot
                # function and each advert inserts a new row instead of updating
                # the existing one, causing unbounded table growth on busy meshes.
                migration_name = "adverts_unique_pubkey"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    # Keep only the most recently seen row per pubkey
                    conn.execute(
                        """
                        DELETE FROM adverts WHERE id NOT IN (
                            SELECT MAX(id) FROM adverts GROUP BY pubkey
                        )
                        """
                    )
                    conn.execute("DROP INDEX IF EXISTS idx_adverts_pubkey")
                    conn.execute(
                        "CREATE UNIQUE INDEX IF NOT EXISTS idx_adverts_pubkey ON adverts(pubkey)"
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 10: Add sender_prefix column (hex text) to
                # companion_messages.  TXT_TYPE_SIGNED_PLAIN room posts carry a
                # 4-byte author pubkey prefix; without it, posts replayed from
                # SQLite show a zero-padded author in the app frame.
                migration_name = "add_sender_prefix_to_companion_messages"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    cursor = conn.execute("PRAGMA table_info(companion_messages)")
                    columns = [column[1] for column in cursor.fetchall()]
                    if "sender_prefix" not in columns:
                        conn.execute(
                            "ALTER TABLE companion_messages "
                            "ADD COLUMN sender_prefix TEXT NOT NULL DEFAULT ''"
                        )
                        logger.info("Added sender_prefix column to companion_messages table")
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 11: Preserve the exact verified ADVERT wire packet
                # for MeshCore-compatible CMD_EXPORT_CONTACT after restart.
                migration_name = "add_last_advert_packet_to_companion_contacts"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    cursor = conn.execute("PRAGMA durable.table_info(companion_contacts)")
                    columns = [column[1] for column in cursor.fetchall()]
                    if "last_advert_packet" not in columns:
                        conn.execute(
                            "ALTER TABLE durable.companion_contacts ADD COLUMN last_advert_packet BLOB"
                        )
                        logger.info("Added last_advert_packet column to companion_contacts")
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 12: Add signal metadata and channel-data columns to
                # companion_messages.  Without snr/channel_data_type/
                # channel_data_payload, a message replayed from SQLite rebuilds
                # with a zero SNR byte and a binary channel-data (GRP_DATA) frame
                # collapses to an empty channel-text frame.
                migration_name = "add_signal_and_channel_data_to_companion_messages"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    cursor = conn.execute("PRAGMA table_info(companion_messages)")
                    columns = [column[1] for column in cursor.fetchall()]
                    if "snr" not in columns:
                        conn.execute("ALTER TABLE companion_messages ADD COLUMN snr REAL")
                        logger.info("Added snr column to companion_messages table")
                    if "rssi" not in columns:
                        conn.execute("ALTER TABLE companion_messages ADD COLUMN rssi INTEGER")
                        logger.info("Added rssi column to companion_messages table")
                    if "channel_data_type" not in columns:
                        conn.execute(
                            "ALTER TABLE companion_messages ADD COLUMN channel_data_type INTEGER"
                        )
                        logger.info("Added channel_data_type column to companion_messages table")
                    if "channel_data_payload" not in columns:
                        conn.execute(
                            "ALTER TABLE companion_messages ADD COLUMN channel_data_payload BLOB"
                        )
                        logger.info("Added channel_data_payload column to companion_messages table")
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 13: Add upstream hash fields to packets for
                # neighbour-link history lookups and indexing.
                migration_name = "add_upstream_hash_to_packets"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    cursor = conn.execute("PRAGMA table_info(packets)")
                    columns = [column[1] for column in cursor.fetchall()]

                    if "upstream_hash" not in columns:
                        conn.execute("ALTER TABLE packets ADD COLUMN upstream_hash TEXT")
                        logger.info("Added upstream_hash column to packets table")

                    if "upstream_hash_size" not in columns:
                        conn.execute("ALTER TABLE packets ADD COLUMN upstream_hash_size INTEGER")
                        logger.info("Added upstream_hash_size column to packets table")

                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_packets_upstream_time "
                        "ON packets(upstream_hash, upstream_hash_size, timestamp)"
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 14: Small key/value store for daemon state that must
                # outlive a restart. Added for the neighbours publisher, whose
                # schedule otherwise resets on every boot and re-runs a discovery
                # sweep; kept generic so the next such need does not add another
                # table. Not for anything hot -- one row per writer, rewritten at
                # whatever cadence that writer already has.
                migration_name = "add_daemon_state"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS daemon_state (
                            key TEXT PRIMARY KEY,
                            value_json TEXT NOT NULL,
                            updated_at REAL NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 15: Last-known region scopes per neighbour, from the
                # anon-regions query the neighbours publisher issues. The MQTT
                # payload was the only consumer, so the answers were discarded as
                # soon as they were published and the web UI had nothing to show.
                # One row per queried neighbour, rewritten at most once per query.
                migration_name = "add_neighbor_scopes"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS neighbor_scopes (
                            pubkey TEXT PRIMARY KEY,
                            scopes TEXT NOT NULL DEFAULT '',
                            responded_at REAL,
                            status TEXT NOT NULL,
                            queried_at REAL NOT NULL
                        )
                        """
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 16: Persist per-packet multi-radio provenance for
                # dashboard visibility and troubleshooting.
                migration_name = "add_packet_radio_ids"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    cursor = conn.execute("PRAGMA table_info(packets)")
                    columns = [column[1] for column in cursor.fetchall()]

                    if "rx_radio_id" not in columns:
                        conn.execute("ALTER TABLE packets ADD COLUMN rx_radio_id TEXT")
                        logger.info("Added rx_radio_id column to packets table")

                    if "tx_radio_id" not in columns:
                        conn.execute("ALTER TABLE packets ADD COLUMN tx_radio_id TEXT")
                        logger.info("Added tx_radio_id column to packets table")

                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 17: every radio that carried a fanned-out packet, as a
                # JSON list beside the scalar primary tx_radio_id.
                migration_name = "add_packet_tx_radio_ids"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    cursor = conn.execute("PRAGMA table_info(packets)")
                    columns = [column[1] for column in cursor.fetchall()]

                    if "tx_radio_ids" not in columns:
                        conn.execute("ALTER TABLE packets ADD COLUMN tx_radio_ids TEXT")
                        logger.info("Added tx_radio_ids column to packets table")

                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 18: widen idx_packets_airtime to the radio id columns.
                # get_airtime_buckets reads them to charge airtime per radio, and
                # without them in the index every row in the window costs a heap
                # lookup. CREATE INDEX IF NOT EXISTS never reshapes an existing
                # index, so drop and rebuild it. Runs after migrations 16 and 17,
                # which add the columns it spans.
                migration_name = "packets_airtime_index_radio_ids"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    logger.info(
                        "Rebuilding idx_packets_airtime to cover radio ids; "
                        "this reads the packets table once"
                    )
                    conn.execute("DROP INDEX IF EXISTS idx_packets_airtime")
                    conn.execute(
                        "CREATE INDEX idx_packets_airtime ON packets("
                        + ", ".join(AIRTIME_INDEX_COLUMNS)
                        + ")"
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 19: attribute noise floor and CRC samples to the radio
                # they were read from. Rows written before this, and every row on a
                # single-radio node, stay NULL: one radio needs no label, and
                # labelling old rows would claim an attribution nobody measured.
                migration_name = "add_radio_id_to_rf_samples"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    cursor = conn.execute("PRAGMA table_info(noise_floor)")
                    columns = [column[1] for column in cursor.fetchall()]
                    if "radio_id" not in columns:
                        conn.execute("ALTER TABLE noise_floor ADD COLUMN radio_id TEXT")
                        logger.info("Added radio_id column to noise_floor table")

                    cursor = conn.execute("PRAGMA table_info(crc_errors)")
                    columns = [column[1] for column in cursor.fetchall()]
                    if "radio_id" not in columns:
                        conn.execute("ALTER TABLE crc_errors ADD COLUMN radio_id TEXT")
                        logger.info("Added radio_id column to crc_errors table")

                    # Covering indexes: the per-radio history and stats queries read
                    # only these columns, so one radio's series never touches the
                    # other's rows. Created here rather than beside the other
                    # indexes because radio_id does not exist until the ALTERs above.
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_noise_radio_time "
                        "ON noise_floor(radio_id, timestamp, noise_floor_dbm)"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_crc_radio_time "
                        "ON crc_errors(radio_id, timestamp, count)"
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 20: per-egress TX metadata. CREATE TABLE IF NOT EXISTS
                # above already covers a fresh database; this creates the table and
                # its index on one that predates them.
                migration_name = "add_packet_egress"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS packet_egress (
                            id INTEGER PRIMARY KEY,
                            packet_id INTEGER NOT NULL,
                            timestamp REAL NOT NULL,
                            radio_id TEXT,
                            success INTEGER NOT NULL DEFAULT 0,
                            lbt_attempts INTEGER NOT NULL DEFAULT 0,
                            lbt_backoff_ms_total REAL NOT NULL DEFAULT 0,
                            lbt_channel_busy INTEGER NOT NULL DEFAULT 0
                        )
                        """
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_packet_egress_time_radio ON packet_egress("
                        "timestamp, radio_id, success, lbt_attempts, lbt_channel_busy)"
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 21: message history, received and sent, for companions
                # that opt in (``message_history``). Separate from companion_messages,
                # the frame client's delivery queue, which is emptied as it syncs.
                # Rows belong to the full public key: companion_hash is one byte, so
                # a replacement identity could otherwise read its predecessor's.
                # AUTOINCREMENT so an id is never reissued after retention empties
                # the table, which would hide new rows behind a client's cursor.
                migration_name = "add_companion_message_history"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS companion_message_history (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            companion_public_key BLOB NOT NULL,
                            sender_key BLOB NOT NULL,
                            recipient_key BLOB NOT NULL,
                            txt_type INTEGER NOT NULL DEFAULT 0,
                            timestamp INTEGER NOT NULL DEFAULT 0,
                            text TEXT NOT NULL,
                            is_channel INTEGER NOT NULL DEFAULT 0,
                            channel_idx INTEGER NOT NULL DEFAULT 0,
                            path_len INTEGER NOT NULL DEFAULT 0,
                            sender_prefix TEXT NOT NULL DEFAULT '',
                            snr REAL,
                            rssi INTEGER,
                            channel_data_type INTEGER,
                            channel_data_payload BLOB,
                            packet_hash TEXT,
                            expected_ack INTEGER,
                            created_at REAL NOT NULL
                        )
                        """
                    )
                    # companion_load_history reads one companion's rows after its
                    # cursor, and the retention delete reads by created_at. Without
                    # these each walks every companion's rows: LIMIT caps what is
                    # returned, not what is read.
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_companion_message_history_key_id "
                        "ON companion_message_history(companion_public_key, id)"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_companion_message_history_created_at "
                        "ON companion_message_history(created_at)"
                    )
                    conn.execute(
                        "INSERT INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    logger.info(f"Migration '{migration_name}' applied successfully")

                # Migration 22: Replace unusable legacy public transport keys.
                migration_name = "repair_legacy_transport_keys"
                existing = conn.execute(
                    "SELECT migration_name FROM migrations WHERE migration_name = ?",
                    (migration_name,),
                ).fetchone()
                if not existing:
                    claimed = conn.execute(
                        "INSERT OR IGNORE INTO migrations (migration_name, applied_at) VALUES (?, ?)",
                        (migration_name, time.time()),
                    )
                    if claimed.rowcount:
                        self._repair_legacy_transport_keys(conn)
                        logger.info(f"Migration '{migration_name}' applied successfully")

                conn.commit()

        except Exception as e:
            logger.error(f"Failed to run migrations: {e}")

    def _repair_legacy_transport_keys(self, conn: sqlite3.Connection) -> None:
        rows = conn.execute("SELECT id, name, transport_key FROM durable.transport_keys").fetchall()
        for key_id, name, encoded_key in rows:
            if not isinstance(name, str):
                logger.warning(
                    "Cannot repair legacy transport key for region %r (name is not text)", name
                )
                continue
            try:
                key = base64.b64decode(encoded_key)
            except (TypeError, ValueError):
                key = b""
            if len(key) == 16:
                continue

            try:
                if name.startswith("$"):
                    raise ValueError("private regions require a shared key")
                repaired = self.generate_transport_key(name)
            except ValueError as exc:
                logger.warning("Cannot repair legacy transport key for region %r (%s)", name, exc)
                continue

            conn.execute(
                "UPDATE durable.transport_keys SET transport_key = ?, updated_at = ? WHERE id = ?",
                (repaired, time.time(), key_id),
            )

    # Neighbour scope methods
    def get_neighbor_scopes(self) -> dict:
        """Return every stored scope record, keyed by lowercase pubkey hex.

        Never raises: the caller renders a column from this, and a missing or
        corrupt table must degrade to "nothing known" rather than fail the
        request that also carries the neighbour table.
        """
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT pubkey, scopes, responded_at, status, queried_at FROM neighbor_scopes"
                ).fetchall()
            return {
                row["pubkey"]: {
                    "scopes": row["scopes"] or "",
                    "responded_at": row["responded_at"],
                    "status": row["status"],
                    "queried_at": row["queried_at"],
                }
                for row in rows
            }
        except Exception as e:
            logger.debug(f"Could not read neighbour scopes: {e}")
            return {}

    def record_neighbor_scope(
        self,
        pubkey: str,
        status: str,
        scopes: Optional[str] = None,
        queried_at: Optional[float] = None,
    ) -> bool:
        """Record the outcome of one scope query.

        ``scopes`` is the answer the neighbour gave, and is only supplied when it
        actually answered. A failed query updates ``status``/``queried_at`` but
        leaves the last known ``scopes`` and ``responded_at`` in place: the
        responder rate-limits anon replies (4 per 3 minutes, shared across
        identities), so a single timeout is weak evidence that a neighbour's
        scopes changed and is not worth discarding a good answer over.

        An empty ``scopes`` string is a real answer -- it means the neighbour
        serves unscoped traffic only -- so it is stored, not treated as absent.
        """
        pubkey = str(pubkey or "").strip().lower()
        if not pubkey:
            return False
        when = time.time() if queried_at is None else float(queried_at)
        try:
            with self._connect() as conn:
                if scopes is None:
                    conn.execute(
                        """
                        INSERT INTO neighbor_scopes (pubkey, scopes, responded_at,
                                                     status, queried_at)
                        VALUES (?, '', NULL, ?, ?)
                        ON CONFLICT(pubkey) DO UPDATE SET
                            status = excluded.status,
                            queried_at = excluded.queried_at
                        """,
                        (pubkey, str(status), when),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO neighbor_scopes (pubkey, scopes, responded_at,
                                                     status, queried_at)
                        VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(pubkey) DO UPDATE SET
                            scopes = excluded.scopes,
                            responded_at = excluded.responded_at,
                            status = excluded.status,
                            queried_at = excluded.queried_at
                        """,
                        (pubkey, str(scopes), when, str(status), when),
                    )
                conn.commit()
            return True
        except Exception as e:
            logger.warning(f"Could not persist neighbour scopes for {pubkey[:8]}: {e}")
            return False

    # Daemon state methods
    def get_daemon_state(self, key: str) -> Optional[dict]:
        """Read a persisted daemon-state blob, or None when absent/unreadable.

        Never raises: every caller treats missing state as "no history", so a
        corrupt row must degrade to that rather than break startup.
        """
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT value_json FROM daemon_state WHERE key = ?", (key,)
                ).fetchone()
            if not row:
                return None
            value = json.loads(row[0])
            return value if isinstance(value, dict) else None
        except Exception as e:
            logger.debug(f"Could not read daemon state '{key}': {e}")
            return None

    def set_daemon_state(self, key: str, value: dict) -> bool:
        """Upsert a daemon-state blob. Returns whether it was written."""
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO daemon_state (key, value_json, updated_at)
                    VALUES (?, ?, ?)
                    ON CONFLICT(key) DO UPDATE SET
                        value_json = excluded.value_json,
                        updated_at = excluded.updated_at
                    """,
                    (key, json.dumps(value), time.time()),
                )
                conn.commit()
            return True
        except Exception as e:
            logger.warning(f"Could not persist daemon state '{key}': {e}")
            return False

    # API Token methods
    def create_api_token(self, name: str, token_hash: str) -> int:
        """Create a new API token entry"""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    "INSERT INTO durable.api_tokens (name, token_hash, created_at) VALUES (?, ?, ?)",
                    (name, token_hash, time.time()),
                )
                return cursor.lastrowid
        except Exception as e:
            logger.error(f"Failed to create API token: {e}")
            raise

    def verify_api_token(self, token_hash: str) -> Optional[Dict[str, Any]]:
        """Verify API token and update last_used timestamp"""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    "SELECT id, name, created_at, last_used FROM durable.api_tokens WHERE token_hash = ?",
                    (token_hash,),
                )
                row = cursor.fetchone()

                if row:
                    token_id, name, created_at, _last_used = row
                    now = time.time()

                    # Throttle last_used updates to reduce write-lock contention.
                    last_update = self._api_token_last_used_updates.get(token_id, 0.0)
                    if now - last_update >= self._api_token_last_used_interval_sec:
                        conn.execute(
                            "UPDATE durable.api_tokens SET last_used = ? WHERE id = ?",
                            (now, token_id),
                        )
                        conn.commit()
                        self._api_token_last_used_updates[token_id] = now

                    return {"id": token_id, "name": name, "created_at": created_at}
                return None
        except Exception as e:
            logger.error(f"Failed to verify API token: {e}")
            return None

    def revoke_api_token(self, token_id: int) -> bool:
        """Revoke (delete) an API token"""
        try:
            with self._connect() as conn:
                cursor = conn.execute("DELETE FROM durable.api_tokens WHERE id = ?", (token_id,))
                return cursor.rowcount > 0
        except Exception as e:
            logger.error(f"Failed to revoke API token: {e}")
            return False

    def list_api_tokens(self) -> List[Dict[str, Any]]:
        """List all API tokens (without sensitive data)"""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    "SELECT id, name, created_at, last_used FROM durable.api_tokens ORDER BY created_at DESC"
                )

                tokens = []
                for row in cursor.fetchall():
                    tokens.append(
                        {"id": row[0], "name": row[1], "created_at": row[2], "last_used": row[3]}
                    )
                return tokens
        except Exception as e:
            logger.error(f"Failed to list API tokens: {e}")
            return []

    @staticmethod
    def _decode_packet_row(row: dict) -> dict:
        """Decode a packets row's JSON ``tx_radio_ids`` column back into a list."""
        raw = row.get("tx_radio_ids")
        if isinstance(raw, str):
            try:
                decoded = json.loads(raw)
            except ValueError:
                decoded = None
            row["tx_radio_ids"] = decoded if isinstance(decoded, list) else None
        return row

    def store_packet(self, record: dict):
        try:
            with self._connect() as conn:
                orig_path = record.get("original_path")
                fwd_path = record.get("forwarded_path")
                try:
                    orig_path_val = json.dumps(orig_path) if orig_path is not None else None
                except Exception:
                    orig_path_val = str(orig_path)
                try:
                    fwd_path_val = json.dumps(fwd_path) if fwd_path is not None else None
                except Exception:
                    fwd_path_val = str(fwd_path)

                cursor = conn.execute(
                    """
                    INSERT INTO packets (
                        timestamp, type, route, length, rssi, snr, score,
                        transmitted, is_duplicate, drop_reason, src_hash, dst_hash, path_hash,
                        upstream_hash, upstream_hash_size,
                        header, transport_codes, payload, payload_length,
                        tx_delay_ms, rx_radio_id, tx_radio_id, tx_radio_ids,
                        packet_hash, original_path, forwarded_path, raw_packet,
                        lbt_attempts, lbt_backoff_delays_ms, lbt_channel_busy
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        record.get("timestamp", time.time()),
                        record.get("type", 0),
                        record.get("route", 0),
                        record.get("length", 0),
                        record.get("rssi"),
                        record.get("snr"),
                        record.get("score"),
                        int(bool(record.get("transmitted", False))),
                        int(bool(record.get("is_duplicate", False))),
                        record.get("drop_reason"),
                        record.get("src_hash"),
                        record.get("dst_hash"),
                        record.get("path_hash"),
                        record.get("upstream_hash"),
                        record.get("upstream_hash_size"),
                        record.get("header"),
                        record.get("transport_codes"),
                        record.get("payload"),
                        record.get("payload_length"),
                        record.get("tx_delay_ms"),
                        record.get("rx_radio_id"),
                        record.get("tx_radio_id"),
                        (
                            json.dumps(list(record["tx_radio_ids"]))
                            if record.get("tx_radio_ids")
                            else None
                        ),
                        record.get("packet_hash"),
                        orig_path_val,
                        fwd_path_val,
                        record.get("raw_packet"),
                        record.get("lbt_attempts", 0),
                        (
                            json.dumps(record.get("lbt_backoff_delays_ms"))
                            if record.get("lbt_backoff_delays_ms")
                            else None
                        ),
                        int(bool(record.get("lbt_channel_busy", False))),
                    ),
                )
                self._invalidate_hot_caches()
                return cursor.lastrowid

        except Exception as e:
            logger.error(f"Failed to store packet in SQLite: {e}")

    def store_packet_egress(self, packet_id: int, timestamp: float, egresses) -> None:
        """Persist one row per physical send of a stored packet.

        Written only on a node with two or more radios: with one radio the
        packet row already says everything this table would. Failed egresses are
        stored too -- a forward can go out on one band and be held off on the
        other, and until now that half of the story survived only in the log.
        """
        if not packet_id or not egresses:
            return
        try:
            rows = [
                (
                    int(packet_id),
                    float(timestamp),
                    egress.get("radio_id"),
                    int(bool(egress.get("success"))),
                    int(egress.get("lbt_attempts") or 0),
                    float(egress.get("lbt_backoff_ms_total") or 0.0),
                    int(bool(egress.get("lbt_channel_busy"))),
                )
                for egress in egresses
                if isinstance(egress, dict)
            ]
            if not rows:
                return
            with self._connect() as conn:
                conn.executemany(
                    """
                    INSERT INTO packet_egress (
                        packet_id, timestamp, radio_id, success,
                        lbt_attempts, lbt_backoff_ms_total, lbt_channel_busy
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                    rows,
                )
        except Exception as e:
            logger.error(f"Failed to store packet egress in SQLite: {e}")

    def store_advert(self, record: dict):
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                existing = conn.execute(
                    "SELECT pubkey, first_seen, advert_count, zero_hop, rssi, snr FROM adverts WHERE pubkey = ? ORDER BY last_seen DESC LIMIT 1",
                    (record.get("pubkey", ""),),
                ).fetchone()

                current_time = record.get("timestamp", time.time())

                if existing:
                    # Use incoming zero_hop value (already calculated from route_type + path_len)
                    incoming_zero_hop = record.get("zero_hop", False)
                    existing_zero_hop = bool(existing["zero_hop"])

                    # Signal measurement logic:
                    # - If incoming is zero-hop: ALWAYS store incoming rssi/snr (most recent zero-hop measurement)
                    # - If incoming is multi-hop and existing was zero-hop: preserve existing (don't overwrite zero-hop with multi-hop)
                    # - If both are multi-hop: signal measurements are not applicable
                    if incoming_zero_hop:
                        rssi_to_store = record.get("rssi")
                        snr_to_store = record.get("snr")
                        zero_hop_to_store = True
                    elif existing_zero_hop:
                        rssi_to_store = existing["rssi"]
                        snr_to_store = existing["snr"]
                        zero_hop_to_store = True
                    else:
                        rssi_to_store = None
                        snr_to_store = None
                        zero_hop_to_store = False

                    conn.execute(
                        """
                        UPDATE adverts
                        SET timestamp = ?, node_name = ?, is_repeater = ?, route_type = ?,
                            contact_type = ?, latitude = ?, longitude = ?, last_seen = ?,
                            rssi = ?, snr = ?, advert_count = advert_count + 1, is_new_neighbor = 0,
                            zero_hop = ?
                        WHERE pubkey = ?
                    """,
                        (
                            current_time,
                            record.get("node_name"),
                            record.get("is_repeater", False),
                            record.get("route_type"),
                            record.get("contact_type"),
                            record.get("latitude"),
                            record.get("longitude"),
                            current_time,
                            rssi_to_store,
                            snr_to_store,
                            zero_hop_to_store,
                            record.get("pubkey", ""),
                        ),
                    )
                else:
                    conn.execute(
                        """
                        INSERT INTO adverts (
                            timestamp, pubkey, node_name, is_repeater, route_type, contact_type,
                            latitude, longitude, first_seen, last_seen, rssi, snr, advert_count,
                            is_new_neighbor, zero_hop
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                        (
                            current_time,
                            record.get("pubkey", ""),
                            record.get("node_name"),
                            record.get("is_repeater", False),
                            record.get("route_type"),
                            record.get("contact_type"),
                            record.get("latitude"),
                            record.get("longitude"),
                            current_time,
                            current_time,
                            record.get("rssi"),
                            record.get("snr"),
                            1,
                            True,
                            record.get("zero_hop", False),
                        ),
                    )

                self._invalidate_hot_caches()

        except Exception as e:
            logger.error(f"Failed to store advert in SQLite: {e}")

    def store_noise_floor(self, record: dict):
        """Store one noise floor sample. ``radio_id`` is NULL on a single-radio node."""
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO noise_floor (timestamp, noise_floor_dbm, radio_id)
                    VALUES (?, ?, ?)
                """,
                    (
                        record.get("timestamp", time.time()),
                        record.get("noise_floor_dbm"),
                        record.get("radio_id"),
                    ),
                )
        except Exception as e:
            logger.error(f"Failed to store noise floor in SQLite: {e}")

    def store_crc_errors(self, record: dict):
        """Store a CRC error batch (delta count since last poll)."""
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO crc_errors (timestamp, count, radio_id)
                    VALUES (?, ?, ?)
                """,
                    (
                        record.get("timestamp", time.time()),
                        record.get("count", 1),
                        record.get("radio_id"),
                    ),
                )
        except Exception as e:
            logger.error(f"Failed to store CRC errors in SQLite: {e}")

    def get_crc_error_count(self, hours: int = 24, radio_id: Optional[str] = None) -> int:
        """Return total CRC errors within the given time window.

        ``radio_id`` narrows the count to samples read from that radio. Samples
        stored before per-radio sampling, and every sample on a single-radio
        node, carry no radio id and so are counted only by the unfiltered call.
        """
        try:
            cutoff = time.time() - (hours * 3600)
            with self._connect() as conn:
                if radio_id:
                    row = conn.execute(
                        CRC_ERROR_COUNT_BY_RADIO_QUERY, (str(radio_id), cutoff)
                    ).fetchone()
                else:
                    row = conn.execute(CRC_ERROR_COUNT_QUERY, (cutoff,)).fetchone()
                return row[0] if row else 0
        except Exception as e:
            logger.error(f"Failed to get CRC error count: {e}")
            return 0

    def get_crc_error_history(
        self,
        hours: int = 24,
        limit: int = None,
        radio_id: Optional[str] = None,
        radio_profiles: Optional[list] = None,
    ) -> list:
        """Return CRC error records within the given time window (chronological).

        Without an explicit limit, include the whole requested window.
        Rows carry ``radio_id`` only on a node with two or more radios, so a
        single-radio response is byte-for-byte what it was before per-radio
        sampling.
        """
        try:
            cutoff = time.time() - (hours * 3600)
            if limit is None:
                limit = -1  # SQLite's unlimited LIMIT; the time/radio filters still apply.
            resolver = RadioResolver(radio_profiles)
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                if radio_id:
                    rows = conn.execute(
                        CRC_ERROR_HISTORY_BY_RADIO_QUERY, (str(radio_id), cutoff, int(limit))
                    ).fetchall()
                else:
                    rows = conn.execute(CRC_ERROR_HISTORY_QUERY, (cutoff, int(limit))).fetchall()
                history = []
                for row in reversed(rows):
                    entry = {"timestamp": row["timestamp"], "count": row["count"]}
                    if resolver.multi:
                        entry["radio_id"] = resolver.resolve(row["radio_id"])
                    history.append(entry)
                return history
        except Exception as e:
            logger.error(f"Failed to get CRC error history: {e}")
            return []

    def get_policy_event_counts(
        self,
        start_timestamp: float,
        end_timestamp: float,
        bucket_seconds: int = 60,
    ) -> list:
        """Return policy-blocked packet counts grouped by bucket timestamp.

        A policy event is represented by a packet drop reason that starts with
        "Policy blocked packet".
        """
        try:
            bucket_seconds = max(1, int(bucket_seconds))
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT
                        CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
                        COUNT(*) AS count
                    FROM packets
                    WHERE timestamp >= ?
                      AND timestamp <= ?
                      AND drop_reason LIKE 'Policy blocked packet%'
                    GROUP BY bucket_ts
                    ORDER BY bucket_ts ASC
                    """,
                    (bucket_seconds, bucket_seconds, start_timestamp, end_timestamp),
                ).fetchall()

                return [
                    {
                        "timestamp": int(row["bucket_ts"]),
                        "count": int(row["count"]),
                    }
                    for row in rows
                ]
        except Exception as e:
            logger.error(f"Failed to get policy event counts: {e}")
            return []

    def get_lbt_diagnostics(
        self,
        start_timestamp: float,
        end_timestamp: float,
        bucket_seconds: int = 300,
        severe_attempt_threshold: int = 4,
        radio_profiles: Optional[list] = None,
    ) -> dict:
        """Return aggregated LBT diagnostics for TX-path packets.

        LBT metadata in packets is persisted as "extra attempts/backoffs" where:
          - lbt_attempts == 0 means first CAD/LBT check was clear
          - total attempts/checks ~= lbt_attempts + 1

        This method avoids returning raw packet rows and instead returns
        bucketed aggregates + summary metrics for efficient dashboard refreshes.

        On a node with two or more radios the answer also carries ``radios``: the
        same bucket and summary shape per radio, read from ``packet_egress`` so a
        packet fanned out across a bridge is counted on each radio it left by.
        The combined figures above it are unchanged and still count one packet
        once. There is no per-radio packet-type breakdown: packet type lives on
        the packet row, and joining to it would cost a heap lookup per egress.
        """

        def _packet_type_name(pkt_type: int) -> str:
            try:
                from openhop_core.protocol.utils import PAYLOAD_TYPES as _PT

                labels = {
                    "REQ": "Request",
                    "RESPONSE": "Response",
                    "TXT_MSG": "Plain Text Message",
                    "ACK": "Acknowledgment",
                    "ADVERT": "Node Advertisement",
                    "GRP_TXT": "Group Text Message",
                    "GRP_DATA": "Group Datagram",
                    "ANON_REQ": "Anonymous Request",
                    "PATH": "Returned Path",
                    "TRACE": "Trace",
                    "MULTIPART": "Multi-part Packet",
                    "CONTROL": "Control",
                    "RAW_CUSTOM": "Custom Packet",
                }
                code = _PT.get(pkt_type)
                if not code:
                    return (
                        f"Reserved Type {pkt_type}" if 0 <= pkt_type <= 15 else f"Type {pkt_type}"
                    )
                return f"{labels.get(code, code.replace('_', ' ').title())} ({code})"
            except Exception:
                return f"Reserved Type {pkt_type}" if 0 <= pkt_type <= 15 else f"Type {pkt_type}"

        try:
            bucket_seconds = max(60, min(int(bucket_seconds), 3600))
            severe_attempt_threshold = max(2, int(severe_attempt_threshold))

            if end_timestamp < start_timestamp:
                start_timestamp, end_timestamp = end_timestamp, start_timestamp

            resolver = RadioResolver(radio_profiles)

            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                aggregate_rows = conn.execute(
                    """
                    WITH window_packets AS (
                        SELECT
                            CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
                            rssi, snr,
                            CASE WHEN transmitted = 1 OR lbt_attempts > 0 OR drop_reason LIKE 'TX failed%'
                                THEN MAX(0, COALESCE(lbt_attempts, 0)) + 1
                            END AS attempts_total,
                            CASE WHEN transmitted = 1 THEN 1 ELSE 0 END AS tx_success,
                            CASE
                                WHEN transmitted = 0 AND drop_reason LIKE 'TX failed%' THEN 1
                                ELSE 0
                            END AS failed_tx,
                            CASE WHEN COALESCE(lbt_channel_busy, 0) = 1 THEN 1 ELSE 0 END AS busy
                        FROM packets INDEXED BY idx_packets_timestamp
                        WHERE timestamp >= ?
                          AND timestamp <= ?
                    )
                    SELECT
                        bucket_ts,
                        COUNT(*) AS rx_count,
                        SUM(tx_success) AS tx_count,
                        AVG(rssi) AS avg_rssi,
                        AVG(snr) AS avg_snr,
                        COUNT(attempts_total) AS transmissions,
                        SUM(attempts_total) AS total_attempts,
                        SUM(CASE WHEN attempts_total = 1 THEN 1 ELSE 0 END) AS attempts_1,
                        SUM(CASE WHEN attempts_total = 2 THEN 1 ELSE 0 END) AS attempts_2,
                        SUM(CASE WHEN attempts_total = 3 THEN 1 ELSE 0 END) AS attempts_3,
                        SUM(CASE WHEN attempts_total >= 4 THEN 1 ELSE 0 END) AS attempts_4_plus,
                        SUM(CASE WHEN attempts_total > 1 THEN 1 ELSE 0 END) AS retry_packets,
                        SUM(CASE WHEN tx_success = 1 AND attempts_total = 1 THEN 1 ELSE 0 END) AS first_attempt_success,
                        SUM(failed_tx) AS failed_transmissions,
                        SUM(CASE WHEN attempts_total IS NOT NULL THEN busy ELSE 0 END) AS busy_channel_events,
                        SUM(CASE WHEN attempts_total >= ? THEN 1 ELSE 0 END) AS severe_contention_count,
                        MAX(attempts_total) AS max_attempts
                    FROM window_packets
                    GROUP BY bucket_ts
                    ORDER BY bucket_ts ASC
                    """,
                    (
                        bucket_seconds,
                        bucket_seconds,
                        float(start_timestamp),
                        float(end_timestamp),
                        severe_attempt_threshold,
                    ),
                ).fetchall()

                dist_rows = conn.execute(
                    """
                    WITH tx_packets AS (
                        SELECT
                            CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
                            CASE
                                WHEN lbt_attempts IS NULL OR lbt_attempts < 0 THEN 1
                                ELSE lbt_attempts + 1
                            END AS attempts_total
                        FROM packets INDEXED BY idx_packets_timestamp
                        WHERE timestamp >= ?
                          AND timestamp <= ?
                                                    AND (transmitted = 1 OR lbt_attempts > 0 OR drop_reason LIKE 'TX failed%')
                    )
                    SELECT bucket_ts, attempts_total, COUNT(*) AS cnt
                    FROM tx_packets
                    GROUP BY bucket_ts, attempts_total
                    ORDER BY bucket_ts ASC, attempts_total ASC
                    """,
                    (
                        bucket_seconds,
                        bucket_seconds,
                        float(start_timestamp),
                        float(end_timestamp),
                    ),
                ).fetchall()

                type_rows = conn.execute(
                    """
                    WITH tx_packets AS (
                        SELECT
                            CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
                            type AS packet_type,
                            CASE
                                WHEN lbt_attempts IS NULL OR lbt_attempts < 0 THEN 1
                                ELSE lbt_attempts + 1
                            END AS attempts_total,
                            CASE WHEN transmitted = 1 THEN 1 ELSE 0 END AS tx_success,
                            CASE
                                WHEN transmitted = 0 AND drop_reason LIKE 'TX failed%' THEN 1
                                ELSE 0
                            END AS failed_tx
                        FROM packets INDEXED BY idx_packets_timestamp
                        WHERE timestamp >= ?
                          AND timestamp <= ?
                                                    AND (transmitted = 1 OR lbt_attempts > 0 OR drop_reason LIKE 'TX failed%')
                    )
                    SELECT
                        bucket_ts,
                        packet_type,
                        COUNT(*) AS transmissions,
                        SUM(attempts_total) AS total_attempts,
                        SUM(CASE WHEN attempts_total = 1 THEN 1 ELSE 0 END) AS attempts_1,
                        SUM(CASE WHEN attempts_total = 2 THEN 1 ELSE 0 END) AS attempts_2,
                        SUM(CASE WHEN attempts_total = 3 THEN 1 ELSE 0 END) AS attempts_3,
                        SUM(CASE WHEN attempts_total >= 4 THEN 1 ELSE 0 END) AS attempts_4_plus,
                        SUM(CASE WHEN attempts_total > 1 THEN 1 ELSE 0 END) AS retry_packets,
                        SUM(CASE WHEN tx_success = 1 AND attempts_total = 1 THEN 1 ELSE 0 END) AS first_attempt_success,
                        SUM(failed_tx) AS failed_transmissions,
                        SUM(CASE WHEN attempts_total >= ? THEN 1 ELSE 0 END) AS severe_contention_count,
                        MAX(attempts_total) AS max_attempts
                    FROM tx_packets
                    GROUP BY bucket_ts, packet_type
                    ORDER BY bucket_ts ASC, packet_type ASC
                    """,
                    (
                        bucket_seconds,
                        bucket_seconds,
                        float(start_timestamp),
                        float(end_timestamp),
                        severe_attempt_threshold,
                    ),
                ).fetchall()

                radio_bucket_rows = []
                radio_dist_rows = []
                if resolver.multi:
                    egress_params = (
                        bucket_seconds,
                        bucket_seconds,
                        float(start_timestamp),
                        float(end_timestamp),
                    )
                    radio_bucket_rows = conn.execute(
                        LBT_EGRESS_BUCKETS_QUERY, egress_params + (severe_attempt_threshold,)
                    ).fetchall()
                    radio_dist_rows = conn.execute(
                        LBT_EGRESS_DISTRIBUTION_QUERY, egress_params
                    ).fetchall()

            dist_by_bucket, overall_dist = _lbt_distributions(dist_rows)
            buckets = _lbt_bucket_series(
                aggregate_rows, dist_by_bucket, start_timestamp, end_timestamp, bucket_seconds
            )
            summary = _lbt_summary(buckets, overall_dist, severe_attempt_threshold)

            packet_type_totals: dict = {}
            packet_type_buckets = []
            for row in type_rows:
                bucket_ts = int(row["bucket_ts"])
                packet_type = int(row["packet_type"] if row["packet_type"] is not None else -1)
                transmissions = int(row["transmissions"] or 0)
                total_attempts_for_type = int(row["total_attempts"] or 0)
                attempts_3_plus = int((row["attempts_3"] or 0) + (row["attempts_4_plus"] or 0))

                retry_rate_pct_for_type = None
                first_attempt_success_rate_pct_for_type = None
                avg_attempts_for_type = None
                attempts_3_plus_pct_for_type = None
                if transmissions > 0:
                    retry_rate_pct_for_type = (
                        int(row["retry_packets"] or 0) * 100.0
                    ) / transmissions
                    first_attempt_success_rate_pct_for_type = (
                        int(row["first_attempt_success"] or 0) * 100.0
                    ) / transmissions
                    avg_attempts_for_type = total_attempts_for_type / transmissions
                    attempts_3_plus_pct_for_type = (attempts_3_plus * 100.0) / transmissions

                packet_type_buckets.append(
                    {
                        "timestamp": bucket_ts,
                        "packet_type": packet_type,
                        "packet_type_label": _packet_type_name(packet_type),
                        "transmissions": transmissions,
                        "total_attempts": total_attempts_for_type,
                        "first_attempt_success": int(row["first_attempt_success"] or 0),
                        "retry_packets": int(row["retry_packets"] or 0),
                        "retry_rate_pct": retry_rate_pct_for_type,
                        "first_attempt_success_rate_pct": first_attempt_success_rate_pct_for_type,
                        "avg_attempts": avg_attempts_for_type,
                        "attempts_1": int(row["attempts_1"] or 0),
                        "attempts_2": int(row["attempts_2"] or 0),
                        "attempts_3": int(row["attempts_3"] or 0),
                        "attempts_4_plus": int(row["attempts_4_plus"] or 0),
                        "attempts_3_plus": attempts_3_plus,
                        "attempts_3_plus_pct": attempts_3_plus_pct_for_type,
                        "max_attempts": int(row["max_attempts"] or 0),
                        "failed_transmissions": int(row["failed_transmissions"] or 0),
                        "severe_contention_count": int(row["severe_contention_count"] or 0),
                    }
                )

                total_entry = packet_type_totals.setdefault(
                    packet_type,
                    {
                        "packet_type": packet_type,
                        "packet_type_label": _packet_type_name(packet_type),
                        "transmissions": 0,
                        "retry_packets": 0,
                    },
                )
                total_entry["transmissions"] += transmissions
                total_entry["retry_packets"] += int(row["retry_packets"] or 0)

            packet_types = []
            for pkt_type in sorted(
                packet_type_totals.keys(),
                key=lambda key: packet_type_totals[key]["transmissions"],
                reverse=True,
            ):
                entry = packet_type_totals[pkt_type]
                transmissions = int(entry["transmissions"])
                retry_rate_pct_for_type = None
                if transmissions > 0:
                    retry_rate_pct_for_type = (int(entry["retry_packets"]) * 100.0) / transmissions
                packet_types.append(
                    {
                        "packet_type": int(entry["packet_type"]),
                        "packet_type_label": str(entry["packet_type_label"]),
                        "transmissions": transmissions,
                        "retry_packets": int(entry["retry_packets"]),
                        "retry_rate_pct": retry_rate_pct_for_type,
                    }
                )

            # Count all packet outcomes on the same boundaries as the LBT query.
            # Only TX-path records have attempts_total; RX-only rows must not
            # inflate the retry denominator. RF context is node-wide, not per egress.
            rf_by_bucket = {}
            for row in aggregate_rows:
                rx = int(row["rx_count"])
                tx = int(row["tx_count"])
                dropped = rx - tx
                rf_by_bucket[row["bucket_ts"]] = {
                    "rx_count": rx,
                    "tx_count": tx,
                    "drop_count": dropped,
                    "traffic_volume": rx + tx,
                    "packet_loss_rate_pct": dropped * 100.0 / rx,
                    "avg_rssi": row["avg_rssi"],
                    "avg_snr": row["avg_snr"],
                }

            diagnostics = {
                "start_time": int(start_timestamp),
                "end_time": int(end_timestamp),
                "bucket_seconds": bucket_seconds,
                "rf_by_bucket": rf_by_bucket,
                "summary": summary,
                "buckets": buckets,
                "packet_types": packet_types,
                "packet_type_buckets": packet_type_buckets,
            }
            if resolver.multi:
                radios, unattributed = _lbt_radio_series(
                    radio_bucket_rows,
                    radio_dist_rows,
                    resolver,
                    start_timestamp,
                    end_timestamp,
                    bucket_seconds,
                    severe_attempt_threshold,
                )
                diagnostics["radios"] = radios
                diagnostics["unattributed_transmissions"] = unattributed
            return diagnostics

        except Exception as e:
            logger.error(f"Failed to get LBT diagnostics: {e}")
            return {
                "start_time": int(start_timestamp),
                "end_time": int(end_timestamp),
                "bucket_seconds": max(60, min(int(bucket_seconds), 3600)),
                "summary": {
                    "total_transmissions": 0,
                    "total_attempts": 0,
                    "first_attempt_success": 0,
                    "retry_packets": 0,
                    "retry_rate_pct": None,
                    "first_attempt_success_rate_pct": None,
                    "avg_attempts": None,
                    "median_attempts": None,
                    "p95_attempts": None,
                    "max_attempts": 0,
                    "attempts_1": 0,
                    "attempts_2": 0,
                    "attempts_3": 0,
                    "attempts_4_plus": 0,
                    "attempts_3_plus": 0,
                    "attempts_3_plus_pct": None,
                    "attempts_4_plus_pct": None,
                    "failed_transmissions": 0,
                    "busy_channel_events": 0,
                    "severe_contention_count": 0,
                    "severe_contention_pct": None,
                    "severe_attempt_threshold": max(2, int(severe_attempt_threshold)),
                    "has_lbt_data": False,
                    "worst_bucket": None,
                },
                "buckets": [],
                "packet_types": [],
                "packet_type_buckets": [],
            }

    def get_packet_stats(self, hours: int = 24, radio_profiles: Optional[list] = None) -> dict:
        """Packet counts and averages over the last ``hours``.

        With two or more radio profiles the answer also carries ``radios``
        (receptions, duplicates, drops and physical transmissions per radio) and
        ``unattributed_rx_count`` / ``unattributed_tx_count``, computed in the same
        pass as the totals. A single-radio node gets exactly the answer it had.
        """
        try:
            now = time.time()
            resolver = RadioResolver(radio_profiles)
            cache_key = (hours, tuple(resolver.order) if resolver.multi else None)
            cached = self._packet_stats_cache.get(cache_key)
            if cached and (now - cached["timestamp"]) < self._hot_cache_ttl_sec:
                return cached["value"]

            cutoff = now - (hours * 3600)

            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                radio_stats = None
                if resolver.multi:
                    groups = conn.execute(PACKET_STATS_BY_RADIO_QUERY, (cutoff,)).fetchall()
                    stats, radio_stats = _packet_stats_by_radio(groups, resolver)
                else:
                    stats = conn.execute(
                        """
                        SELECT
                            COUNT(*) as total_packets,
                            SUM(transmitted) as transmitted_packets,
                            SUM(CASE WHEN transmitted = 0 THEN 1 ELSE 0 END) as dropped_packets,
                            AVG(rssi) as avg_rssi,
                            AVG(snr) as avg_snr,
                            AVG(score) as avg_score,
                            AVG(payload_length) as avg_payload_length,
                            AVG(tx_delay_ms) as avg_tx_delay
                        FROM packets
                        WHERE timestamp > ?
                    """,
                        (cutoff,),
                    ).fetchone()

                # INDEXED BY forces the timestamp range scan. Without it the
                # planner picks idx_packets_type / idx_packets_transmitted to get
                # grouping for free, then heap-checks the timestamp filter across
                # the entire table — turning a bounded window into a full scan
                # (~5s vs ~0.1s at 1.5M rows). A small temp b-tree over the
                # windowed rows is far cheaper.
                types = conn.execute(
                    """
                    SELECT type, COUNT(*) as count
                    FROM packets INDEXED BY idx_packets_timestamp
                    WHERE timestamp > ?
                    GROUP BY type
                    ORDER BY count DESC
                """,
                    (cutoff,),
                ).fetchall()

                drop_reasons = conn.execute(
                    """
                    SELECT drop_reason, COUNT(*) as count
                    FROM packets INDEXED BY idx_packets_timestamp
                    WHERE timestamp > ? AND transmitted = 0 AND drop_reason IS NOT NULL
                    GROUP BY drop_reason
                    ORDER BY count DESC
                """,
                    (cutoff,),
                ).fetchall()

                result = {
                    "total_packets": stats["total_packets"],
                    "transmitted_packets": stats["transmitted_packets"],
                    "dropped_packets": stats["dropped_packets"],
                    "avg_rssi": round(stats["avg_rssi"] or 0, 1),
                    "avg_snr": round(stats["avg_snr"] or 0, 1),
                    "avg_score": round(stats["avg_score"] or 0, 3),
                    "avg_payload_length": round(stats["avg_payload_length"] or 0, 1),
                    "avg_tx_delay": round(stats["avg_tx_delay"] or 0, 1),
                    "packet_types": [{"type": row["type"], "count": row["count"]} for row in types],
                    "drop_reasons": [
                        {"reason": row["drop_reason"], "count": row["count"]}
                        for row in drop_reasons
                    ],
                }
                if radio_stats is not None:
                    result.update(radio_stats)

                self._packet_stats_cache[cache_key] = {"timestamp": now, "value": result}
                return result

        except Exception as e:
            logger.error(f"Failed to get packet stats: {e}")
            return {}

    def get_metrics_data(
        self,
        start_time: Optional[int] = None,
        end_time: Optional[int] = None,
        resolution: str = "average",
    ) -> dict:
        resolution_key = str(resolution or "average").lower()
        gauge_aggregates = {
            "average": "AVG",
            "max": "MAX",
            "min": "MIN",
        }
        gauge_aggregate = gauge_aggregates.get(resolution_key, "AVG")

        if end_time is None:
            end_ts = int(time.time())
        else:
            end_ts = int(end_time)

        if start_time is None:
            start_ts = end_ts - (24 * 3600)
        else:
            start_ts = int(start_time)

        if end_ts < start_ts:
            start_ts, end_ts = end_ts, start_ts

        range_seconds = max(0, end_ts - start_ts)
        if range_seconds <= 7 * 24 * 3600:
            bucket_seconds = 60
        elif range_seconds <= 30 * 24 * 3600:
            bucket_seconds = 300
        else:
            bucket_seconds = 3600

        aligned_start = int(start_ts / bucket_seconds) * bucket_seconds
        aligned_end = int(end_ts / bucket_seconds) * bucket_seconds
        timestamps = list(range(aligned_start, aligned_end + bucket_seconds, bucket_seconds))

        metric_names = [
            "rx_count",
            "tx_count",
            "drop_count",
            "avg_rssi",
            "avg_snr",
            "avg_length",
            "avg_score",
            "neighbor_count",
        ]
        packet_type_names = [f"type_{i}" for i in range(16)] + ["type_other"]

        metrics = {
            "rx_count": [],
            "tx_count": [],
            "drop_count": [],
            "avg_rssi": [],
            "avg_snr": [],
            "avg_length": [],
            "avg_score": [],
            # Historical neighbor counts are not stored in packets, so the
            # existing schema cannot reconstruct past values per time bucket.
            "neighbor_count": [],
        }
        packet_types = {name: [] for name in packet_type_names}

        bucket_metrics = {
            ts: {
                "rx_count": 0,
                "tx_count": 0,
                "drop_count": 0,
                "avg_rssi": None,
                "avg_snr": None,
                "avg_length": None,
                "avg_score": None,
                "neighbor_count": None,
            }
            for ts in timestamps
        }
        bucket_packet_types = {ts: {name: 0 for name in packet_type_names} for ts in timestamps}

        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                if gauge_aggregate == "MAX":
                    aggregate_query = """
                    SELECT
                        CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
                        COUNT(*) AS rx_count,
                        SUM(CASE WHEN transmitted = 1 THEN 1 ELSE 0 END) AS tx_count,
                        SUM(CASE WHEN transmitted = 0 THEN 1 ELSE 0 END) AS drop_count,
                        MAX(rssi) AS avg_rssi,
                        MAX(snr) AS avg_snr,
                        MAX(length) AS avg_length,
                        MAX(score) AS avg_score
                    FROM packets INDEXED BY idx_packets_timestamp
                    WHERE timestamp >= ? AND timestamp <= ?
                    GROUP BY bucket_ts
                    ORDER BY bucket_ts ASC
                    """
                elif gauge_aggregate == "MIN":
                    aggregate_query = """
                    SELECT
                        CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
                        COUNT(*) AS rx_count,
                        SUM(CASE WHEN transmitted = 1 THEN 1 ELSE 0 END) AS tx_count,
                        SUM(CASE WHEN transmitted = 0 THEN 1 ELSE 0 END) AS drop_count,
                        MIN(rssi) AS avg_rssi,
                        MIN(snr) AS avg_snr,
                        MIN(length) AS avg_length,
                        MIN(score) AS avg_score
                    FROM packets INDEXED BY idx_packets_timestamp
                    WHERE timestamp >= ? AND timestamp <= ?
                    GROUP BY bucket_ts
                    ORDER BY bucket_ts ASC
                    """
                else:
                    aggregate_query = """
                    SELECT
                        CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
                        COUNT(*) AS rx_count,
                        SUM(CASE WHEN transmitted = 1 THEN 1 ELSE 0 END) AS tx_count,
                        SUM(CASE WHEN transmitted = 0 THEN 1 ELSE 0 END) AS drop_count,
                        AVG(rssi) AS avg_rssi,
                        AVG(snr) AS avg_snr,
                        AVG(length) AS avg_length,
                        AVG(score) AS avg_score
                    FROM packets INDEXED BY idx_packets_timestamp
                    WHERE timestamp >= ? AND timestamp <= ?
                    GROUP BY bucket_ts
                    ORDER BY bucket_ts ASC
                    """

                aggregate_rows = conn.execute(
                    aggregate_query,
                    (bucket_seconds, bucket_seconds, start_ts, end_ts),
                ).fetchall()

                packet_type_rows = conn.execute(
                    """
                    SELECT
                        CAST(timestamp / ? AS INTEGER) * ? AS bucket_ts,
                        CASE
                            WHEN type BETWEEN 0 AND 15 THEN CAST(type AS INTEGER)
                            ELSE 16
                        END AS type_bucket,
                        COUNT(*) AS count
                    FROM packets INDEXED BY idx_packets_timestamp
                    WHERE timestamp >= ? AND timestamp <= ?
                    GROUP BY bucket_ts, type_bucket
                    ORDER BY bucket_ts ASC, type_bucket ASC
                    """,
                    (bucket_seconds, bucket_seconds, start_ts, end_ts),
                ).fetchall()

            for row in aggregate_rows:
                bucket_ts = int(row["bucket_ts"])
                if bucket_ts not in bucket_metrics:
                    continue

                bucket_metrics[bucket_ts] = {
                    "rx_count": int(row["rx_count"] or 0),
                    "tx_count": int(row["tx_count"] or 0),
                    "drop_count": int(row["drop_count"] or 0),
                    "avg_rssi": row["avg_rssi"],
                    "avg_snr": row["avg_snr"],
                    "avg_length": row["avg_length"],
                    "avg_score": row["avg_score"],
                    "neighbor_count": None,
                }

            for row in packet_type_rows:
                bucket_ts = int(row["bucket_ts"])
                if bucket_ts not in bucket_packet_types:
                    continue

                type_bucket = int(row["type_bucket"])
                type_name = f"type_{type_bucket}" if 0 <= type_bucket <= 15 else "type_other"
                bucket_packet_types[bucket_ts][type_name] = int(row["count"] or 0)

            for timestamp in timestamps:
                bucket = bucket_metrics[timestamp]
                for name in metric_names:
                    metrics[name].append(bucket[name])

                packet_bucket = bucket_packet_types[timestamp]
                for name in packet_type_names:
                    packet_types[name].append(packet_bucket[name])

            return {
                "start_time": aligned_start,
                "end_time": aligned_end,
                "step": bucket_seconds,
                "timestamps": timestamps,
                "data_sources": metric_names + packet_type_names,
                "packet_types": packet_types,
                "metrics": metrics,
                "data_source": "sqlite",
                "counter_mode": "bucket_count",
            }
        except Exception as e:
            logger.error(f"Failed to get SQLite metrics data: {e}", exc_info=True)
            raise

    def get_recent_packets(self, limit: int = 100) -> list:
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                packets = conn.execute(
                    """
                    SELECT
                        id,
                        timestamp, type, route, length, rssi, snr, score,
                        transmitted, is_duplicate, drop_reason, src_hash, dst_hash, path_hash,
                        upstream_hash, upstream_hash_size,
                        transport_codes, payload, payload_length,
                        tx_delay_ms, rx_radio_id, tx_radio_id, tx_radio_ids,
                        packet_hash, original_path, forwarded_path,
                        lbt_attempts, lbt_channel_busy
                    FROM packets
                    ORDER BY timestamp DESC
                    LIMIT ?
                """,
                    (limit,),
                ).fetchall()

                return [self._decode_packet_row(dict(row)) for row in packets]

        except Exception as e:
            logger.error(f"Failed to get recent packets: {e}")
            return []

    def get_filtered_packets(
        self,
        packet_type: Optional[int] = None,
        route: Optional[int] = None,
        start_timestamp: Optional[float] = None,
        end_timestamp: Optional[float] = None,
        limit: int = 1000,
        offset: int = 0,
    ) -> list:
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                where_clauses = []
                params = []

                if packet_type is not None:
                    where_clauses.append("type = ?")
                    params.append(packet_type)

                if route is not None:
                    where_clauses.append("route = ?")
                    params.append(route)

                if start_timestamp is not None:
                    where_clauses.append("timestamp >= ?")
                    params.append(start_timestamp)

                if end_timestamp is not None:
                    where_clauses.append("timestamp <= ?")
                    params.append(end_timestamp)

                base_query = """
                    SELECT
                        id,
                        timestamp, type, route, length, rssi, snr, score,
                        transmitted, is_duplicate, drop_reason, src_hash, dst_hash, path_hash,
                        upstream_hash, upstream_hash_size,
                        transport_codes, payload, payload_length,
                        tx_delay_ms, rx_radio_id, tx_radio_id, tx_radio_ids,
                        packet_hash, original_path, forwarded_path,
                        lbt_attempts, lbt_backoff_delays_ms, lbt_channel_busy
                    FROM packets
                """

                if where_clauses:
                    query = f"{base_query} WHERE {' AND '.join(where_clauses)}"
                else:
                    query = base_query

                query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
                params.append(limit)
                params.append(offset)

                packets = conn.execute(query, params).fetchall()

                return [self._decode_packet_row(dict(row)) for row in packets]

        except Exception as e:
            logger.error(f"Failed to get filtered packets: {e}")
            return []

    def get_airtime_data(
        self,
        start_timestamp: Optional[float] = None,
        end_timestamp: Optional[float] = None,
        limit: int = 50000,
    ) -> list:
        """Lightweight query returning only columns needed for airtime charting."""
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                where_clauses = []
                params: list = []
                if start_timestamp is not None:
                    where_clauses.append("timestamp >= ?")
                    params.append(start_timestamp)
                if end_timestamp is not None:
                    where_clauses.append("timestamp <= ?")
                    params.append(end_timestamp)
                query = "SELECT timestamp, length, payload_length, transmitted FROM packets"
                if where_clauses:
                    query += " WHERE " + " AND ".join(where_clauses)
                query += " ORDER BY timestamp DESC LIMIT ?"
                params.append(limit)
                return [dict(row) for row in conn.execute(query, params).fetchall()]
        except Exception as e:
            logger.error(f"Failed to get airtime data: {e}")
            return []

    def get_airtime_buckets(
        self,
        start_timestamp: float,
        end_timestamp: float,
        bucket_seconds: int = 60,
        sf: int = 9,
        bw_hz: int = 62500,
        cr: int = 5,
        preamble: int = 17,
        radio_profiles: Optional[list] = None,
    ) -> dict:
        """Return pre-aggregated airtime buckets for chart rendering.

        Applies the shared core LoRa time-on-air estimator server-side and groups
        results into time buckets, drastically reducing response size vs raw
        packet rows.

        ``radio_profiles`` is the ordered list of active radio air settings (see
        ``build_radio_profiles``). Each stored packet is attributed to the radios
        that actually carried it: its ingress ``rx_radio_id`` and every successful
        egress in ``tx_radio_ids``, so a relayed packet is charged to both sides of
        a Fabric bridge at that side's own SF. With a single profile every packet
        belongs to that radio, which keeps pre-Fabric databases (whose radio id
        columns are NULL) attributed exactly as before. With two or more, a packet
        whose radio cannot be identified is counted as unattributed rather than
        guessed onto the default radio.

        The legacy top-level ``buckets``/``rx_total``/``tx_total`` fields remain,
        carrying the sum across radios for UI builds that predate ``radios``.
        """
        profiles = [p for p in (radio_profiles or []) if isinstance(p, dict)]
        if not profiles:
            profiles = [
                {
                    "radio_id": "radio0",
                    "frequency_hz": None,
                    "bandwidth_hz": int(bw_hz),
                    "spreading_factor": int(sf),
                    "coding_rate": int(cr),
                    "preamble_length": int(preamble),
                }
            ]
        resolver = RadioResolver(profiles)

        def _new_bucket(bucket_ts: int) -> dict:
            return {
                "timestamp": bucket_ts,
                "rx_ms": 0.0,
                "tx_ms": 0.0,
                "rx_count": 0,
                "tx_count": 0,
            }

        # One accumulator per radio, plus the combined legacy series. Airtime is
        # memoised per (radio, length) because a 24 h window is thousands of rows
        # over a handful of distinct packet lengths.
        series: dict = {}
        order: list = []
        for profile in profiles:
            radio_id = str(profile.get("radio_id") or "radio0")
            if radio_id in series:
                continue
            order.append(radio_id)
            fields = (
                profile.get("spreading_factor"),
                profile.get("bandwidth_hz"),
                profile.get("coding_rate"),
                profile.get("preamble_length"),
            )
            series[radio_id] = {
                "profile": profile,
                "params": fields if all(f is not None for f in fields) else None,
                "buckets": {},
                "rx_total": 0,
                "tx_total": 0,
                "cache": {},
            }

        def _airtime_ms(radio_id: str, length_bytes) -> float:
            entry = series[radio_id]
            if entry["params"] is None:
                return 0.0
            length = max(int(length_bytes or 32), 1)
            cached = entry["cache"].get(length)
            if cached is None:
                sf_v, bw_v, cr_v, preamble_v = entry["params"]
                cached = calculate_lora_airtime_ms(length, sf_v, bw_v, cr_v, preamble_v)
                entry["cache"][length] = cached
            return cached

        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    AIRTIME_BUCKETS_QUERY, (start_timestamp, end_timestamp)
                ).fetchall()

            totals: dict = {}
            rx_total = 0
            tx_total = 0
            unattributed_rx = 0
            unattributed_tx = 0

            def _record(kind: str, radio_id, length, bucket_ts: int, total_bucket: dict) -> None:
                nonlocal rx_total, tx_total, unattributed_rx, unattributed_tx
                resolved = resolver.resolve(radio_id)
                ms = _airtime_ms(resolved, length) if resolved else 0.0
                if resolved:
                    entry = series[resolved]
                    bucket = entry["buckets"].get(bucket_ts)
                    if bucket is None:
                        bucket = entry["buckets"][bucket_ts] = _new_bucket(bucket_ts)
                    bucket[kind + "_ms"] += ms
                    bucket[kind + "_count"] += 1
                    entry[kind + "_total"] += 1
                elif kind == "rx":
                    unattributed_rx += 1
                else:
                    unattributed_tx += 1
                total_bucket[kind + "_ms"] += ms
                total_bucket[kind + "_count"] += 1
                if kind == "rx":
                    rx_total += 1
                else:
                    tx_total += 1

            for row in rows:
                bucket_ts = int(row["timestamp"] / bucket_seconds) * bucket_seconds
                total_bucket = totals.get(bucket_ts)
                if total_bucket is None:
                    total_bucket = totals[bucket_ts] = _new_bucket(bucket_ts)
                length = row["length"]

                rx_ids, tx_ids = packet_carriers(
                    row["transmitted"], row["rx_radio_id"], row["tx_radio_id"], row["tx_radio_ids"]
                )
                for radio_id in rx_ids:
                    _record("rx", radio_id, length, bucket_ts, total_bucket)
                for radio_id in tx_ids:
                    _record("tx", radio_id, length, bucket_ts, total_bucket)

            radios = []
            for radio_id in order:
                entry = series[radio_id]
                profile = entry["profile"]
                radios.append(
                    {
                        "radio_id": radio_id,
                        "profile": {
                            "frequency_hz": profile.get("frequency_hz"),
                            "bandwidth_hz": profile.get("bandwidth_hz"),
                            "spreading_factor": profile.get("spreading_factor"),
                            "coding_rate": profile.get("coding_rate"),
                            "preamble_length": profile.get("preamble_length"),
                        },
                        "buckets": sorted(entry["buckets"].values(), key=lambda b: b["timestamp"]),
                        "rx_total": entry["rx_total"],
                        "tx_total": entry["tx_total"],
                    }
                )

            return {
                "buckets": sorted(totals.values(), key=lambda b: b["timestamp"]),
                "bucket_seconds": bucket_seconds,
                "rx_total": rx_total,
                "tx_total": tx_total,
                "radios": radios,
                "unattributed_rx_count": unattributed_rx,
                "unattributed_tx_count": unattributed_tx,
            }
        except Exception as e:
            logger.error(f"Failed to get airtime buckets: {e}")
            return {
                "buckets": [],
                "bucket_seconds": bucket_seconds,
                "rx_total": 0,
                "tx_total": 0,
                "radios": [],
                "unattributed_rx_count": 0,
                "unattributed_tx_count": 0,
            }

    def get_radio_packet_rates(
        self,
        start_timestamp: float,
        end_timestamp: float,
        bucket_seconds: int = 3600,
        radio_profiles: Optional[list] = None,
    ) -> dict:
        """Receptions and physical transmissions per radio per time bucket.

        Counts follow ``get_airtime_buckets``'s attribution rules, but rows are
        grouped in SQL on the attribution columns, so a week-long window costs a
        few rows per bucket instead of one per packet and is read from
        idx_packets_airtime alone.
        """
        resolver = RadioResolver(radio_profiles)
        bucket_seconds = max(60, int(bucket_seconds))
        empty = {
            "bucket_seconds": bucket_seconds,
            "radios": [],
            "unattributed_rx_count": 0,
            "unattributed_tx_count": 0,
        }
        series = {
            radio_id: {"buckets": {}, "rx_total": 0, "tx_total": 0} for radio_id in resolver.order
        }
        unattributed = {"rx": 0, "tx": 0}
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    RADIO_PACKET_RATES_QUERY,
                    (bucket_seconds, bucket_seconds, start_timestamp, end_timestamp),
                ).fetchall()

            for row in rows:
                n = int(row["n"])
                bucket_ts = int(row["bucket_ts"])
                rx_ids, tx_ids = packet_carriers(
                    row["transmitted"], row["rx_radio_id"], row["tx_radio_id"], row["tx_radio_ids"]
                )
                for kind, stored_ids in (("rx", rx_ids), ("tx", tx_ids)):
                    for stored_id in stored_ids:
                        radio_id = resolver.resolve(stored_id)
                        if radio_id is None:
                            unattributed[kind] += n
                            continue
                        entry = series[radio_id]
                        bucket = entry["buckets"].get(bucket_ts)
                        if bucket is None:
                            bucket = entry["buckets"][bucket_ts] = {
                                "timestamp": bucket_ts,
                                "rx_count": 0,
                                "tx_count": 0,
                            }
                        bucket[kind + "_count"] += n
                        entry[kind + "_total"] += n

            return {
                "bucket_seconds": bucket_seconds,
                "radios": [
                    {
                        "radio_id": radio_id,
                        "buckets": sorted(
                            series[radio_id]["buckets"].values(), key=lambda b: b["timestamp"]
                        ),
                        "rx_total": series[radio_id]["rx_total"],
                        "tx_total": series[radio_id]["tx_total"],
                    }
                    for radio_id in resolver.order
                ],
                "unattributed_rx_count": unattributed["rx"],
                "unattributed_tx_count": unattributed["tx"],
            }
        except Exception as e:
            logger.error(f"Failed to get radio packet rates: {e}")
            return empty

    def get_packet_by_hash(self, packet_hash: str) -> Optional[dict]:
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                packet = conn.execute(
                    """
                    SELECT
                        id,
                        timestamp, type, route, length, rssi, snr, score,
                        transmitted, is_duplicate, drop_reason, src_hash, dst_hash, path_hash,
                        upstream_hash, upstream_hash_size,
                        header, transport_codes, payload, payload_length,
                        tx_delay_ms, rx_radio_id, tx_radio_id, tx_radio_ids,
                        packet_hash, original_path, forwarded_path, raw_packet,
                        lbt_attempts, lbt_backoff_delays_ms, lbt_channel_busy
                    FROM packets
                    WHERE packet_hash = ?
                """,
                    (packet_hash,),
                ).fetchone()

                return self._decode_packet_row(dict(packet)) if packet else None

        except Exception as e:
            logger.error(f"Failed to get packet by hash: {e}")
            return None

    def get_packet_by_id(self, packet_id: int) -> Optional[dict]:
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                packet = conn.execute(
                    """
                    SELECT
                        id,
                        timestamp, type, route, length, rssi, snr, score,
                        transmitted, is_duplicate, drop_reason, src_hash, dst_hash, path_hash,
                        upstream_hash, upstream_hash_size,
                        header, transport_codes, payload, payload_length,
                        tx_delay_ms, rx_radio_id, tx_radio_id, tx_radio_ids,
                        packet_hash, original_path, forwarded_path, raw_packet,
                        lbt_attempts, lbt_backoff_delays_ms, lbt_channel_busy
                    FROM packets
                    WHERE id = ?
                """,
                    (packet_id,),
                ).fetchone()

                return self._decode_packet_row(dict(packet)) if packet else None

        except Exception as e:
            logger.error(f"Failed to get packet by id: {e}")
            return None

    def get_neighbor_link_history(
        self,
        *,
        peer_hash: str,
        path_hash_size: int,
        hours: int = 24,
        limit: int = 1000,
        bucket_seconds: Optional[int] = None,
        radio_id: Optional[str] = None,
        by_radio: bool = False,
    ) -> list:
        """Observations of one peer, oldest first; ``bucket_seconds`` summarises them instead.

        ``radio_id`` keeps only what that radio heard. Rows carry ``rx_radio_id``
        when the reception has one. ``by_radio`` splits each bucket per receiving
        radio, adding ``radio_id`` to every bucket.
        """
        try:
            normalized_hash = str(peer_hash or "").strip().upper()
            if not normalized_hash:
                return []

            path_hash_size = int(path_hash_size)
            hours = max(1, int(hours))
            limit = max(1, min(int(limit), 5000))
            cutoff = time.time() - (hours * 3600)
            radio_id = str(radio_id) if radio_id else None

            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                if bucket_seconds is not None:
                    return self._bucket_neighbor_link_history(
                        conn,
                        normalized_hash,
                        path_hash_size,
                        cutoff,
                        int(bucket_seconds),
                        limit,
                        radio_id=radio_id,
                        by_radio=by_radio,
                    )

                rows = conn.execute(
                    NEIGHBOR_HISTORY_ROWS_QUERY,
                    (normalized_hash, path_hash_size, cutoff, radio_id, radio_id, limit),
                ).fetchall()

                history = []
                for row in rows:
                    hop_count = None
                    original_path = row["original_path"]
                    if original_path:
                        try:
                            parsed = json.loads(original_path)
                            if isinstance(parsed, list):
                                hop_count = len(parsed)
                        except Exception:
                            hop_count = None

                    entry = {
                        "timestamp": row["timestamp"],
                        "rssi": row["rssi"],
                        "snr": row["snr"],
                        "score": row["score"],
                        "is_duplicate": bool(row["is_duplicate"]),
                        "packet_hash": row["packet_hash"],
                        "packet_type": row["type"],
                        "route_type": row["route"],
                        "path_hop_count": hop_count,
                    }
                    if row["rx_radio_id"] is not None:
                        entry["rx_radio_id"] = row["rx_radio_id"]
                    history.append(entry)

                history.reverse()
                return history
        except Exception as e:
            logger.error(f"Failed to get neighbor link history: {e}")
            return []

    @staticmethod
    def _bucket_neighbor_link_history(
        conn,
        peer_hash: str,
        path_hash_size: int,
        cutoff: float,
        bucket_seconds: int,
        limit: int,
        *,
        radio_id: Optional[str] = None,
        by_radio: bool = False,
    ) -> list:
        bucket_seconds = max(1, bucket_seconds)
        query = (
            NEIGHBOR_HISTORY_BUCKETS_BY_RADIO_QUERY if by_radio else NEIGHBOR_HISTORY_BUCKETS_QUERY
        )
        rows = conn.execute(
            query,
            (
                bucket_seconds,
                bucket_seconds,
                peer_hash,
                path_hash_size,
                cutoff,
                radio_id or None,
                radio_id or None,
                limit,
            ),
        ).fetchall()

        def mean(value):
            return None if value is None else round(value, 3)

        buckets = []
        for row in reversed(rows):
            bucket = {
                "timestamp": int(row["bucket_ts"]),
                "last_ts": row["last_ts"],
                "n": int(row["n"]),
                "dup": int(row["dup"]),
                "score": mean(row["score"]),
                "rssi": mean(row["rssi"]),
                "snr": mean(row["snr"]),
            }
            if by_radio:
                bucket["radio_id"] = row["rx_radio_id"]
            buckets.append(bucket)
        return buckets

    def get_packet_type_stats(self, hours: int = 24) -> dict:
        try:
            now = time.time()
            cached = self._packet_type_stats_cache.get(hours)
            if cached and (now - cached["timestamp"]) < self._hot_cache_ttl_sec:
                return cached["value"]
            cutoff = now - (hours * 3600)

            # Align with openhop-core feat/newRadios PAYLOAD_TYPES (0x0B = CONTROL)
            try:
                from openhop_core.protocol.utils import PAYLOAD_TYPES as _PT

                _human = {
                    "REQ": "Request",
                    "RESPONSE": "Response",
                    "TXT_MSG": "Plain Text Message",
                    "ACK": "Acknowledgment",
                    "ADVERT": "Node Advertisement",
                    "GRP_TXT": "Group Text Message",
                    "GRP_DATA": "Group Datagram",
                    "ANON_REQ": "Anonymous Request",
                    "PATH": "Returned Path",
                    "TRACE": "Trace",
                    "MULTIPART": "Multi-part Packet",
                    "CONTROL": "Control",
                    "RAW_CUSTOM": "Custom Packet",
                }
                packet_type_names = {}
                for i in range(16):
                    code = _PT.get(i)
                    if code:
                        label = _human.get(code, code.replace("_", " ").title())
                        packet_type_names[i] = f"{label} ({code})"
                    else:
                        packet_type_names[i] = f"Reserved Type {i}"
            except ImportError:
                packet_type_names = {
                    0: "Request (REQ)",
                    1: "Response (RESPONSE)",
                    2: "Plain Text Message (TXT_MSG)",
                    3: "Acknowledgment (ACK)",
                    4: "Node Advertisement (ADVERT)",
                    5: "Group Text Message (GRP_TXT)",
                    6: "Group Datagram (GRP_DATA)",
                    7: "Anonymous Request (ANON_REQ)",
                    8: "Returned Path (PATH)",
                    9: "Trace (TRACE)",
                    10: "Multi-part Packet (MULTIPART)",
                    11: "Control (CONTROL)",
                    12: "Reserved Type 12",
                    13: "Reserved Type 13",
                    14: "Reserved Type 14",
                    15: "Custom Packet (RAW_CUSTOM)",
                }

            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                # See get_packet_stats: force the timestamp range scan so the
                # windowed GROUP BY doesn't degrade into a full-table scan.
                type_rows = conn.execute(
                    """
                    SELECT type, COUNT(*) as count
                    FROM packets INDEXED BY idx_packets_timestamp
                    WHERE timestamp > ?
                    GROUP BY type
                """,
                    (cutoff,),
                ).fetchall()

                type_counts = {}
                other_count = 0
                for row in type_rows:
                    pkt_type = int(row["type"])
                    count = int(row["count"])
                    if pkt_type <= 15:
                        type_name = packet_type_names.get(pkt_type, f"Type {pkt_type}")
                        type_counts[type_name] = count
                    else:
                        other_count += count

                if other_count > 0:
                    type_counts["Other Types (>15)"] = other_count

                result = {
                    "hours": hours,
                    "packet_type_totals": type_counts,
                    "total_packets": sum(type_counts.values()),
                    "period": f"{hours} hours",
                    "data_source": "sqlite",
                }
                self._packet_type_stats_cache[hours] = {"timestamp": now, "value": result}
                return result

        except Exception as e:
            logger.error(f"Failed to get packet type stats from SQLite: {e}")
            return {"error": str(e), "data_source": "error"}

    def get_route_stats(self, hours: int = 24, radio_profiles: Optional[list] = None) -> dict:
        """Packet counts per route type over the last ``hours``.

        With two or more radio profiles the answer also carries ``radios`` (the
        route mix of each radio's receptions), ``originated`` (packets this node
        sent itself, which no radio received) and ``unattributed_count``.
        """
        try:
            cutoff = time.time() - (hours * 3600)
            resolver = RadioResolver(radio_profiles)

            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                if not resolver.multi:
                    route_rows = conn.execute(
                        """
                        SELECT route, COUNT(*) as count
                        FROM packets
                        WHERE timestamp > ?
                        GROUP BY route
                    """,
                        (cutoff,),
                    ).fetchall()
                    grouped = [
                        (int(row["route"]), None, None, int(row["count"])) for row in route_rows
                    ]
                else:
                    route_rows = conn.execute(
                        """
                        SELECT route, rx_radio_id, transmitted, COUNT(*) as count
                        FROM packets INDEXED BY idx_packets_timestamp
                        WHERE timestamp > ?
                        GROUP BY route, rx_radio_id, transmitted
                    """,
                        (cutoff,),
                    ).fetchall()
                    grouped = [
                        (
                            int(row["route"]),
                            row["rx_radio_id"],
                            row["transmitted"],
                            int(row["count"]),
                        )
                        for row in route_rows
                    ]

            counts: dict = {}
            per_radio: dict = {radio_id: {} for radio_id in resolver.order}
            originated: dict = {}
            unattributed = 0
            for route_type, rx_radio_id, transmitted, count in grouped:
                counts[route_type] = counts.get(route_type, 0) + count
                if not resolver.multi:
                    continue
                if transmitted and rx_radio_id is None:
                    originated[route_type] = originated.get(route_type, 0) + count
                    continue
                radio_id = resolver.resolve(rx_radio_id)
                if radio_id is None:
                    unattributed += count
                    continue
                per_radio[radio_id][route_type] = per_radio[radio_id].get(route_type, 0) + count

            route_counts = route_totals(counts)
            result = {
                "hours": hours,
                "route_totals": route_counts,
                "total_packets": sum(route_counts.values()),
                "period": f"{hours} hours",
                "data_source": "sqlite",
            }
            if resolver.multi:
                result["radios"] = [
                    {
                        "radio_id": radio_id,
                        "route_totals": route_totals(per_radio[radio_id]),
                        "total_packets": sum(per_radio[radio_id].values()),
                    }
                    for radio_id in resolver.order
                ]
                result["originated"] = {
                    "route_totals": route_totals(originated),
                    "total_packets": sum(originated.values()),
                }
                result["unattributed_count"] = unattributed
            return result

        except Exception as e:
            logger.error(f"Failed to get route stats from SQLite: {e}")
            return {"error": str(e), "data_source": "error"}

    def get_neighbors(self) -> dict:
        try:
            now = time.time()
            cached = self._neighbors_cache.get("value")
            cached_ts = float(self._neighbors_cache.get("timestamp", 0.0))
            if cached is not None and (now - cached_ts) < self._hot_cache_ttl_sec:
                return cached

            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                neighbors = conn.execute(
                    """
                    SELECT pubkey, node_name, is_repeater, route_type, contact_type,
                           latitude, longitude, first_seen, last_seen, rssi, snr, advert_count, zero_hop
                    FROM (
                        SELECT
                            pubkey, node_name, is_repeater, route_type, contact_type,
                            latitude, longitude, first_seen, last_seen, rssi, snr, advert_count, zero_hop,
                            ROW_NUMBER() OVER (PARTITION BY pubkey ORDER BY last_seen DESC) AS rn
                        FROM adverts
                    ) latest
                    WHERE rn = 1
                    ORDER BY last_seen DESC
                """
                ).fetchall()

                result = {}
                for row in neighbors:
                    result[row["pubkey"]] = {
                        "node_name": row["node_name"],
                        "is_repeater": bool(row["is_repeater"]),
                        "route_type": row["route_type"],
                        "contact_type": row["contact_type"],
                        "latitude": row["latitude"],
                        "longitude": row["longitude"],
                        "first_seen": row["first_seen"],
                        "last_seen": row["last_seen"],
                        "rssi": row["rssi"],
                        "snr": row["snr"],
                        "advert_count": row["advert_count"],
                        "zero_hop": bool(row["zero_hop"]),
                    }

                self._neighbors_cache = {"timestamp": now, "value": result}
                return result

        except Exception as e:
            logger.error(f"Failed to get neighbors: {e}")
            return {}

    def get_noise_floor_history(
        self,
        hours: int = 24,
        limit: int = None,
        offset: int = 0,
        radio_id: Optional[str] = None,
        radio_profiles: Optional[list] = None,
    ) -> list:
        """Return noise floor samples within the window, oldest first.

        ``radio_id`` pages one radio's samples on their own, which is what keeps
        offset paging stable: interleaved radios would shift a page's contents
        every time the other radio sampled. Rows carry ``radio_id`` only on a
        node with two or more radios.
        """
        try:
            cutoff = time.time() - (hours * 3600)

            if limit is None:
                limit = max(2000, min(1_000_000, int(hours) * 300))
            else:
                limit = max(1, min(1_000_000, int(limit)))
            offset = max(0, int(offset))
            resolver = RadioResolver(radio_profiles)

            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                if radio_id:
                    measurements = conn.execute(
                        NOISE_FLOOR_HISTORY_BY_RADIO_QUERY,
                        (str(radio_id), cutoff, int(limit), offset),
                    ).fetchall()
                else:
                    measurements = conn.execute(
                        NOISE_FLOOR_HISTORY_QUERY, (cutoff, int(limit), offset)
                    ).fetchall()

                # Reverse to get chronological order (oldest to newest)
                result = []
                for row in reversed(measurements):
                    entry = {
                        "timestamp": row["timestamp"],
                        "noise_floor_dbm": row["noise_floor_dbm"],
                    }
                    if resolver.multi:
                        entry["radio_id"] = resolver.resolve(row["radio_id"])
                    result.append(entry)

                return result

        except Exception as e:
            logger.error(f"Failed to get noise floor history: {e}")
            return []

    def get_noise_floor_stats(self, hours: int = 24, radio_id: Optional[str] = None) -> dict:
        """Summarise the noise floor over the window, optionally for one radio.

        Without ``radio_id`` on a bridge this averages two receivers on two
        bands, which is a number about nothing in particular; the RF Health page
        always names a radio there.
        """
        try:
            cutoff = time.time() - (hours * 3600)

            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                if radio_id:
                    stats = conn.execute(
                        NOISE_FLOOR_STATS_BY_RADIO_QUERY, (str(radio_id), cutoff)
                    ).fetchone()
                else:
                    stats = conn.execute(NOISE_FLOOR_STATS_QUERY, (cutoff,)).fetchone()

                return {
                    "measurement_count": stats["measurement_count"],
                    "avg_noise_floor": round(stats["avg_noise_floor"] or 0, 1),
                    "min_noise_floor": round(stats["min_noise_floor"] or 0, 1),
                    "max_noise_floor": round(stats["max_noise_floor"] or 0, 1),
                    "hours": hours,
                }

        except Exception as e:
            logger.error(f"Failed to get noise floor stats: {e}")
            return {}

    def get_table_stats(self) -> dict:
        """Get row counts, date ranges, and storage info for all tables."""
        try:
            db_size = self.database_size_bytes()

            tables_with_timestamp = [
                "packets",
                "packet_egress",
                "adverts",
                "noise_floor",
                "crc_errors",
                "room_messages",
                "companion_messages",
            ]
            stats_queries = {
                "packets": "SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM packets",
                "packet_egress": (
                    "SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM packet_egress"
                ),
                "adverts": "SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM adverts",
                "noise_floor": "SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM noise_floor",
                "crc_errors": "SELECT COUNT(*), MIN(timestamp), MAX(timestamp) FROM crc_errors",
                "room_messages": "SELECT COUNT(*), MIN(created_at), MAX(created_at) FROM room_messages",
                "companion_messages": "SELECT COUNT(*), MIN(created_at), MAX(created_at) FROM companion_messages",
            }
            tables_without_timestamp = [
                "transport_keys",
                "api_tokens",
                "room_client_sync",
                "companion_contacts",
                "companion_channels",
                "companion_prefs",
                "migrations",
            ]
            count_queries = {
                "transport_keys": "SELECT COUNT(*) FROM durable.transport_keys",
                "api_tokens": "SELECT COUNT(*) FROM durable.api_tokens",
                "room_client_sync": "SELECT COUNT(*) FROM room_client_sync",
                "companion_contacts": "SELECT COUNT(*) FROM durable.companion_contacts",
                "companion_channels": "SELECT COUNT(*) FROM durable.companion_channels",
                "companion_prefs": "SELECT COUNT(*) FROM durable.companion_prefs",
                "migrations": "SELECT COUNT(*) FROM migrations",
            }

            table_info = []
            with self._connect() as conn:
                # Get actual tables present in the database
                # Unqualified sqlite_master only lists ``main``: read both schemas.
                existing = {
                    row[0]
                    for row in conn.execute(
                        "SELECT name FROM main.sqlite_master WHERE type='table' "
                        "UNION SELECT name FROM durable.sqlite_master WHERE type='table'"
                    ).fetchall()
                }

                for table in tables_with_timestamp:
                    if table not in existing:
                        continue
                    # packet_egress exists on every node but is written only on one
                    # with two or more radios. Probing first keeps a single-radio
                    # answer exactly what it was, and keeps the counting scan --
                    # this table grows faster than packets on a bridge -- off a
                    # node that has nothing in it.
                    if (
                        table == "packet_egress"
                        and not conn.execute("SELECT 1 FROM packet_egress LIMIT 1").fetchone()
                    ):
                        continue
                    row = conn.execute(stats_queries[table]).fetchone()
                    count, oldest, newest = row[0], row[1], row[2]
                    table_info.append(
                        {
                            "name": table,
                            "row_count": count,
                            "oldest_timestamp": oldest,
                            "newest_timestamp": newest,
                            "has_timestamp": True,
                        }
                    )

                for table in tables_without_timestamp:
                    if table not in existing:
                        continue
                    count = conn.execute(count_queries[table]).fetchone()[0]
                    table_info.append(
                        {
                            "name": table,
                            "row_count": count,
                            "has_timestamp": False,
                        }
                    )

            return {"database_size_bytes": db_size, "tables": table_info}

        except Exception as e:
            logger.error(f"Failed to get table stats: {e}")
            return {"database_size_bytes": 0, "tables": []}

    def purge_table(self, table_name: str) -> int:
        """Delete all rows from a specific table. Returns rows deleted."""
        # Hardcoded allowlist — never allow arbitrary table names
        PURGEABLE = {
            "packets",
            "packet_egress",
            "adverts",
            "noise_floor",
            "crc_errors",
            "room_messages",
            "room_client_sync",
            "companion_contacts",
            "companion_channels",
            "companion_messages",
            "companion_prefs",
        }
        if table_name not in PURGEABLE:
            raise ValueError(f"Table '{table_name}' cannot be purged")

        purge_queries = {
            "packets": "DELETE FROM packets",
            "packet_egress": "DELETE FROM packet_egress",
            "adverts": "DELETE FROM adverts",
            "noise_floor": "DELETE FROM noise_floor",
            "crc_errors": "DELETE FROM crc_errors",
            "room_messages": "DELETE FROM room_messages",
            "room_client_sync": "DELETE FROM room_client_sync",
            "companion_contacts": "DELETE FROM durable.companion_contacts",
            "companion_channels": "DELETE FROM durable.companion_channels",
            "companion_messages": "DELETE FROM companion_messages",
            "companion_prefs": "DELETE FROM durable.companion_prefs",
        }

        try:
            with self._connect() as conn:
                result = conn.execute(purge_queries[table_name])
                if table_name == "packets":
                    # An egress row is meaningless without the packet it sent.
                    conn.execute("DELETE FROM packet_egress")
                if table_name == "adverts":
                    # Purging the neighbour table has to take the scopes with it,
                    # or the UI shows scope counts for repeaters it no longer lists
                    # and presents them as current.
                    conn.execute("DELETE FROM neighbor_scopes")
                if table_name == "companion_messages":
                    # The history holds the companion's private messages too.
                    conn.execute("DELETE FROM companion_message_history")
                    # Inside the transaction, so a row a companion queued before this
                    # purge is refused when it is written (companion_record_history).
                    self.history_generation += 1
                try:
                    conn.commit()
                except Exception:
                    if table_name == "companion_messages":
                        # Nothing was purged, so the rows queued before it are still
                        # wanted. Restored before the rollback releases the write lock,
                        # so no writer checks against the bumped value.
                        self.history_generation -= 1
                    raise
                logger.info(f"Purged {result.rowcount} rows from {table_name}")
                return result.rowcount
        except Exception as e:
            logger.error(f"Failed to purge table {table_name}: {e}")
            raise

    def database_size_bytes(self) -> int:
        """Combined size of the durable and volatile database files."""
        return sum(
            path.stat().st_size for path in (self.sqlite_path, self.volatile_path) if path.exists()
        )

    def volatile_storage_info(self) -> dict:
        """Describe where the volatile metrics live, for ``/api/stats``.

        ``volatile`` is True when ``volatile_dir`` is on a RAM-backed filesystem, so
        packets and statistics are lost at restart. ``since`` is the Unix timestamp of
        the oldest data available (oldest packet, else creation time of the database
        file), or None when unknown.
        """
        from repeater.utils.fs import is_volatile_fs

        since = None
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT MIN(timestamp) FROM packets").fetchone()
            if row and row[0] is not None:
                since = float(row[0])
        except Exception as e:
            logger.debug(f"Could not read oldest packet timestamp: {e}")
        if since is None:
            try:
                info = self.volatile_path.stat()
                since = float(getattr(info, "st_birthtime", None) or info.st_mtime)
            except OSError:
                since = None
        return {
            "volatile": is_volatile_fs(self.volatile_dir),
            "since": since,
        }

    def vacuum(self):
        """Reclaim disk space after purging tables (both databases)."""
        try:
            with self._connect() as conn:
                conn.execute("VACUUM main")
                conn.execute("VACUUM durable")
            logger.info("Database vacuumed successfully")
        except Exception as e:
            logger.error(f"Failed to vacuum database: {e}")
            raise

    def cleanup_old_data(self, days: int = 7, companion_events_days: Optional[int] = None):
        """Prune retention-bounded tables.

        ``companion_events_days`` is forwarded from engine.py
        (``storage.retention.companion_events_days``, default 31) and expires
        companion_message_history by the time the repeater recorded each message.
        """
        try:
            cutoff = time.time() - (days * 24 * 3600)

            with self._connect() as conn:
                result = conn.execute("DELETE FROM packets WHERE timestamp < ?", (cutoff,))
                packets_deleted = result.rowcount

                result = conn.execute("DELETE FROM adverts WHERE timestamp < ?", (cutoff,))
                adverts_deleted = result.rowcount

                # A scope row describes a neighbour, so it has nothing left to be
                # displayed against once that neighbour's advert is pruned. Without
                # this it would survive every retention pass and grow without bound.
                conn.execute(
                    "DELETE FROM neighbor_scopes WHERE pubkey NOT IN "
                    "(SELECT lower(pubkey) FROM adverts)"
                )

                result = conn.execute("DELETE FROM noise_floor WHERE timestamp < ?", (cutoff,))
                noise_deleted = result.rowcount

                result = conn.execute("DELETE FROM crc_errors WHERE timestamp < ?", (cutoff,))
                crc_deleted = result.rowcount

                # Egress rows describe packets, so they age out on the same cutoff.
                # Without this they would outlive every packet they refer to.
                conn.execute("DELETE FROM packet_egress WHERE timestamp < ?", (cutoff,))

                conn.commit()

                # After the commit, so a database that lacks the table cannot cost
                # the packet pruning above.
                if companion_events_days is not None:
                    conn.execute(
                        "DELETE FROM companion_message_history WHERE created_at < ?",
                        (time.time() - companion_events_days * 24 * 3600,),
                    )
                    conn.commit()

                if (
                    packets_deleted > 0
                    or adverts_deleted > 0
                    or noise_deleted > 0
                    or crc_deleted > 0
                ):
                    logger.info(
                        f"Cleaned up {packets_deleted} old packets, {adverts_deleted} old adverts, {noise_deleted} old noise measurements, {crc_deleted} old CRC error records"
                    )

        except Exception as e:
            logger.error(f"Failed to cleanup old data: {e}")

    def get_adverts_by_contact_type(
        self,
        contact_type: str,
        limit: Optional[int] = None,
        offset: Optional[int] = None,
        hours: Optional[int] = None,
    ) -> List[dict]:

        try:
            if limit is None:
                limit = 500
            if offset is None:
                offset = 0

            with self._connect() as conn:
                conn.row_factory = sqlite3.Row

                query = """
                    SELECT id, timestamp, pubkey, node_name, is_repeater, route_type,
                           contact_type, latitude, longitude, first_seen, last_seen,
                           rssi, snr, advert_count, is_new_neighbor, zero_hop
                    FROM adverts
                    WHERE contact_type = ?
                """
                params = [contact_type]

                if hours is not None:
                    cutoff = time.time() - (hours * 3600)
                    query += " AND timestamp > ?"
                    params.append(cutoff)

                query += " ORDER BY timestamp DESC"

                if limit is not None:
                    query += " LIMIT ? OFFSET ?"
                    params.append(limit)
                    params.append(offset)

                rows = conn.execute(query, params).fetchall()

                adverts = []
                for row in rows:
                    advert = {
                        "id": row["id"],
                        "timestamp": row["timestamp"],
                        "pubkey": row["pubkey"],
                        "node_name": row["node_name"],
                        "is_repeater": bool(row["is_repeater"]),
                        "route_type": row["route_type"],
                        "contact_type": row["contact_type"],
                        "latitude": row["latitude"],
                        "longitude": row["longitude"],
                        "first_seen": row["first_seen"],
                        "last_seen": row["last_seen"],
                        "rssi": row["rssi"],
                        "snr": row["snr"],
                        "advert_count": row["advert_count"],
                        "is_new_neighbor": bool(row["is_new_neighbor"]),
                        "zero_hop": bool(row["zero_hop"]),
                    }
                    adverts.append(advert)

                return adverts

        except Exception as e:
            logger.error(f"Failed to get adverts by contact_type '{contact_type}': {e}")
            return []

    def get_adverts_count_by_contact_type(
        self, contact_type: str, hours: Optional[int] = None
    ) -> int:
        """Get total count of adverts for a specific contact type."""
        try:
            with self._connect() as conn:
                query = "SELECT COUNT(*) as total FROM adverts WHERE contact_type = ?"
                params = [contact_type]

                if hours is not None:
                    cutoff = time.time() - (hours * 3600)
                    query += " AND timestamp > ?"
                    params.append(cutoff)

                row = conn.execute(query, params).fetchone()
                return row[0] if row else 0

        except Exception as e:
            logger.error(f"Failed to get adverts count for contact_type '{contact_type}': {e}")
            return 0

    def generate_transport_key(self, name: str) -> str:
        """Return a base64-encoded key for a MeshCore region."""
        from openhop_core.protocol.transport_keys import get_auto_key_for

        _validate_transport_region_name(name)
        key = secrets.token_bytes(16) if name.startswith("$") else get_auto_key_for(name)
        return base64.b64encode(key).decode("ascii")

    def create_transport_key(
        self,
        name: str,
        flood_policy: str,
        transport_key: Optional[str] = None,
        parent_id: Optional[int] = None,
        last_used: Optional[float] = None,
    ) -> Optional[int]:
        if transport_key is None:
            transport_key = self.generate_transport_key(name)
        else:
            _validate_transport_region_name(name)

        try:
            current_time = time.time()
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO durable.transport_keys (name, flood_policy, transport_key, parent_id, last_used, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        name,
                        flood_policy,
                        transport_key,
                        parent_id,
                        last_used,
                        current_time,
                        current_time,
                    ),
                )
                new_id = cursor.lastrowid
            self._notify_transport_keys_changed()
            return new_id
        except Exception as e:
            logger.error(f"Failed to create transport key: {e}")
            return None

    def get_transport_keys(self) -> List[dict]:
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    """
                    SELECT id, name, flood_policy, transport_key, parent_id, last_used, created_at, updated_at
                    FROM durable.transport_keys
                    ORDER BY created_at ASC
                """
                ).fetchall()

                return [
                    {
                        "id": row["id"],
                        "name": row["name"],
                        "flood_policy": row["flood_policy"],
                        "transport_key": row["transport_key"],
                        "parent_id": row["parent_id"],
                        "last_used": row["last_used"],
                        "created_at": row["created_at"],
                        "updated_at": row["updated_at"],
                    }
                    for row in rows
                ]
        except Exception as e:
            logger.error(f"Failed to get transport keys: {e}")
            return []

    def get_transport_key_by_id(self, key_id: int) -> Optional[dict]:
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute(
                    """
                    SELECT id, name, flood_policy, transport_key, parent_id, last_used, created_at, updated_at
                    FROM durable.transport_keys WHERE id = ?
                """,
                    (key_id,),
                ).fetchone()

                if row:
                    return {
                        "id": row["id"],
                        "name": row["name"],
                        "flood_policy": row["flood_policy"],
                        "transport_key": row["transport_key"],
                        "parent_id": row["parent_id"],
                        "last_used": row["last_used"],
                        "created_at": row["created_at"],
                        "updated_at": row["updated_at"],
                    }
                return None
        except Exception as e:
            logger.error(f"Failed to get transport key by id: {e}")
            return None

    def update_transport_key(
        self,
        key_id: int,
        name: Optional[str] = None,
        flood_policy: Optional[str] = None,
        transport_key: Optional[str] = None,
        parent_id: Optional[int] = None,
        last_used: Optional[float] = None,
    ) -> bool:
        try:
            has_name = name is not None
            has_flood_policy = flood_policy is not None
            has_transport_key = transport_key is not None
            has_parent_id = parent_id is not None
            has_last_used = last_used is not None

            if not any(
                [
                    has_name,
                    has_flood_policy,
                    has_transport_key,
                    has_parent_id,
                    has_last_used,
                ]
            ):
                return False

            params = (
                int(has_name),
                name,
                int(has_flood_policy),
                flood_policy,
                int(has_transport_key),
                transport_key,
                int(has_parent_id),
                parent_id,
                int(has_last_used),
                last_used,
                time.time(),
                key_id,
            )

            with self._connect() as conn:
                if has_name:
                    # Keep the name comparison and update in the same write transaction.
                    conn.execute("BEGIN IMMEDIATE")
                    current = conn.execute(
                        "SELECT name FROM durable.transport_keys WHERE id = ?", (key_id,)
                    ).fetchone()
                    if current is None:
                        return False
                    if name != current[0]:
                        _validate_transport_region_name(name)
                cursor = conn.execute(
                    """
                    UPDATE durable.transport_keys
                    SET
                        name = CASE WHEN ? THEN ? ELSE name END,
                        flood_policy = CASE WHEN ? THEN ? ELSE flood_policy END,
                        transport_key = CASE WHEN ? THEN ? ELSE transport_key END,
                        parent_id = CASE WHEN ? THEN ? ELSE parent_id END,
                        last_used = CASE WHEN ? THEN ? ELSE last_used END,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    params,
                )
                changed = cursor.rowcount > 0
            if changed:
                self._notify_transport_keys_changed()
            return changed
        except ValueError:
            raise
        except Exception as e:
            logger.error(f"Failed to update transport key: {e}")
            return False

    def delete_transport_key(self, key_id: int) -> bool:
        try:
            with self._connect() as conn:
                cursor = conn.execute("DELETE FROM durable.transport_keys WHERE id = ?", (key_id,))
                changed = cursor.rowcount > 0
            if changed:
                self._notify_transport_keys_changed()
            return changed
        except Exception as e:
            logger.error(f"Failed to delete transport key: {e}")
            return False

    def sync_transport_keys(self, entries: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Replace transport key tree from a canonical Glass payload.

        Args:
            entries: Flat list of nodes with fields:
                - node_id: unique stable id in payload
                - name: key/group display name
                - flood_policy: 'allow' | 'deny'
                - transport_key: optional explicit key material
                - parent_node_id: optional parent node reference

        Returns:
            Applied node and generated key counts, plus details of any skipped nodes.
        """
        if not isinstance(entries, list):
            raise ValueError("transport_keys payload must be a list")

        normalized: Dict[str, Dict[str, Any]] = {}
        skipped: Dict[str, Dict[str, str]] = {}
        used_names: set[str] = set()
        for raw in entries:
            if not isinstance(raw, dict):
                raise ValueError("Each transport key entry must be an object")
            node_id = str(raw.get("node_id", "")).strip()
            raw_name = raw.get("name", "")
            name = raw_name.strip() if isinstance(raw_name, str) else raw_name
            flood_policy = str(raw.get("flood_policy", "")).strip().lower()
            parent_node_id = raw.get("parent_node_id")
            transport_key = raw.get("transport_key")
            if not node_id:
                raise ValueError("transport key entry is missing node_id")
            if node_id in normalized or node_id in skipped:
                raise ValueError(f"Duplicate node_id in payload: {node_id}")
            try:
                _validate_transport_region_name(name)
            except ValueError as exc:
                logger.warning(
                    "Skipping transport key node %r with name %r: %s", node_id, name, exc
                )
                skipped[node_id] = {
                    "node_id": node_id,
                    "name": name if isinstance(name, str) else repr(name),
                    "reason": str(exc),
                }
                continue
            if name in used_names:
                raise ValueError(f"Duplicate transport key name in payload: {name}")
            if flood_policy not in {"allow", "deny"}:
                raise ValueError(f"Invalid flood_policy for '{name}': {flood_policy}")
            if transport_key is not None and not isinstance(transport_key, str):
                raise ValueError(f"transport_key for '{name}' must be a string or null")
            normalized[node_id] = {
                "node_id": node_id,
                "name": name,
                "flood_policy": flood_policy,
                "parent_node_id": str(parent_node_id).strip() if parent_node_id else None,
                "transport_key": transport_key.strip() if isinstance(transport_key, str) else None,
            }
            used_names.add(name)

        for node in normalized.values():
            parent_node_id = node.get("parent_node_id")
            if parent_node_id in skipped:
                # Keep valid children when their parent has an invalid name.
                node["parent_node_id"] = None
            elif parent_node_id and parent_node_id not in normalized:
                raise ValueError(
                    f"Parent node '{parent_node_id}' does not exist for '{node['node_id']}'"
                )

        result: Dict[str, Any] = {"applied_nodes": len(normalized), "generated_keys": 0}
        if skipped:
            result["skipped_nodes"] = list(skipped.values())
            if not normalized:
                # Only an explicitly empty payload should clear the entire tree.
                return result

        ordered: List[Dict[str, Any]] = []
        pending = dict(normalized)
        resolved_ids: set[str] = set()
        while pending:
            progressed = False
            for node_id, node in list(pending.items()):
                parent_node_id = node.get("parent_node_id")
                if parent_node_id and parent_node_id not in resolved_ids:
                    continue
                ordered.append(node)
                resolved_ids.add(node_id)
                pending.pop(node_id)
                progressed = True
            if not progressed:
                raise ValueError("Cycle detected in transport key tree payload")

        generated_keys = 0
        now = time.time()
        with self._connect() as conn:
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("DELETE FROM durable.transport_keys")
            db_ids: Dict[str, int] = {}
            for node in ordered:
                transport_key = node.get("transport_key")
                if not transport_key:
                    transport_key = self.generate_transport_key(node["name"])
                    generated_keys += 1
                parent_id = (
                    db_ids.get(node["parent_node_id"]) if node.get("parent_node_id") else None
                )
                cursor = conn.execute(
                    """
                    INSERT INTO durable.transport_keys (
                        name,
                        flood_policy,
                        transport_key,
                        parent_id,
                        last_used,
                        created_at,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        node["name"],
                        node["flood_policy"],
                        transport_key,
                        parent_id,
                        None,
                        now,
                        now,
                    ),
                )
                db_ids[node["node_id"]] = int(cursor.lastrowid)
            conn.commit()

        self._notify_transport_keys_changed()
        result["generated_keys"] = generated_keys
        return result

    def delete_advert(self, advert_id: int) -> bool:
        try:
            with self._connect() as conn:
                # Adverts are one row per pubkey (migration `adverts_unique_pubkey`),
                # so deleting one drops the neighbour entirely; its scope row would
                # otherwise outlive it with nothing left to display it against.
                row = conn.execute(
                    "SELECT pubkey FROM adverts WHERE id = ?", (advert_id,)
                ).fetchone()
                cursor = conn.execute("DELETE FROM adverts WHERE id = ?", (advert_id,))
                if row and row[0]:
                    conn.execute(
                        "DELETE FROM neighbor_scopes WHERE pubkey = ?", (str(row[0]).lower(),)
                    )
                self._neighbors_cache = {"timestamp": 0.0, "value": None}
                return cursor.rowcount > 0
        except Exception as e:
            logger.error(f"Failed to delete advert: {e}")
            return False

    def delete_neighbors(self, pubkey_prefix: Optional[str] = None) -> int:
        """Delete the zero-hop repeaters `get_neighbors` lists as neighbours,
        those whose pubkey starts with ``pubkey_prefix`` or all of them, with
        their cached scopes.

        Every other advert stays. One transaction resolved in SQL: all or none,
        and no read of the whole table first.
        """
        # Fixed statements, the prefix bound as a parameter.
        if pubkey_prefix is None:
            scope_sql = (
                "DELETE FROM neighbor_scopes WHERE pubkey IN "
                "(SELECT lower(pubkey) FROM adverts WHERE is_repeater = 1 AND zero_hop = 1)"
            )
            advert_sql = "DELETE FROM adverts WHERE is_repeater = 1 AND zero_hop = 1"
            params: tuple = ()
        else:
            # Compared, not LIKE-matched: a stray % or _ must not widen it.
            scope_sql = (
                "DELETE FROM neighbor_scopes WHERE pubkey IN "
                "(SELECT lower(pubkey) FROM adverts WHERE is_repeater = 1 AND zero_hop = 1 "
                "AND substr(lower(pubkey), 1, ?) = ?)"
            )
            advert_sql = (
                "DELETE FROM adverts WHERE is_repeater = 1 AND zero_hop = 1 "
                "AND substr(lower(pubkey), 1, ?) = ?"
            )
            prefix = pubkey_prefix.lower()
            params = (len(prefix), prefix)
        try:
            with self._connect() as conn:
                conn.execute(scope_sql, params)
                deleted = conn.execute(advert_sql, params).rowcount
                self._neighbors_cache = {"timestamp": 0.0, "value": None}
                return deleted
        except Exception as e:
            logger.error(f"Failed to delete neighbors: {e}")
            raise

    # ------------------------------------------------------------------
    # Room Server Methods
    # ------------------------------------------------------------------

    def get_latest_room_post_timestamp(self, room_hash: str) -> Optional[float]:
        with self._connect() as conn:
            return conn.execute(
                "SELECT MAX(post_timestamp) FROM room_messages WHERE room_hash = ?",
                (room_hash,),
            ).fetchone()[0]

    def get_first_room_post_timestamp_in_second(
        self, room_hash: str, second: int
    ) -> Optional[float]:
        with self._connect() as conn:
            return conn.execute(
                """
                SELECT MIN(post_timestamp) FROM room_messages
                WHERE room_hash = ? AND post_timestamp >= ? AND post_timestamp < ?
                """,
                (room_hash, second, second + 1),
            ).fetchone()[0]

    def insert_room_message(
        self,
        room_hash: str,
        author_pubkey: str,
        message_text: str,
        post_timestamp: float,
        sender_timestamp: float = None,
        txt_type: int = 0,
    ) -> Optional[int]:
        """Insert a new room message and return its ID."""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO room_messages (
                        room_hash, author_pubkey, post_timestamp, sender_timestamp,
                        message_text, txt_type, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                    (
                        room_hash,
                        author_pubkey,
                        post_timestamp,
                        sender_timestamp,
                        message_text,
                        txt_type,
                        time.time(),
                    ),
                )
                return cursor.lastrowid
        except Exception as e:
            logger.error(f"Failed to insert room message: {e}")
            return None

    def get_unsynced_messages(
        self, room_hash: str, client_pubkey: str, sync_since: float, limit: int = 100
    ) -> List[Dict]:
        """Get messages for a room that client hasn't synced yet."""
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT * FROM room_messages
                    WHERE room_hash = ?
                    AND post_timestamp > ?
                    AND author_pubkey != ?
                    ORDER BY post_timestamp ASC
                    LIMIT ?
                """,
                    (room_hash, sync_since, client_pubkey, limit),
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get unsynced messages: {e}")
            return []

    def upsert_client_sync(self, room_hash: str, client_pubkey: str, **kwargs) -> bool:
        """Insert or update client sync state without clobbering unspecified fields."""
        try:
            with self._connect() as conn:
                now = time.time()
                sync_since = kwargs.get("sync_since", 0)
                pending_ack_crc = kwargs.get("pending_ack_crc", 0)
                push_post_timestamp = kwargs.get("push_post_timestamp", 0)
                ack_timeout_time = kwargs.get("ack_timeout_time", 0)
                push_failures = kwargs.get("push_failures", 0)
                last_activity = kwargs.get("last_activity")
                if last_activity is None:
                    last_activity = now

                conn.execute(
                    """
                    INSERT OR IGNORE INTO room_client_sync (
                        room_hash,
                        client_pubkey,
                        sync_since,
                        pending_ack_crc,
                        push_post_timestamp,
                        ack_timeout_time,
                        push_failures,
                        last_activity,
                        updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        room_hash,
                        client_pubkey,
                        sync_since,
                        pending_ack_crc,
                        push_post_timestamp,
                        ack_timeout_time,
                        push_failures,
                        last_activity,
                        now,
                    ),
                )

                if "sync_since" in kwargs:
                    conn.execute(
                        """
                        UPDATE room_client_sync
                        SET sync_since = ?
                        WHERE room_hash = ? AND client_pubkey = ?
                        """,
                        (kwargs["sync_since"], room_hash, client_pubkey),
                    )
                if "pending_ack_crc" in kwargs:
                    conn.execute(
                        """
                        UPDATE room_client_sync
                        SET pending_ack_crc = ?
                        WHERE room_hash = ? AND client_pubkey = ?
                        """,
                        (kwargs["pending_ack_crc"], room_hash, client_pubkey),
                    )
                if "push_post_timestamp" in kwargs:
                    conn.execute(
                        """
                        UPDATE room_client_sync
                        SET push_post_timestamp = ?
                        WHERE room_hash = ? AND client_pubkey = ?
                        """,
                        (kwargs["push_post_timestamp"], room_hash, client_pubkey),
                    )
                if "ack_timeout_time" in kwargs:
                    conn.execute(
                        """
                        UPDATE room_client_sync
                        SET ack_timeout_time = ?
                        WHERE room_hash = ? AND client_pubkey = ?
                        """,
                        (kwargs["ack_timeout_time"], room_hash, client_pubkey),
                    )
                if "push_failures" in kwargs:
                    conn.execute(
                        """
                        UPDATE room_client_sync
                        SET push_failures = ?
                        WHERE room_hash = ? AND client_pubkey = ?
                        """,
                        (kwargs["push_failures"], room_hash, client_pubkey),
                    )
                if "last_activity" in kwargs:
                    conn.execute(
                        """
                        UPDATE room_client_sync
                        SET last_activity = ?
                        WHERE room_hash = ? AND client_pubkey = ?
                        """,
                        (last_activity, room_hash, client_pubkey),
                    )
                conn.execute(
                    """
                    UPDATE room_client_sync
                    SET updated_at = ?
                    WHERE room_hash = ? AND client_pubkey = ?
                    """,
                    (now, room_hash, client_pubkey),
                )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to upsert client sync: {e}")
            return False

    def reset_stale_room_push_state(self, room_hash: str) -> None:
        # Firmware loses this state on reboot. Room re-registration can leave a push in flight.
        key = (self.sqlite_path.resolve(), room_hash)
        with _room_push_state_reset_lock:
            if key in _room_push_state_resets:
                return
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE room_client_sync
                    SET pending_ack_crc = 0, push_post_timestamp = 0, ack_timeout_time = 0,
                        push_failures = 0
                    WHERE room_hash = ?
                    """,
                    (room_hash,),
                )
            _room_push_state_resets.add(key)

    def get_client_sync(self, room_hash: str, client_pubkey: str) -> Optional[Dict]:
        """Get client sync state."""
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT * FROM room_client_sync
                    WHERE room_hash = ? AND client_pubkey = ?
                """,
                    (room_hash, client_pubkey),
                )
                row = cursor.fetchone()
                return dict(row) if row else None
        except Exception as e:
            logger.error(f"Failed to get client sync: {e}")
            return None

    def get_all_room_clients(self, room_hash: str) -> List[Dict]:
        """Get all clients for a room."""
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT * FROM room_client_sync
                    WHERE room_hash = ?
                    ORDER BY last_activity DESC
                """,
                    (room_hash,),
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get room clients: {e}")
            return []

    def get_room_message_count(self, room_hash: str) -> int:
        """Get total number of messages in a room."""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    SELECT COUNT(*) FROM room_messages WHERE room_hash = ?
                """,
                    (room_hash,),
                )
                return cursor.fetchone()[0]
        except Exception as e:
            logger.error(f"Failed to get room message count: {e}")
            return 0

    def get_room_messages(self, room_hash: str, limit: int = 50, offset: int = 0) -> List[Dict]:
        """Get messages from a room with pagination."""
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT * FROM room_messages
                    WHERE room_hash = ?
                    ORDER BY post_timestamp DESC
                    LIMIT ? OFFSET ?
                """,
                    (room_hash, limit, offset),
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get room messages: {e}")
            return []

    def get_messages_since(
        self, room_hash: str, since_timestamp: float, limit: int = 50
    ) -> List[Dict]:
        """Get messages posted after a specific timestamp."""
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT * FROM room_messages
                    WHERE room_hash = ? AND post_timestamp > ?
                    ORDER BY post_timestamp DESC
                    LIMIT ?
                """,
                    (room_hash, since_timestamp, limit),
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to get messages since timestamp: {e}")
            return []

    def get_unsynced_count(self, room_hash: str, client_pubkey: str, sync_since: float) -> int:
        """Get count of unsynced messages for a client.

        Note: a duplicate definition of this method existed earlier in the file
        with the same signature but reversed parameter-binding order in the SQL.
        Python silently uses the last definition; the first was dead code.
        The dead definition has been removed.
        """
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    SELECT COUNT(*) FROM room_messages
                    WHERE room_hash = ?
                    AND author_pubkey != ?
                    AND post_timestamp > ?
                """,
                    (room_hash, client_pubkey, sync_since),
                )
                return cursor.fetchone()[0]
        except Exception as e:
            logger.error(f"Failed to get unsynced count: {e}")
            return 0

    def delete_room_message(self, room_hash: str, message_id: int) -> bool:
        """Delete a specific message by ID."""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    DELETE FROM room_messages
                    WHERE room_hash = ? AND id = ?
                """,
                    (room_hash, message_id),
                )
                return cursor.rowcount > 0
        except Exception as e:
            logger.error(f"Failed to delete message: {e}")
            return False

    def clear_room_messages(self, room_hash: str) -> int:
        """Clear all messages from a room."""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    DELETE FROM room_messages WHERE room_hash = ?
                """,
                    (room_hash,),
                )
                return cursor.rowcount
        except Exception as e:
            logger.error(f"Failed to clear room messages: {e}")
            return 0

    def cleanup_old_messages(self, room_hash: str, keep_count: int = 32) -> int:
        """Keep only the most recent N messages per room."""
        try:
            with self._connect() as conn:
                # First check if cleanup is needed
                cursor = conn.execute(
                    """
                    SELECT COUNT(*) FROM room_messages WHERE room_hash = ?
                """,
                    (room_hash,),
                )
                total_count = cursor.fetchone()[0]

                if total_count <= keep_count:
                    return 0  # No cleanup needed

                # Delete old messages
                cursor = conn.execute(
                    """
                    DELETE FROM room_messages
                    WHERE room_hash = ?
                    AND id NOT IN (
                        SELECT id FROM room_messages
                        WHERE room_hash = ?
                        ORDER BY post_timestamp DESC
                        LIMIT ?
                    )
                """,
                    (room_hash, room_hash, keep_count),
                )
                return cursor.rowcount
        except Exception as e:
            logger.error(f"Failed to cleanup old messages: {e}")
            return 0

    def lookup_node_names(self, pubkeys: List[str]) -> Dict[str, Dict[str, Optional[str]]]:
        """Names for full public keys, from adverts heard or companions' contacts.

        Returns ``{pubkey_hex: {"name": ..., "contact_type": ...}}`` for the
        keys found. An advert the repeater heard wins; a companion's contact
        (the name another node gave it) is the fallback, for a node never
        heard directly. Never raises: names are decoration.
        """
        keys = sorted({str(k).lower() for k in pubkeys if k})
        if not keys:
            return {}
        found: Dict[str, Dict[str, Optional[str]]] = {}
        try:
            with self._connect() as conn:
                query = (
                    "SELECT pubkey, node_name, contact_type FROM adverts "
                    "WHERE node_name IS NOT NULL AND node_name != ''"
                )
                query += f" AND pubkey IN ({','.join('?' * len(keys))})"
                for pubkey, name, contact_type in conn.execute(query, keys):
                    found[pubkey.lower()] = {"name": name, "contact_type": contact_type}
                missing = [k for k in keys if k not in found]
                if missing:
                    query = "SELECT lower(hex(pubkey)), name FROM durable.companion_contacts WHERE name != ''"
                    query += f" AND lower(hex(pubkey)) IN ({','.join('?' * len(missing))})"
                    query += " ORDER BY lastmod DESC"
                    for pubkey, name in conn.execute(query, missing):
                        found.setdefault(pubkey, {"name": name, "contact_type": None})
        except Exception as e:
            logger.debug(f"Could not look up node names: {e}")
        return found

    # ACL persistence methods
    #
    # Unlike the other helpers here, these raise on a database error: a caller
    # that reports "OK" for a grant that was never stored, or treats a failed
    # read as "no entries", would misstate who can log in.
    def load_acl_entries(
        self,
        identity_pubkey: str,
        identity_label: Optional[str] = None,
        adopt_label: Optional[str] = None,
    ) -> List[Dict]:
        """Return the stored ACL entries for one local identity.

        With ``identity_label``, only rows under that label are returned: rows
        at this key under another label belong to another identity (left by
        a cleanup that failed) and must not grant it access. They are
        reported in the log and left alone.

        With ``adopt_label``, rows stored under that label for a different
        public key are taken over when this key has none: the identity was
        given a new key and its admins keep access, as with firmware's ACL
        after a new private key. Only an identity that is unique by label
        should adopt; the repeater does, room servers have their rows moved
        explicitly (``acl.move_identity_acl``) when their key changes.
        """
        identity_pubkey = identity_pubkey.lower()
        label = identity_label or adopt_label

        def select(conn):
            query = (
                "SELECT client_pubkey, permissions, last_login FROM durable.acl_entries "
                "WHERE identity_pubkey = ?"
            )
            args = [identity_pubkey]
            if label:
                query += " AND identity_label = ?"
                args.append(label)
            return conn.execute(query, args).fetchall()

        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            if label:
                foreign = conn.execute(
                    "SELECT identity_label, COUNT(*) AS n FROM durable.acl_entries "
                    "WHERE identity_pubkey = ? AND identity_label != ? GROUP BY identity_label",
                    (identity_pubkey, label),
                ).fetchall()
                for row in foreign:
                    logger.warning(
                        f"ACL for '{label}': ignoring {row['n']} stored entr"
                        f"{'y' if row['n'] == 1 else 'ies'} at this key that belong to "
                        f"'{row['identity_label']}'"
                    )
            rows = select(conn)
            if rows or not adopt_label:
                return [dict(row) for row in rows]

            # This key owns no rows under this label, so moving the label's
            # rows onto it cannot hit the primary key.
            moved = conn.execute(
                "UPDATE durable.acl_entries SET identity_pubkey = ? WHERE identity_label = ? "
                "AND client_pubkey NOT IN (SELECT client_pubkey FROM durable.acl_entries "
                "WHERE identity_pubkey = ?)",
                (identity_pubkey, adopt_label, identity_pubkey),
            ).rowcount
            if moved:
                logger.info(
                    f"ACL for '{adopt_label}': adopted {moved} entr{'y' if moved == 1 else 'ies'} "
                    f"stored under a previous key"
                )
            return [dict(row) for row in select(conn)]

    def upsert_acl_entry(
        self,
        identity_pubkey: str,
        identity_label: str,
        client_pubkey: str,
        permissions: int,
        last_login: Optional[float] = None,
    ) -> None:
        """Store an entry. ``last_login`` None keeps the stored time.

        A row under another label is another identity's leftover, taken over
        here: its login time is not this entry's, so it is replaced, not kept.
        """
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO durable.acl_entries (identity_pubkey, identity_label, client_pubkey,
                                         permissions, updated_at, last_login)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(identity_pubkey, client_pubkey) DO UPDATE SET
                    last_login = CASE
                        WHEN acl_entries.identity_label = excluded.identity_label
                        THEN COALESCE(excluded.last_login, acl_entries.last_login)
                        ELSE excluded.last_login
                    END,
                    identity_label = excluded.identity_label,
                    permissions = excluded.permissions,
                    updated_at = excluded.updated_at
                """,
                (
                    identity_pubkey.lower(),
                    identity_label,
                    client_pubkey.lower(),
                    int(permissions),
                    time.time(),
                    None if last_login is None else float(last_login),
                ),
            )

    def touch_acl_login(self, identity_pubkey: str, client_pubkey: str, last_login: float) -> None:
        """Record a stored entry's last successful login. A missing entry is left missing."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE durable.acl_entries SET last_login = ? WHERE identity_pubkey = ? AND client_pubkey = ?",
                (float(last_login), identity_pubkey.lower(), client_pubkey.lower()),
            )

    def delete_acl_entry(self, identity_pubkey: str, client_pubkey: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "DELETE FROM durable.acl_entries WHERE identity_pubkey = ? AND client_pubkey = ?",
                (identity_pubkey.lower(), client_pubkey.lower()),
            )

    def copy_acl_identity(
        self,
        old_identity_pubkey: str,
        new_identity_pubkey: str,
        old_label: str,
        new_label: str,
    ) -> int:
        """Copy an identity's entries to a new public key and label, in one transaction.

        Only rows under ``old_label`` are copied: others at the old key belong
        to another identity. The first half of a key change: the old rows stay
        until the new key is committed, so a failure at any step leaves the
        committed key with its entries. Raises ValueError when the new key
        already has entries of another identity: merging would hand its grants
        over. Entries there under ``new_label`` are a copy left by an earlier
        attempt whose cleanup failed; they are replaced, so the change can be
        retried.
        """
        old_key = old_identity_pubkey.lower()
        new_key = new_identity_pubkey.lower()
        with self._connect() as conn:
            foreign = conn.execute(
                "SELECT 1 FROM durable.acl_entries WHERE identity_pubkey = ? AND identity_label != ? "
                "LIMIT 1",
                (new_key, new_label),
            ).fetchone()
            if foreign:
                raise ValueError(f"key {new_key[:8]}... already has another identity's ACL entries")
            conn.execute("DELETE FROM durable.acl_entries WHERE identity_pubkey = ?", (new_key,))
            return conn.execute(
                """
                INSERT INTO durable.acl_entries (identity_pubkey, identity_label, client_pubkey,
                                         permissions, updated_at, last_login)
                SELECT ?, ?, client_pubkey, permissions, ?, last_login
                FROM durable.acl_entries WHERE identity_pubkey = ? AND identity_label = ?
                """,
                (new_key, new_label, time.time(), old_key, old_label),
            ).rowcount

    def relabel_acl_identity(self, identity_pubkey: str, old_label: str, new_label: str) -> None:
        """Record a renamed identity's new label on its own entries."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE durable.acl_entries SET identity_label = ? "
                "WHERE identity_pubkey = ? AND identity_label = ?",
                (new_label, identity_pubkey.lower(), old_label),
            )

    def delete_acl_label(self, identity_label: str, except_key: Optional[str] = None) -> int:
        """Drop every entry stored under ``identity_label``, at any key but ``except_key``.

        A room's entries are those under its label at its current key; any
        others under its label are left by a cleanup that failed, and a room
        later given that name and key would load them. Used on delete (no
        exception) and to sweep those leftovers (except the current key).
        """
        with self._connect() as conn:
            if except_key:
                return conn.execute(
                    "DELETE FROM durable.acl_entries WHERE identity_label = ? AND identity_pubkey != ?",
                    (identity_label, except_key.lower()),
                ).rowcount
            return conn.execute(
                "DELETE FROM durable.acl_entries WHERE identity_label = ?", (identity_label,)
            ).rowcount

    def delete_acl_identity(
        self, identity_pubkey: str, identity_label: Optional[str] = None
    ) -> int:
        """Drop an identity's ACL entries: only those under ``identity_label``, if given."""
        with self._connect() as conn:
            if identity_label:
                return conn.execute(
                    "DELETE FROM durable.acl_entries WHERE identity_pubkey = ? AND identity_label = ?",
                    (identity_pubkey.lower(), identity_label),
                ).rowcount
            return conn.execute(
                "DELETE FROM durable.acl_entries WHERE identity_pubkey = ?",
                (identity_pubkey.lower(),),
            ).rowcount

    # Companion persistence methods
    def companion_count_contacts(self, companion_hash: str) -> int:
        """Return the number of persisted contacts for a companion."""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    "SELECT COUNT(*) FROM durable.companion_contacts WHERE companion_hash = ?",
                    (companion_hash,),
                )
                row = cursor.fetchone()
                return int(row[0]) if row else 0
        except Exception as e:
            logger.error(f"Failed to count companion contacts: {e}")
            return 0

    def companion_load_contacts(self, companion_hash: str) -> Optional[List[Dict]]:
        """Load contacts for a companion from storage.

        Returns [] when the companion has no persisted contacts, or None when
        the load failed — callers must not treat a failed load as "no data".
        """
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT pubkey, name, adv_type, flags, out_path_len, out_path,
                           last_advert_timestamp, last_advert_packet,
                           lastmod, gps_lat, gps_lon, sync_since
                    FROM durable.companion_contacts WHERE companion_hash = ?
                """,
                    (companion_hash,),
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to load companion contacts for {companion_hash}: {e}")
            return None

    def companion_save_contacts(self, companion_hash: str, contacts: List[Dict]) -> bool:
        """Replace all contacts for a companion in storage using batch insert."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "DELETE FROM durable.companion_contacts WHERE companion_hash = ?",
                    (companion_hash,),
                )
                now = time.time()
                # Batch insert all contacts at once instead of loop-based inserts
                rows = [
                    (
                        companion_hash,
                        c.get("pubkey", b""),
                        c.get("name", ""),
                        c.get("adv_type", 0),
                        c.get("flags", 0),
                        c.get("out_path_len", -1),
                        c.get("out_path", b""),
                        c.get("last_advert_timestamp", 0),
                        c.get("last_advert_packet"),
                        c.get("lastmod", 0),
                        c.get("gps_lat", 0.0),
                        c.get("gps_lon", 0.0),
                        c.get("sync_since", 0),
                        now,
                    )
                    for c in contacts
                ]
                if rows:
                    conn.executemany(
                        """
                        INSERT INTO durable.companion_contacts
                        (companion_hash, pubkey, name, adv_type, flags, out_path_len, out_path,
                         last_advert_timestamp, last_advert_packet,
                         lastmod, gps_lat, gps_lon, sync_since, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                        rows,
                    )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to save companion contacts: {e}")
            return False

    def companion_upsert_contact(self, companion_hash: str, contact: dict) -> bool:
        """Insert or update a single contact for a companion in storage."""
        try:
            with self._connect() as conn:
                now = time.time()
                conn.execute(
                    """
                    INSERT INTO durable.companion_contacts
                    (companion_hash, pubkey, name, adv_type, flags, out_path_len, out_path,
                     last_advert_timestamp, last_advert_packet,
                     lastmod, gps_lat, gps_lon, sync_since, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(companion_hash, pubkey)
                    DO UPDATE SET
                        name=excluded.name, adv_type=excluded.adv_type,
                        flags=excluded.flags, out_path_len=excluded.out_path_len,
                        out_path=excluded.out_path,
                        last_advert_timestamp=excluded.last_advert_timestamp,
                        last_advert_packet=excluded.last_advert_packet,
                        lastmod=excluded.lastmod, gps_lat=excluded.gps_lat,
                        gps_lon=excluded.gps_lon, sync_since=excluded.sync_since,
                        updated_at=excluded.updated_at
                """,
                    (
                        companion_hash,
                        contact.get("pubkey", b""),
                        contact.get("name", ""),
                        contact.get("adv_type", 0),
                        contact.get("flags", 0),
                        contact.get("out_path_len", -1),
                        contact.get("out_path", b""),
                        contact.get("last_advert_timestamp", 0),
                        contact.get("last_advert_packet"),
                        contact.get("lastmod", 0),
                        contact.get("gps_lat", 0.0),
                        contact.get("gps_lon", 0.0),
                        contact.get("sync_since", 0),
                        now,
                    ),
                )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to upsert companion contact: {e}")
            return False

    def companion_delete_contact(self, companion_hash: str, pubkey: bytes) -> bool:
        """Delete a single contact for a companion from storage."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "DELETE FROM durable.companion_contacts WHERE companion_hash = ? AND pubkey = ?",
                    (companion_hash, pubkey),
                )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to delete companion contact: {e}")
            return False

    # ``adverts.contact_type`` stores the *display* name written via
    # handler_helpers.discovery.NODE_TYPE_NAMES ("Chat Node", "Repeater",
    # "Room Server", "Sensor"). The import API speaks MeshCore's names
    # ("companion", "repeater", "room_server", "sensor"). Normalising the stored
    # form once, here, keeps the SQL filter and the adv_type assignment from
    # drifting apart -- they were previously derived independently, so the
    # filter compared display names against API names and matched nothing.
    _ADVERT_TYPE_BY_STORED = {
        "chat_node": 1,
        "chat": 1,
        "client": 1,
        "companion": 1,
        "repeater": 2,
        "room_server": 3,
        "room": 3,
        "sensor": 4,
    }
    _ADVERT_TYPE_BY_API = {"companion": 1, "repeater": 2, "room_server": 3, "sensor": 4}

    @staticmethod
    def _normalise_advert_type(raw) -> str:
        """Fold a stored contact_type to its lookup key ("Chat Node" -> "chat_node")."""
        return (raw or "").lower().replace(" ", "_").strip()

    def companion_import_repeater_contacts(
        self,
        companion_hash: str,
        contact_types: Optional[List[str]] = None,
        hours: Optional[int] = None,
        limit: Optional[int] = None,
    ) -> int:
        """Import repeater adverts into a companion's contact store (one-time seed).

        Results are ordered by last_seen DESC so the most recent contacts are
        imported first. Optional hours filters to adverts seen within the last N hours;
        optional limit caps how many contacts are imported.
        """
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                query = (
                    "SELECT pubkey, node_name, contact_type, latitude, longitude, last_seen "
                    "FROM adverts WHERE pubkey IS NOT NULL"
                )
                params: list = []
                if contact_types:
                    wanted = {
                        self._ADVERT_TYPE_BY_API[t]
                        for t in contact_types
                        if t in self._ADVERT_TYPE_BY_API
                    }
                    stored = sorted(
                        key for key, adv in self._ADVERT_TYPE_BY_STORED.items() if adv in wanted
                    )
                    if not stored:
                        return 0
                    placeholders = ",".join("?" * len(stored))
                    query += (
                        f" AND LOWER(REPLACE(TRIM(contact_type), ' ', '_')) IN ({placeholders})"
                    )
                    params.extend(stored)
                if hours is not None:
                    cutoff = time.time() - (hours * 3600)
                    query += " AND last_seen >= ?"
                    params.append(cutoff)
                query += " ORDER BY last_seen DESC"
                if limit is not None:
                    query += " LIMIT ?"
                    params.append(limit)
                rows = conn.execute(query, params).fetchall()

            # Batch insert all contacts at once instead of loop-based upserts
            now = time.time()
            contact_rows = []
            for row in rows:
                adv_type = self._ADVERT_TYPE_BY_STORED.get(
                    self._normalise_advert_type(row["contact_type"]), 0
                )
                contact_rows.append(
                    (
                        companion_hash,
                        bytes.fromhex(row["pubkey"]),
                        row["node_name"] or "",
                        adv_type,
                        0,  # flags
                        -1,  # out_path_len
                        b"",  # out_path
                        int(row["last_seen"] or 0),  # last_advert_timestamp
                        int(row["last_seen"] or 0),  # lastmod
                        row["latitude"] or 0.0,  # gps_lat
                        row["longitude"] or 0.0,  # gps_lon
                        0,  # sync_since
                        now,  # updated_at
                    )
                )

            if contact_rows:
                with self._connect() as conn:
                    conn.executemany(
                        """
                        INSERT INTO durable.companion_contacts
                        (companion_hash, pubkey, name, adv_type, flags, out_path_len, out_path,
                         last_advert_timestamp, lastmod, gps_lat, gps_lon, sync_since, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(companion_hash, pubkey)
                        DO UPDATE SET
                            name=excluded.name, adv_type=excluded.adv_type,
                            flags=excluded.flags, out_path_len=excluded.out_path_len,
                            out_path=excluded.out_path,
                            last_advert_timestamp=excluded.last_advert_timestamp,
                            lastmod=excluded.lastmod, gps_lat=excluded.gps_lat,
                            gps_lon=excluded.gps_lon, sync_since=excluded.sync_since,
                            updated_at=excluded.updated_at
                    """,
                        contact_rows,
                    )
                    conn.commit()
            return len(contact_rows)
        except Exception as e:
            logger.error(f"Failed to import repeater contacts: {e}")
            return 0

    def companion_load_prefs(self, companion_hash: str) -> Optional[Dict]:
        """Load persisted prefs for a companion. Returns parsed JSON dict or None if no row."""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    "SELECT prefs_json FROM durable.companion_prefs WHERE companion_hash = ?",
                    (companion_hash,),
                )
                row = cursor.fetchone()
                if row is None:
                    return None
                return json.loads(row[0])
        except Exception as e:
            logger.error(f"Failed to load companion prefs: {e}")
            return None

    def companion_save_prefs(self, companion_hash: str, prefs: Dict) -> bool:
        """Persist prefs for a companion as JSON. Upserts by companion_hash."""
        try:
            prefs_json = json.dumps(prefs)
            key = str(companion_hash) if companion_hash is not None else ""
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO durable.companion_prefs (companion_hash, prefs_json)
                    VALUES (?, ?)
                    ON CONFLICT(companion_hash) DO UPDATE SET prefs_json = excluded.prefs_json
                    """,
                    (key, prefs_json),
                )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to save companion prefs: {e}")
            return False

    def companion_count_channels(self, companion_hash: str) -> int:
        """Return the number of persisted channels for a companion."""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    "SELECT COUNT(*) FROM durable.companion_channels WHERE companion_hash = ?",
                    (companion_hash,),
                )
                row = cursor.fetchone()
                return int(row[0]) if row else 0
        except Exception as e:
            logger.error(f"Failed to count companion channels: {e}")
            return 0

    def companion_load_channels(self, companion_hash: str) -> Optional[List[Dict]]:
        """Load channels for a companion from storage.

        Returns [] when the companion has no persisted channels, or None when
        the load failed — callers must not treat a failed load as "no data".
        """
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT channel_idx, name, secret FROM durable.companion_channels
                    WHERE companion_hash = ? ORDER BY channel_idx
                """,
                    (companion_hash,),
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to load companion channels for {companion_hash}: {e}")
            return None

    def companion_save_channels(self, companion_hash: str, channels: List[Dict]) -> bool:
        """Replace all channels for a companion in storage using batch insert."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "DELETE FROM durable.companion_channels WHERE companion_hash = ?",
                    (companion_hash,),
                )
                now = time.time()
                # Batch insert all channels at once instead of loop-based inserts
                rows = [
                    (
                        companion_hash,
                        ch.get("channel_idx", 0),
                        ch.get("name", ""),
                        ch.get("secret", b""),
                        now,
                    )
                    for ch in channels
                ]
                if rows:
                    conn.executemany(
                        """
                        INSERT INTO durable.companion_channels
                        (companion_hash, channel_idx, name, secret, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                    """,
                        rows,
                    )
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to save companion channels: {e}")
            return False

    def companion_count_messages(self, companion_hash: str) -> int:
        """Return the number of persisted queued messages for a companion."""
        try:
            with self._connect() as conn:
                cursor = conn.execute(
                    "SELECT COUNT(*) FROM companion_messages WHERE companion_hash = ?",
                    (companion_hash,),
                )
                row = cursor.fetchone()
                return int(row[0]) if row else 0
        except Exception as e:
            logger.error(f"Failed to count companion messages: {e}")
            return 0

    def companion_load_messages(
        self, companion_hash: str, limit: int = 100
    ) -> Optional[List[Dict]]:
        """Load queued messages for a companion (oldest first for queue order).

        Returns [] when the companion has no persisted messages, or None when
        the load failed — callers must not treat a failed load as "no data".
        """
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT sender_key, txt_type, timestamp, text, is_channel, channel_idx,
                           path_len, sender_prefix, snr, rssi, channel_data_type,
                           channel_data_payload
                    FROM companion_messages WHERE companion_hash = ?
                    ORDER BY id ASC LIMIT ?
                """,
                    (companion_hash, limit),
                )
                rows = [dict(row) for row in cursor.fetchall()]
                for msg in rows:
                    msg["sender_prefix"] = bytes.fromhex(msg.get("sender_prefix") or "")
                    msg["snr"] = float(msg.get("snr") or 0.0)
                    msg["rssi"] = int(msg.get("rssi") or 0)
                    msg["channel_data_type"] = int(msg.get("channel_data_type") or 0)
                    msg["channel_data_payload"] = bytes(msg.get("channel_data_payload") or b"")
                return rows
        except Exception as e:
            logger.error(f"Failed to load companion messages for {companion_hash}: {e}")
            return None

    def companion_push_message(
        self, companion_hash: str, msg: Dict, max_messages: Optional[int] = None
    ) -> bool:
        """Append a message to the companion's queue.

        Deduplicates by (companion_hash, packet_hash) using INSERT OR IGNORE
        backed by the UNIQUE index added in migration 8.  This replaces the
        previous SELECT + INSERT round-trip (two statements, two SD-card reads)
        with a single atomic statement.

        When ``max_messages`` is set, capacity follows MeshCore's offline queue
        policy: evict the oldest channel message first and never displace a
        retained direct message. The insert and any eviction share one
        transaction.

        Returns True if the message is retained, False if it is a duplicate or
        the protected queue cannot make room for it.
        """
        try:
            if max_messages is not None and max_messages <= 0:
                return False
            packet_hash = msg.get("packet_hash") or None
            if isinstance(packet_hash, bytes):
                packet_hash = packet_hash.decode("utf-8", errors="replace") if packet_hash else None
            sender_key = msg.get("sender_key", b"")
            sender_prefix = msg.get("sender_prefix", b"")
            if not isinstance(sender_prefix, str):
                sender_prefix = bytes(sender_prefix or b"").hex()
            with self._connect() as conn:
                conn.execute("SAVEPOINT companion_message_push")
                cursor = conn.execute(
                    """
                    INSERT OR IGNORE INTO companion_messages
                    (companion_hash, sender_key, txt_type, timestamp, text,
                     is_channel, channel_idx, path_len, sender_prefix, snr, rssi,
                     channel_data_type, channel_data_payload, packet_hash, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        companion_hash,
                        sender_key,
                        msg.get("txt_type", 0),
                        msg.get("timestamp", 0),
                        msg.get("text", ""),
                        int(msg.get("is_channel", False)),
                        msg.get("channel_idx", 0),
                        msg.get("path_len", 0),
                        sender_prefix,
                        float(msg.get("snr") or 0.0),
                        int(msg.get("rssi") or 0),
                        int(msg.get("channel_data_type") or 0),
                        bytes(msg.get("channel_data_payload") or b""),
                        packet_hash,
                        time.time(),
                    ),
                )
                inserted = cursor.rowcount > 0
                if not inserted:
                    conn.execute("RELEASE SAVEPOINT companion_message_push")
                    conn.commit()
                    return False
                if max_messages is not None:
                    last_id = cursor.lastrowid
                    count = conn.execute(
                        "SELECT COUNT(*) FROM companion_messages WHERE companion_hash = ?",
                        (companion_hash,),
                    ).fetchone()[0]
                    excess = count - max_messages
                    if excess > 0:
                        # Eviction is ordered by id (an AUTOINCREMENT rowid, so
                        # insertion order) rather than created_at, keeping the
                        # policy immune to backwards clock steps. The incoming
                        # row is excluded so it is never evicted to make room
                        # for itself.
                        evictable = conn.execute(
                            """
                            SELECT COUNT(*) FROM companion_messages
                            WHERE companion_hash = ? AND is_channel = 1 AND id != ?
                            """,
                            (companion_hash, last_id),
                        ).fetchone()[0]
                        if evictable < excess:
                            # Not enough channel rows to make room without
                            # displacing a retained direct message. Undo the
                            # insert and every would-be eviction as one unit,
                            # keeping every prior row intact.
                            conn.execute("ROLLBACK TO SAVEPOINT companion_message_push")
                            conn.execute("RELEASE SAVEPOINT companion_message_push")
                            conn.commit()
                            return False
                        conn.execute(
                            """
                            DELETE FROM companion_messages
                            WHERE id IN (
                                SELECT id FROM companion_messages
                                WHERE companion_hash = ? AND is_channel = 1 AND id != ?
                                ORDER BY id ASC LIMIT ?
                            )
                            """,
                            (companion_hash, last_id, excess),
                        )
                conn.execute("RELEASE SAVEPOINT companion_message_push")
                conn.commit()
                return True
        except Exception as e:
            logger.error(f"Failed to push companion message: {e}")
            return False

    def companion_pop_message(self, companion_hash: str) -> Optional[Dict]:
        """Remove and return the oldest message from the companion's queue."""
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT id, sender_key, txt_type, timestamp, text, is_channel, channel_idx,
                           path_len, sender_prefix, snr, rssi, channel_data_type,
                           channel_data_payload
                    FROM companion_messages WHERE companion_hash = ?
                    ORDER BY id ASC LIMIT 1
                """,
                    (companion_hash,),
                )
                row = cursor.fetchone()
                if not row:
                    return None
                msg = dict(row)
                msg["sender_prefix"] = bytes.fromhex(msg.get("sender_prefix") or "")
                msg["snr"] = float(msg.get("snr") or 0.0)
                msg["rssi"] = int(msg.get("rssi") or 0)
                msg["channel_data_type"] = int(msg.get("channel_data_type") or 0)
                msg["channel_data_payload"] = bytes(msg.get("channel_data_payload") or b"")
                conn.execute("DELETE FROM companion_messages WHERE id = ?", (msg["id"],))
                conn.commit()
                return {k: v for k, v in msg.items() if k != "id"}
        except Exception as e:
            logger.error(f"Failed to pop companion message: {e}")
            return None

    def companion_record_history(
        self, public_key: bytes, msg: Dict, generation: Optional[int] = None
    ) -> None:
        """Append a message to the companion's history, which syncing never removes.

        ``generation`` is ``history_generation`` as it was when the row was queued:
        a row queued before a purge that has committed since is not written. A
        reading the row lacks (``snr``, ``rssi``) is NULL, not 0.
        """
        try:
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO companion_message_history
                    (companion_public_key, sender_key, recipient_key, txt_type, timestamp,
                     text, is_channel, channel_idx, path_len, sender_prefix, snr, rssi,
                     channel_data_type, channel_data_payload, packet_hash, expected_ack,
                     created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        public_key,
                        msg.get("sender_key", b""),
                        msg.get("recipient_key", b""),
                        msg.get("txt_type", 0),
                        msg.get("timestamp", 0),
                        msg.get("text", ""),
                        int(msg.get("is_channel", False)),
                        msg.get("channel_idx", 0),
                        msg.get("path_len", 0),
                        msg.get("sender_prefix", b"").hex(),
                        msg.get("snr"),
                        msg.get("rssi"),
                        int(msg.get("channel_data_type") or 0),
                        bytes(msg.get("channel_data_payload") or b""),
                        msg.get("packet_hash") or None,
                        msg.get("expected_ack"),
                        time.time(),
                    ),
                )
                # The INSERT holds the write lock, and a purge bumps the generation
                # inside its own transaction, so a purge that committed after this
                # row was queued has already bumped it.
                if generation is not None and generation != self.history_generation:
                    conn.rollback()
                    return
                conn.commit()
        except Exception as e:
            logger.error(f"Failed to record companion message history: {e}")

    def companion_load_history(
        self, public_key: bytes, since_id: int, limit: int
    ) -> Optional[List[Dict]]:
        """Load history after ``since_id``, oldest first (``id`` ascending).

        Returns [] when there is none, or None when the read failed — callers
        must not treat a failed read as "no messages".
        """
        try:
            with self._connect() as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.execute(
                    """
                    SELECT id, sender_key, recipient_key, txt_type, timestamp, text, is_channel,
                           channel_idx, path_len, sender_prefix, snr, rssi, channel_data_type,
                           channel_data_payload, packet_hash, expected_ack, created_at
                    FROM companion_message_history
                    WHERE companion_public_key = ? AND id > ?
                    ORDER BY id ASC LIMIT ?
                    """,
                    (public_key, since_id, limit),
                )
                return [dict(row) for row in cursor.fetchall()]
        except Exception as e:
            logger.error(f"Failed to load companion message history: {e}")
            return None
