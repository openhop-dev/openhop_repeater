"""Bounded, read-only replay of one draft rule against stored packet records."""

import json
import math
import threading
import time

from openhop_core.protocol.packet import Packet

from repeater.policy_engine import PolicyEngine, SUPPORTED_ACTIONS, validate_policy_regexes

MAX_PREVIEW_ROWS = 20_000
MAX_PREVIEW_SAMPLES = 5
PREVIEW_SECONDS = 3
_PREVIEW_LOCK = threading.Lock()
_FIELDS = {
    "payload_type",
    "route_type",
    "payload_length",
    "payload_hex",
    "path_hash_size",
    "hop_count",
    "path_hashes",
    "rssi",
    "snr",
    "transport_code_0",
    "transport_code_1",
    "channel_hash",
    "channel_decryptable",
    "channel_message_body",
    "channel_sender",
}


class _PreviewEngine(PolicyEngine):
    """Capture successful checks during replay, without running a condition twice."""

    def __init__(self, draft, objects, conditions):
        super().__init__({"enabled": True, "rules": [draft], "objects": objects or {}})
        self.condition_indices = {id(c): i for i, c in enumerate(conditions)}
        self.explanations = []
        self.capture = True

    def _condition_matches(self, condition, packet, context):
        matched = super()._condition_matches(condition, packet, context)
        if matched and self.capture:
            actual = self._get_field_value(condition["field"], packet, context)
            truncated = isinstance(actual, str) and len(actual) > 512
            self.explanations.append(
                {
                    "index": self.condition_indices[id(condition)],
                    "actual": actual[:512] if truncated else actual,
                    "truncated": truncated,
                }
            )
        return matched


def _packet_context(row, fields):
    packet = Packet()
    raw = row["raw_packet"]
    if not isinstance(raw, str) or not packet.read_from(bytes.fromhex(raw)):
        raise ValueError("Stored packet unavailable")
    original = row["original_path"]
    if original is not None:
        path = json.loads(original)
        if (
            not isinstance(path, list)
            or len(path) > 63
            or any(not isinstance(h, str) or len(h) not in (2, 4, 6) for h in path)
        ):
            raise ValueError("Stored original path unavailable")
        for hop in path:
            bytes.fromhex(hop)
    elif row["forwarded_path"] is not None:
        # A zero-hop flood gains one hash when forwarded. Other NULL originals are ambiguous.
        forwarded = json.loads(row["forwarded_path"])
        if row["route"] not in (0, 1) or not isinstance(forwarded, list) or len(forwarded) != 1:
            raise ValueError("Stored original path unavailable")
        path = []
    else:
        path = packet.get_path_hashes_hex()
    path_size = len(path[0]) // 2 if path else packet.get_path_hash_size()
    if path and any(len(h) != path_size * 2 for h in path):
        raise ValueError("Inconsistent stored path hashes")
    if not path and row["forwarded_path"] is not None and "path_hash_size" in fields:
        raise ValueError("Original empty-path encoding was not retained")
    context = {
        "payload_type": row["type"],
        "route_type": row["route"],
        "payload_length": len(packet.payload or b""),
        "path_hash_size": path_size,
        "path_hashes": path,
        "hop_count": len(path),
        "rssi": row["rssi"],
        "snr": row["snr"],
    }
    if any(field in fields and context[field] is None for field in ("rssi", "snr")):
        raise ValueError("Stored signal measurement unavailable")
    return packet, context


def preview_rule(history, rule, *, hours, objects=None):
    if type(hours) not in (int, float) or not math.isfinite(hours) or not 0.25 <= hours <= 168:
        raise ValueError("Look-back period must be between 0.25 and 168 hours")
    if not isinstance(rule, dict) or not isinstance(rule.get("if"), dict):
        raise ValueError("A rule with conditions is required")
    block = rule["if"]
    conditions = [block] if "field" in block else block.get("all", block.get("any"))
    if not isinstance(conditions, list) or not 1 <= len(conditions) <= 32:
        raise ValueError("Preview requires between 1 and 32 conditions")
    if any(not isinstance(c, dict) or not isinstance(c.get("field"), str) for c in conditions):
        raise ValueError("Invalid rule conditions")
    fields = {c["field"] for c in conditions}
    unsupported = fields - _FIELDS
    if unsupported:
        raise ValueError(
            "Fields not recorded for historical preview: " + ", ".join(sorted(unsupported))
        )
    then = rule.get("then", {})
    action = then.get("action", "allow") if isinstance(then, dict) else then
    if not isinstance(action, str) or action not in SUPPORTED_ACTIONS:
        raise ValueError("Invalid rule action")
    if not _PREVIEW_LOCK.acquire(blocking=False):
        raise ValueError("A policy preview is already running; try again shortly")
    try:
        draft = {**rule, "enabled": True}
        validate_policy_regexes([draft])
        engine = _PreviewEngine(draft, objects, conditions)
        end = time.time()
        start = end - hours * 3600
        deadline = time.monotonic() + PREVIEW_SECONDS
        result = {
            "start_time": start,
            "end_time": end,
            "total": 0,
            "scanned": 0,
            "checked": 0,
            "matched": 0,
            "skipped": 0,
            "limited": False,
            "limit_reason": None,
            "samples": [],
        }
        with history.monitoring_read_connection(
            cancel_event=threading.Event(), deadline=deadline + 1
        ) as conn:
            conn.execute("BEGIN")
            result["total"] = conn.execute(
                "SELECT COUNT(*) FROM packets WHERE timestamp >= ? AND timestamp < ?",
                (start, end),
            ).fetchone()[0]
            rows = conn.execute(
                "SELECT id,timestamp,packet_hash,type,route,rssi,snr,substr(original_path,1,2048) AS original_path,"
                "substr(forwarded_path,1,2048) AS forwarded_path,"
                "CASE WHEN length(raw_packet)<=2048 THEN raw_packet END AS raw_packet "
                "FROM packets WHERE timestamp >= ? AND timestamp < ? "
                "ORDER BY timestamp DESC,id DESC LIMIT ?",
                (start, end, MAX_PREVIEW_ROWS),
            )
            for row in rows:
                if time.monotonic() >= deadline:
                    result.update(limited=True, limit_reason="time_limit")
                    break
                result["scanned"] += 1
                try:
                    packet, context = _packet_context(row, fields)
                except (ValueError, TypeError, IndexError):
                    result["skipped"] += 1
                    continue
                engine.capture = len(result["samples"]) < MAX_PREVIEW_SAMPLES
                engine.explanations = []
                decision = engine.evaluate(packet, context)
                # A timed-out match is unknown, not a proven non-match. Stop this isolated replay.
                if engine._regex_timeout_warnings:
                    result["skipped"] += 1
                    result.update(limited=True, limit_reason="regex_timeout")
                    break
                result["checked"] += 1
                result["matched"] += int(decision.matched)
                if decision.matched and engine.capture:
                    result["samples"].append(
                        {
                            "id": row["id"],
                            "timestamp": row["timestamp"],
                            "packet_hash": row["packet_hash"],
                            "type": row["type"],
                            "route": row["route"],
                            "rssi": row["rssi"],
                            "snr": row["snr"],
                            "path": context["path_hashes"],
                            "conditions": engine.explanations,
                        }
                    )
            if not result["limited"] and result["scanned"] < result["total"]:
                result.update(limited=True, limit_reason="row_limit")
        return result
    finally:
        _PREVIEW_LOCK.release()
