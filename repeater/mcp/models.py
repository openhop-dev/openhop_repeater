"""SDK-independent monitoring envelopes and safe public failures."""

from __future__ import annotations

import json
import re
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone
from typing import Literal, TypedDict

from .workers import WorkerError


# Set/reset by the HTTP owner; inherited by SDK request tasks, never global
# mutable request state. Direct runtime callers retain their own bounded budget.
HTTP_RPC_DEADLINE: ContextVar[float | None] = ContextVar("mcp_http_rpc_deadline", default=None)


class RuntimeReadError(WorkerError):
    """Safe monitoring error; never holds raw storage, config or device diagnostics."""


class MonitoringSource(TypedDict):
    public_key: str | None
    name: str | None


class MonitoringEnvelope(TypedDict):
    source: MonitoringSource
    generated_at: str
    observed_at: str | None
    data_source: Literal["runtime-cache", "sqlite", "configuration", "runtime-cache+sqlite"]
    availability: Literal["available", "unavailable"]
    truncated: bool
    data: dict


def utc_string(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_rfc3339(value) -> datetime:
    """Reject datetime coercions, naive times, non-RFC3339 forms and leap seconds."""
    if (
        type(value) is not str
        or len(value) > 40
        or re.fullmatch(
            r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?"
            r"(?:[Zz]|[+-]\d{2}:\d{2})",
            value,
        )
        is None
    ):
        raise RuntimeReadError("invalid_arguments")
    try:
        if value[-1] not in "Zz" and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
            raise ValueError("invalid offset")
        # 3.10 accepts only 3/6 fractional digits; normalize permitted RFC3339
        # fractions to datetime's microsecond precision without dropping seconds.
        zone = "+00:00" if value[-1] in "Zz" else value[-6:]
        fraction = value[19:-1] if value[-1] in "Zz" else value[19:-6]
        fraction = "." + fraction[1:].ljust(6, "0")[:6] if fraction else ""
        parsed = datetime.fromisoformat(value[:19].replace("t", "T") + fraction + zone)
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise RuntimeReadError("invalid_arguments") from None


def packet_window(start_time, end_time, now: datetime, max_history_hours: int):
    """Resolve one half-open aware window using the caller's single captured now."""
    try:
        end = parse_rfc3339(end_time) if end_time is not None else now
        start = parse_rfc3339(start_time) if start_time is not None else end - timedelta(hours=1)
        if (
            start >= end
            or start > now
            or end > now
            or end - start > timedelta(hours=max_history_hours)
        ):
            raise RuntimeReadError("invalid_arguments")
        return start, end
    except (ValueError, OverflowError):
        raise RuntimeReadError("invalid_arguments") from None


def bound_envelope(envelope: dict, max_response_bytes: int) -> dict:
    """Reserve SDK text duplication/metadata headroom, shrinking detached lists only."""
    budget = max_response_bytes // 3 - 1
    data = envelope["data"]
    while True:
        if "readings" in data:
            # Trimming sensor rows can change both the latest time and its encoded length.
            times = []
            for reading in data["readings"]:
                try:
                    times.append(parse_rfc3339(reading.get("timestamp")))
                except RuntimeReadError:
                    pass
            envelope["observed_at"] = utc_string(max(times)) if times else None
        if len(json.dumps(envelope, allow_nan=False).encode("utf-8")) <= budget:
            return envelope
        envelope["truncated"] = True
        lists = [value for value in data.values() if isinstance(value, list) and value]
        if not lists:
            # Public display labels are optional; never trim identity keys or the
            # actual query window merely to meet the transport budget.
            public_name = envelope["source"].get("name")
            if isinstance(public_name, str) and public_name:
                envelope["source"]["name"] = public_name[: len(public_name) // 2]
                continue
            raise RuntimeReadError("response_too_large")
        largest = max(lists, key=lambda value: len(json.dumps(value)))
        del largest[len(largest) // 2 :]
