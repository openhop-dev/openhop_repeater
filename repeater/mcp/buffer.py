"""SDK-free bounded activity admission and a single lifetime-owned SQLite writer.

Pending metadata is volatile. Only an exact writer receipt establishes durability;
callers never open, close, or borrow the writer's lifetime lock.
"""

from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass
import math
from pathlib import Path
import threading
import time
import uuid

from .activity import (
    ActivityStore,
    OPERATION_KINDS,
    UNVERIFIED_ACTOR,
    _bounds,
    _record_fields,
    _replacement_targets,
    _result_fields,
)
from .store import StoreError


@dataclass
class _Slot:
    desired: dict
    dirty_since: float | None
    expected: dict | None = None
    version: int = 1
    terminal: bool = False
    uncertain: bool = False
    unavailable: bool = False


class ActivityBuffer:
    """At most 256 owned requests, one immutable batch and one retry timer."""

    def __init__(
        self,
        directory,
        *,
        flush_seconds=30.0,
        max_records=256,
        batch_size=64,
        clock=time.time,
        monotonic=time.monotonic,
        store_factory=ActivityStore,
    ):
        if (
            type(max_records) is not int
            or not 1 <= max_records <= 256
            or type(batch_size) is not int
            or not 1 <= batch_size <= 64
            or type(flush_seconds) not in (int, float)
            or not math.isfinite(flush_seconds)
            or flush_seconds <= 0
        ):
            raise StoreError("invalid_request")
        self.directory = Path(directory)
        self.clock, self.monotonic = clock, monotonic
        self.flush_seconds = float(flush_seconds)
        self.max_records, self.batch_size = max_records, batch_size
        self._factory = store_factory
        self._cv = threading.Condition(threading.RLock())
        self._slots = {}
        self._receipts = OrderedDict()
        self._forced = set()
        self._thread = None
        self._ready, self._closed = threading.Event(), threading.Event()
        self._admission = True
        self._stopping = False
        self._stop_at = None
        self._available = None
        self._failure = None
        self._generation = uuid.uuid4().hex
        self._publication = 0
        self._next, self._last = 1, 0
        self._spare_range = None
        self._reserve_needed = True

    def start(self):
        with self._cv:
            if self._thread is None and not self._stopping:
                self._thread = threading.Thread(
                    target=self._run, name="mcp-activity-writer", daemon=True
                )
                self._thread.start()

    def wait_ready(self, timeout=2):
        return self._ready.wait(timeout) and self._available is True

    def _now(self):
        now = self.clock()
        if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
            raise StoreError("invalid_request")
        return float(now)

    def _expire(self):
        cutoff = self._now() - ActivityStore.MAX_AGE_SECONDS
        for identifier, (created, _) in list(self._receipts.items()):
            if created < cutoff:
                del self._receipts[identifier]
        while len(self._receipts) > ActivityStore.MAX_RECORDS:
            self._receipts.popitem(last=False)

    def begin(self, actor, tool, targets, summary):
        _record_fields(actor, tool, targets, summary)
        with self._cv:
            if self._next > self._last and self._spare_range is not None:
                self._next, self._last = self._spare_range
                self._spare_range = None
            if (
                not self._admission
                or self._available is not True
                or len(self._slots) >= self.max_records
                or self._next > self._last
            ):
                if self._next > self._last:
                    self._reserve_needed = True
                    self._cv.notify_all()
                raise StoreError("temporarily_unavailable")
            identifier = self._next
            now = self._now()
            desired = dict(
                id=identifier,
                created_at=now,
                updated_at=now,
                actor_id=actor["grant_id"],
                actor_name=actor["grant_name"],
                tool=tool,
                targets=list(targets),
                summary=list(summary),
                status="unknown",
                saved=None,
                applied=None,
                scheduled=None,
                restart_required=False,
                error_code=None,
            )
            ActivityStore.snapshot_values(desired)
            self._next += 1
            if self._spare_range is None and self._last - self._next < 64:
                self._reserve_needed = True
            self._slots[identifier] = _Slot(desired, self.monotonic())
            self._publication += 1
            self._cv.notify_all()
            return identifier

    def _expired(self, slot):
        protected = not slot.terminal and OPERATION_KINDS[slot.desired["tool"]] == "control"
        return (
            not protected
            and slot.desired["created_at"] < self._now() - ActivityStore.MAX_AGE_SECONDS
        )

    def refine(self, identifier, actor, tool, targets, summary):
        _bounds(1, identifier)
        _record_fields(actor, tool, targets, summary)
        with self._cv:
            slot = self._slots.get(identifier)
            if (
                slot is None
                or slot.terminal
                or slot.unavailable
                or self._closed.is_set()
                or self._expired(slot)
            ):
                raise StoreError("temporarily_unavailable")
            desired = {
                **slot.desired,
                "actor_id": actor["grant_id"],
                "actor_name": actor["grant_name"],
                "tool": tool,
                "targets": list(targets),
                "summary": list(summary),
            }
            self._change(slot, desired)
            return True

    def _change(self, slot, desired):
        ActivityStore.snapshot_values(desired)
        if desired != slot.desired:
            slot.desired = desired
            slot.version += 1
            if slot.dirty_since is None:
                slot.dirty_since = self.monotonic()
            self._publication += 1
            self._cv.notify_all()

    @staticmethod
    def _result_key(result):
        return tuple(
            result[key]
            for key in ("status", "saved", "applied", "scheduled", "restart_required", "error_code")
        )

    def finish(self, identifier, result, *, targets=None):
        """Record the outcome; ``targets`` also replaces what the attempt named."""
        _bounds(1, identifier)
        _result_fields(result)
        _replacement_targets(targets)
        with self._cv:
            slot = self._slots.get(identifier)
            if self._closed.is_set():
                raise StoreError("temporarily_unavailable")
            if slot is None:
                self._expire()
                if identifier in self._receipts:
                    if self._receipts[identifier][1] != self._result_key(result):
                        raise StoreError("invalid_request")
                    return True
                raise StoreError("temporarily_unavailable")
            if slot.unavailable or self._expired(slot):
                raise StoreError("temporarily_unavailable")
            if slot.terminal and self._result_key(slot.desired) != self._result_key(result):
                raise StoreError("invalid_request")
            if not slot.terminal:
                desired = {
                    **slot.desired,
                    **{
                        key: result[key]
                        for key in (
                            "status",
                            "saved",
                            "applied",
                            "scheduled",
                            "restart_required",
                            "error_code",
                        )
                    },
                    "updated_at": max(slot.desired["created_at"], self._now()),
                }
                if targets is not None:
                    desired["targets"] = list(targets)
                self._change(slot, desired)
                slot.terminal = True
            durable = slot.dirty_since is None and not slot.uncertain
            if durable:
                self._receipts[identifier] = (
                    slot.desired["created_at"],
                    self._result_key(slot.desired),
                )
                del self._slots[identifier]
                self._expire()
                self._publication += 1
            return durable

    def abandon(self, identifier):
        """Release only a closed owner's lost capture; never invent an outcome.

        A clean snapshot is already durable (usually the unknown attempt), so it
        needs no admission slot. Dirty/uncertain snapshots remain writer-owned
        until reconciliation, but are no longer protected as live controls.
        """
        if identifier is None:
            return
        _bounds(1, identifier)
        with self._cv:
            slot = self._slots.get(identifier)
            if slot is None:
                return
            slot.terminal = True
            if slot.dirty_since is None and not slot.uncertain:
                del self._slots[identifier]
                self._forced.discard(identifier)
            self._publication += 1
            self._cv.notify_all()

    def state(self, identifier):
        with self._cv:
            self._expire()
            slot = self._slots.get(identifier)
            if slot is None:
                return "durable" if identifier in self._receipts else "unavailable"
            if slot.unavailable or self._expired(slot):
                return "unavailable"
            if slot.uncertain:
                return "uncertain"
            return "durable" if slot.dirty_since is None else "pending"

    def flush(self, identifier, *, cancel=None, deadline=None):
        if identifier is not None:
            _bounds(1, identifier)
        if deadline is None:
            deadline = self.monotonic() + 2
        with self._cv:
            targets = set(self._slots) if identifier is None else {identifier}
            self._forced.update(targets & self._slots.keys())
            self._cv.notify_all()
            while True:
                if (cancel is not None and cancel.is_set()) or self.monotonic() >= deadline:
                    return False
                states = [self.state(target) for target in targets]
                if all(state == "durable" for state in states):
                    return True
                if self._closed.is_set() or any(state == "unavailable" for state in states):
                    return False
                self._cv.wait(min(0.02, max(0, deadline - self.monotonic())))

    def page(self, limit=20, before_id=None):
        _bounds(limit, before_id)
        for _ in range(2):
            with self._cv:
                publication = self._publication
                overlay = {
                    identifier: (deepcopy(slot.desired), self.state(identifier))
                    for identifier, slot in self._slots.items()
                }
            # Never initialize/repair, acquire a writer lock, or flush on owner reads.
            disk = ActivityStore.existing_page(
                self.directory, limit=50, before_id=before_id, clock=self.clock
            )
            with self._cv:
                if publication != self._publication:
                    continue
            merged = {
                entry["id"]: {**entry, "recording_state": "durable"} for entry in disk["entries"]
            }
            cutoff = self._now() - ActivityStore.MAX_AGE_SECONDS
            for identifier, (entry, state) in overlay.items():
                if (
                    state != "unavailable"
                    and entry["created_at"] >= cutoff
                    and (before_id is None or identifier < before_id)
                ):
                    entry.update(
                        kind=OPERATION_KINDS[entry["tool"]],
                        actor_verified=entry["actor_id"] != UNVERIFIED_ACTOR["grant_id"],
                        recording_state=state,
                    )
                    merged[identifier] = entry
            entries = sorted(merged.values(), key=lambda entry: entry["id"], reverse=True)
            more = len(entries) > limit or disk["has_more"]
            entries = entries[:limit]
            return dict(
                entries=entries,
                has_more=more,
                next_before_id=entries[-1]["id"] if more and entries else None,
            )
        raise StoreError("temporarily_unavailable")

    def health(self):
        with self._cv:
            dirty = [
                slot.dirty_since for slot in self._slots.values() if slot.dirty_since is not None
            ]
            return dict(
                buffered=True,
                available=self._available,
                pending_requests=len(dirty),
                flush_interval_seconds=self.flush_seconds,
                oldest_pending_age_seconds=max(0.0, self.monotonic() - min(dirty))
                if dirty
                else 0.0,
                failure_code=self._failure,
                generation=self._generation,
            )

    def stop_admission(self):
        with self._cv:
            self._admission = False

    def shutdown(self, timeout=2):
        with self._cv:
            self._admission = False
            self._stopping = True
            if self._stop_at is None:
                self._stop_at = self.monotonic() + max(0, timeout)
            self._cv.notify_all()
            if self._thread is None:
                self._closed.set()
        return self.wait_closed(timeout)

    def wait_closed(self, timeout=None):
        thread = self._thread
        if thread is None:
            return self._closed.is_set()
        if thread is threading.current_thread():
            return False
        thread.join(timeout)
        return not thread.is_alive()

    def _run(self):
        store = None
        inflight = None
        retry_at, backoff = 0.0, 1.0
        try:
            while True:
                with self._cv:
                    now = self.monotonic()
                    dirty = [
                        (identifier, slot)
                        for identifier, slot in self._slots.items()
                        if slot.dirty_since is not None and not slot.unavailable
                    ]
                    if self._stopping and (
                        now >= self._stop_at
                        or (store is not None and not dirty and inflight is None)
                    ):
                        return
                    if now < retry_at:
                        wait = retry_at - now
                        if self._stopping:
                            wait = min(wait, max(0, self._stop_at - now))
                        self._cv.wait(wait)
                        continue
                    initialize = store is None
                    reserve = initialize or self._reserve_needed
                    if not reserve and inflight is None:
                        due = dirty and (
                            self._stopping
                            or len(dirty) >= self.batch_size
                            or bool(self._forced & {i for i, _ in dirty})
                            or now - min(slot.dirty_since for _, slot in dirty)
                            >= self.flush_seconds
                        )
                        if not due:
                            wait = (
                                max(
                                    0,
                                    self.flush_seconds
                                    - (now - min(slot.dirty_since for _, slot in dirty)),
                                )
                                if dirty
                                else None
                            )
                            self._cv.wait(wait)
                            continue
                        dirty.sort(
                            key=lambda item: (
                                item[0] not in self._forced,
                                item[1].dirty_since,
                                item[0],
                            )
                        )
                        inflight = tuple(
                            (
                                identifier,
                                slot.version,
                                deepcopy(slot.expected),
                                deepcopy(slot.desired),
                            )
                            for identifier, slot in dirty[: self.batch_size]
                        )
                    protected = tuple(
                        identifier
                        for identifier, slot in self._slots.items()
                        if not slot.terminal and OPERATION_KINDS[slot.desired["tool"]] == "control"
                    )
                try:
                    if initialize:
                        store = self._factory(self.directory, clock=self.clock)
                    if reserve:
                        first, last = store.reserve_ids()
                        with self._cv:
                            if self._next > self._last:
                                self._next, self._last = first, last
                            else:
                                self._spare_range = (first, last)
                            self._reserve_needed = False
                            self._available, self._failure = True, None
                            self._ready.set()
                            self._cv.notify_all()
                        backoff, retry_at = 1.0, 0.0
                        continue
                    confirmed = store.apply_batch(
                        [(old, desired) for _, _, old, desired in inflight], protected_ids=protected
                    )
                    with self._cv:
                        for identifier, version, _, desired in inflight:
                            slot = self._slots[identifier]
                            slot.uncertain = False
                            slot.expected = desired
                            if identifier not in confirmed:
                                slot.unavailable = True
                                self._forced.discard(identifier)
                            elif version == slot.version:
                                slot.dirty_since = None
                                self._forced.discard(identifier)
                                if slot.terminal:
                                    self._receipts[identifier] = (
                                        desired["created_at"],
                                        self._result_key(desired),
                                    )
                                    del self._slots[identifier]
                        retained = store.retained_ids
                        for identifier in list(self._receipts):
                            if identifier not in retained:
                                del self._receipts[identifier]
                        for identifier, slot in list(self._slots.items()):
                            if slot.expected is not None and identifier not in retained:
                                slot.unavailable = True
                                self._forced.discard(identifier)
                            if slot.unavailable:
                                # Retention is an intentional end of history, not
                                # an admission slot held forever by a retired ID.
                                del self._slots[identifier]
                        self._expire()
                        self._publication += 1
                        self._available, self._failure = True, None
                        self._cv.notify_all()
                    inflight = None
                    backoff, retry_at = 1.0, 0.0
                except Exception as exc:
                    with self._cv:
                        self._available = False
                        self._failure = (
                            "state_invalid"
                            if isinstance(exc, StoreError) and exc.code == "state_invalid"
                            else "temporarily_unavailable"
                        )
                        if inflight:
                            for identifier, _, _, _ in inflight:
                                self._slots[identifier].uncertain = True
                        self._publication += 1
                        retry_at = self.monotonic() + backoff
                        backoff = min(30.0, backoff * 2)
                        self._cv.notify_all()
        finally:
            if store is not None:
                store.close()
            with self._cv:
                self._available = False
                self._closed.set()
                self._cv.notify_all()
