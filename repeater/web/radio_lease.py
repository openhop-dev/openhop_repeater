"""Radio lease: lend the repeater's LoRa chip to a plugin for a short time.

Plugins run out of process. A plugin that needs the chip in a mode the mesh
cannot share (GFSK firmware updates, sweeps, test transmissions) asks for a
lease; the repeater pauses the mesh, closes the SPI / GPIO / CH341 handles and
replies with the hardware block the plugin opens the chip with. Releasing the
lease, letting it expire, or stopping the holder plugin gives the radio back.

Like ``CADCalibrationEngine`` this lives in the web layer and drives the daemon
on its event loop; the hardware work itself is in ``repeater.radio_handover``.
The lease is in memory only: a repeater restart always comes back with its radio.
"""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable

from repeater.radio_handover import RadioHandoverError, hardware_block, leasable, radio_type_of

logger = logging.getLogger("RadioLease")

MIN_TTL_S = 30
MAX_TTL_S = 300
DEFAULT_TTL_S = 120
# Upper bound on how long acquire/release wait for the daemon's event loop.
OPERATION_TIMEOUT_S = 60.0
WATCHDOG_INTERVAL_S = 1.0
HOLDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")

STATE_IDLE = "idle"
STATE_LEASED = "leased"
STATE_RESTORING = "restoring"

# A busy check returns a reason string while something else uses the radio.
BusyCheck = Callable[[], str | None]


class RadioLeaseError(Exception):
    """A lease request was refused. ``status`` is the HTTP status to answer with."""

    def __init__(self, message: str, status: int = 409, code: str = "radio_lease_refused"):
        super().__init__(message)
        self.status = status
        self.code = code


def clamp_ttl(value) -> int:
    try:
        ttl = int(value)
    except (TypeError, ValueError):
        ttl = DEFAULT_TTL_S
    return max(MIN_TTL_S, min(MAX_TTL_S, ttl))


class RadioLeaseEngine:
    def __init__(
        self,
        daemon_instance=None,
        event_loop=None,
        busy_checks: Iterable[BusyCheck] = (),
        clock: Callable[[], float] = time.time,
        watchdog_interval: float = WATCHDOG_INTERVAL_S,
    ):
        self.daemon_instance = daemon_instance
        self.event_loop = event_loop
        self.busy_checks = list(busy_checks)
        self._clock = clock
        self._watchdog_interval = watchdog_interval
        # _lock guards the fields below; _op_lock serializes the slow hand-overs.
        self._lock = threading.Lock()
        self._op_lock = threading.Lock()
        self.state = STATE_IDLE
        self.lease_id: str | None = None
        self.holder: str | None = None
        self.expires_at: float | None = None
        self.acquired_at: float | None = None
        self._watchdog: threading.Thread | None = None
        self._watchdog_stop = threading.Event()

    # ------------------------------------------------------------------ #
    # Queries
    # ------------------------------------------------------------------ #

    def _config(self) -> dict:
        return getattr(self.daemon_instance, "config", None) or {}

    def unsupported_reason(self) -> str | None:
        if self.daemon_instance is None or self.event_loop is None:
            return "the repeater daemon is not available"
        if not hasattr(self.daemon_instance, "suspend_radio"):
            return "this repeater cannot hand its radio over"
        ok, reason = leasable(self._config())
        return None if ok else reason

    @property
    def active(self) -> bool:
        """True while the radio is being lent, is lent out, or is being given back."""
        return self.state != STATE_IDLE or self._op_lock.locked()

    def status(self) -> dict:
        reason = self.unsupported_reason()
        with self._lock:
            data = {
                "supported": reason is None,
                "state": self.state,
                "holder": self.holder,
                "expires_at": self.expires_at,
                "radio_type": radio_type_of(self._config()),
                "ttl_range_s": [MIN_TTL_S, MAX_TTL_S],
            }
        if reason:
            data["reason"] = reason
        return data

    # ------------------------------------------------------------------ #
    # Lease operations
    # ------------------------------------------------------------------ #

    def acquire(self, holder, ttl_s=DEFAULT_TTL_S, confirm_mesh_suspend=False) -> dict:
        if confirm_mesh_suspend is not True:
            raise RadioLeaseError(
                "confirm_mesh_suspend must be true: the mesh is paused while the radio is lent",
                status=400,
                code="confirmation_required",
            )
        holder = str(holder or "").strip()
        if not HOLDER_RE.match(holder):
            raise RadioLeaseError(
                "holder must be the plugin id (letters, digits, . _ : -; at most 64 characters)",
                status=400,
                code="invalid_holder",
            )
        reason = self.unsupported_reason()
        if reason:
            raise RadioLeaseError(reason, status=409, code="unsupported_radio")
        ttl = clamp_ttl(ttl_s)

        if not self._op_lock.acquire(blocking=False):
            raise RadioLeaseError("the radio is being handed over", code="lease_busy")
        try:
            with self._lock:
                if self.state != STATE_IDLE:
                    raise RadioLeaseError(
                        f"the radio is already lent to {self.holder}", code="lease_held"
                    )
            for check in self.busy_checks:
                busy = check()
                if busy:
                    raise RadioLeaseError(f"the radio is busy: {busy}", code="radio_busy")

            try:
                self._run(self.daemon_instance.suspend_radio(holder=holder))
            except RadioHandoverError as exc:
                raise RadioLeaseError(f"could not suspend the radio: {exc}", code="suspend_failed")
            except Exception as exc:
                logger.exception("Suspending the radio failed; taking it back")
                try:
                    self._run(self.daemon_instance.resume_radio())
                except Exception:
                    logger.exception("Taking the radio back after a failed suspend failed")
                raise RadioLeaseError(
                    f"could not suspend the radio: {exc}", status=500, code="suspend_failed"
                ) from exc

            now = self._clock()
            with self._lock:
                self.state = STATE_LEASED
                self.lease_id = secrets.token_hex(16)
                self.holder = holder
                self.acquired_at = now
                self.expires_at = now + ttl
                lease = self._lease_view(ttl)
            self._publish()
            self._start_watchdog()
            logger.warning(
                "Radio lent to %s for %d s; mesh paused until it is released", holder, ttl
            )
            return lease
        finally:
            self._op_lock.release()

    def renew(self, lease_id, ttl_s=DEFAULT_TTL_S) -> dict:
        ttl = clamp_ttl(ttl_s)
        with self._lock:
            if self.state != STATE_LEASED or not lease_id or lease_id != self.lease_id:
                raise RadioLeaseError("no such lease", status=404, code="lease_not_found")
            self.expires_at = self._clock() + ttl
            lease = self._lease_view(ttl)
        self._publish()
        return lease

    def release(self, lease_id=None, reason: str = "released") -> dict:
        """Give the radio back. Idempotent: an unknown or expired lease is a success."""
        with self._lock:
            matches = self.state == STATE_LEASED and lease_id and lease_id == self.lease_id
        if not matches:
            return {"released": False, "state": self.state, "radio_status": self._radio_status()}
        return self._restore(reason, expected_lease_id=lease_id)

    def release_holder(self, holder: str, reason: str = "holder stopped") -> bool:
        """Release whatever lease ``holder`` has (the plugin manager stopped it)."""
        with self._lock:
            lease_id = (
                self.lease_id if self.state == STATE_LEASED and self.holder == holder else None
            )
        if not lease_id:
            return False
        self._restore(reason, expected_lease_id=lease_id)
        return True

    def shutdown(self) -> None:
        self._watchdog_stop.set()

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #

    def _restore(self, reason: str, expected_lease_id: str) -> dict:
        with self._op_lock:
            with self._lock:
                if self.state != STATE_LEASED or self.lease_id != expected_lease_id:
                    # Someone else (watchdog, plugin stop) got here first.
                    return {
                        "released": False,
                        "state": self.state,
                        "radio_status": self._radio_status(),
                    }
                holder = self.holder
                self.state = STATE_RESTORING
            self._publish()
            logger.warning("Taking the radio back from %s (%s)", holder, reason)
            radio_status = "degraded"
            try:
                radio_status = self._run(self.daemon_instance.resume_radio())
            except Exception:
                logger.exception("Taking the radio back failed")
                if self.daemon_instance is not None:
                    self.daemon_instance.radio_status = "degraded"
            finally:
                with self._lock:
                    self.state = STATE_IDLE
                    self.lease_id = None
                    self.holder = None
                    self.expires_at = None
                    self.acquired_at = None
                self._publish()
            return {"released": True, "state": STATE_IDLE, "radio_status": radio_status}

    def _lease_view(self, ttl: int) -> dict:
        config = self._config()
        return {
            "lease_id": self.lease_id,
            "holder": self.holder,
            "expires_at": self.expires_at,
            "ttl_s": ttl,
            "radio_type": radio_type_of(config),
            "hardware": hardware_block(config),
        }

    def _radio_status(self) -> str | None:
        return getattr(self.daemon_instance, "radio_status", None)

    def _publish(self) -> None:
        """Mirror the lease onto the daemon for /api/stats."""
        if self.daemon_instance is None:
            return
        with self._lock:
            if self.state == STATE_IDLE:
                info = None
            else:
                info = {
                    "state": self.state,
                    "holder": self.holder,
                    "expires_at": self.expires_at,
                    "acquired_at": self.acquired_at,
                }
        self.daemon_instance.radio_lease = info

    def _run(self, coro):
        future = asyncio.run_coroutine_threadsafe(coro, self.event_loop)
        return future.result(timeout=OPERATION_TIMEOUT_S)

    def _start_watchdog(self) -> None:
        if self._watchdog is not None and self._watchdog.is_alive():
            return
        self._watchdog_stop.clear()
        self._watchdog = threading.Thread(
            target=self._watchdog_loop, name="radio-lease-watchdog", daemon=True
        )
        self._watchdog.start()

    def _watchdog_loop(self) -> None:
        # Runs until shutdown(): cheap, and never races a new lease against an
        # old watchdog that is about to exit.
        while not self._watchdog_stop.wait(self._watchdog_interval):
            self.check_expiry()

    def check_expiry(self) -> bool | None:
        """Release an expired lease. True if one was released, None when idle."""
        with self._lock:
            if self.state == STATE_IDLE:
                return None
            expired = (
                self.state == STATE_LEASED
                and self.expires_at is not None
                and self._clock() >= self.expires_at
            )
            lease_id = self.lease_id
            holder = self.holder
        if not expired or lease_id is None:
            return False
        logger.warning("Radio lease of %s expired without being renewed", holder)
        try:
            self._restore("lease expired", expected_lease_id=lease_id)
        except Exception:
            logger.exception("Releasing the expired radio lease failed")
        return True
