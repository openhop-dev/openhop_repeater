"""Radio lease: lend the repeater's LoRa chip to a plugin for a short time.

Plugins run out of process. A plugin that needs the chip in a mode the mesh
cannot share (GFSK firmware updates, sweeps, test transmissions) asks for a
lease. For USB/TCP modems the repeater proxies packets on the existing connection.
For native radios it pauses the mesh, closes the SPI / GPIO / CH341 handles and
replies with the hardware block the plugin opens the chip with. Releasing the
lease, letting it expire, or stopping the holder plugin gives the radio back.

Like ``CADCalibrationEngine`` this lives in the web layer and drives the daemon
on its event loop; the hardware work itself is in ``repeater.radio_handover``.
A private checkpoint fences the old borrower before startup opens the radio.
"""

from __future__ import annotations

import asyncio
import logging
import re
import secrets
import threading
import time
from collections.abc import Callable
from concurrent.futures import TimeoutError as FutureTimeoutError
from contextlib import contextmanager, nullcontext

from openhop_core.hardware.protocol_constants import ERR_CHANNEL_BUSY

from repeater.config import disconnected_modems
from repeater.radio_handover import (
    MODEM_RADIO_TYPES,
    ModemEnterRefused,
    RadioHandoverError,
    gfsk_presets,
    hardware_block,
    leasable,
    radio_type_of,
)
from repeater.radio_selection import fabric_targets, modem_tx_policy

logger = logging.getLogger("RadioLease")
_UNSET = object()

MIN_TTL_S = 30
MAX_TTL_S = 300
DEFAULT_TTL_S = 120
# Upper bound on how long acquire/release wait for the daemon's event loop.
OPERATION_TIMEOUT_S = 60.0
WATCHDOG_INTERVAL_S = 1.0
HOLDER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")

STATE_ACQUIRING = "acquiring"
STATE_RESTORE_FAILED = "restore_failed"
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
    except (TypeError, ValueError, OverflowError):
        ttl = DEFAULT_TTL_S
    return max(MIN_TTL_S, min(MAX_TTL_S, ttl))


class RadioLeaseEngine:
    """Own each handover until it settles, even if its HTTP caller times out."""

    def __init__(
        self,
        daemon_instance=None,
        event_loop=None,
        busy_checks=(),
        clock=time.time,
        watchdog_interval=WATCHDOG_INTERVAL_S,
        monotonic_clock=time.monotonic,
        stop_holder=None,
        validate_holder=None,
        store=None,
    ):
        self.daemon_instance = daemon_instance
        self.event_loop = event_loop
        self.busy_checks = list(busy_checks)
        self._clock, self._monotonic = clock, monotonic_clock
        self._stop_holder, self._validate_holder = stop_holder, validate_holder
        self._store = store
        self._stopping = False
        self._radio_restored = False
        self._gfsk_preset = 3
        self._target = None
        self._pause_all = False
        self._watchdog_interval = watchdog_interval
        self._lock = threading.RLock()
        self._op_lock = threading.Lock()
        self._rx_read = threading.Lock()
        self._tx_write = threading.Lock()
        self._op_local = threading.local()
        self.state = STATE_IDLE
        self.lease_id = self.holder = self.expires_at = self.acquired_at = None
        self._owner = self._deadline = None
        self._borrower_closed = False
        self._abandoned = False
        self._operation = None
        self._retry_at = 0.0
        self.last_error = None
        self._watchdog = None
        self._watchdog_stop = threading.Event()

    def recover_checkpoint(self):
        if self._store is None:
            return
        try:
            record = self._store.read()
        except (OSError, ValueError):
            self.state = STATE_RESTORE_FAILED
            self.last_error = "lease_checkpoint_error"
            self._retry_at = float("inf")
            self._publish()
            return
        if record:
            self.state = STATE_RESTORE_FAILED
            self.holder, self.lease_id = record["holder"], record["lease_id"]
            self._owner = tuple(record["owner"]) if record["owner"] is not None else None
            self.last_error = "restore_failed"
            self._publish()
            self._start_watchdog()

    def _config(self):
        return getattr(self.daemon_instance, "config", None) or {}

    def unsupported_reason(self):
        if self._stopping:
            return "the repeater is stopping"
        if self.daemon_instance is None or self.event_loop is None:
            return "the repeater daemon is not available"
        if not hasattr(self.daemon_instance, "suspend_radio"):
            return "this repeater cannot hand its radio over"
        if self.state == STATE_IDLE and getattr(self.daemon_instance, "radio_status", "ok") != "ok":
            return "the radio is not ready"
        targets = fabric_targets(self.daemon_instance)
        if targets is not None:
            if not targets:
                return "RF Fabric stack does not support per-radio reservations"
            if self.state == STATE_IDLE and not any(
                t.describe(self._config())["supported"] for t in targets.values()
            ):
                return "No supported radio is available in this fabric"
            return None
        if self.state == STATE_IDLE and radio_type_of(self._config()) in MODEM_RADIO_TYPES:
            radio = getattr(self.daemon_instance, "radio", None)
            if disconnected_modems(self._config(), radio):
                return "The modem is disconnected"
            if not callable(getattr(radio, "open_gfsk_rx", None)):
                return "Core does not support modem GFSK reception"
        ok, reason = leasable(self._config())
        return None if ok else reason

    @property
    def active(self):
        with self._lock:
            return self.state != STATE_IDLE or self._pending() or self._op_lock.locked()

    def _pending(self):
        return self._operation is not None and not self._operation.done()

    def status(self, owner=None):
        reason = self.unsupported_reason()
        with self._lock:
            data = {
                "supported": reason is None,
                "protocol_version": 2,
                "state": self.state,
                "holder": self.holder,
                "expires_at": self.expires_at,
                "radio_type": radio_type_of(self._config()),
                "ttl_range_s": [MIN_TTL_S, MAX_TTL_S],
                "error_code": self.last_error,
            }
            if owner is not None and owner == self._owner:
                data["lease_id"] = self.lease_id
            targets = fabric_targets(self.daemon_instance)
            if targets is not None:
                data["requires_radio_id"] = True
                data["radio_type"] = "fabric"
                data["radios"] = [t.describe(self._config()) for t in targets.values()]
                if self._target is not None:
                    data.update(self._selection_view())
            if reason is None and (targets is None or self._target is not None):
                data["hardware"] = hardware_block(
                    self._target.board if self._target else self._config(), self._gfsk_preset
                )
                if data["radio_type"] in MODEM_RADIO_TYPES:
                    data["gfsk_tx"] = self._duplex_active()
                    data["gfsk_tx_allowed"] = self._tx_allowed()
        if reason:
            data["reason"] = reason
        return data

    @contextmanager
    def radio_operation(self, error_code="radio_leased"):
        """Serialize radio commands with lease admission, without waiting on a borrower."""
        if getattr(self._op_local, "inside", False):
            yield
            return
        if not self._op_lock.acquire(blocking=False):
            raise RadioLeaseError("Radio operation in progress", code="lease_busy")
        try:
            with self._lock:
                if self.state != STATE_IDLE or self._pending():
                    raise RadioLeaseError(
                        f"The radio is leased to {self.holder or 'a plugin'} or recovering",
                        code=error_code,
                    )
            self._op_local.inside = True
            yield
        finally:
            self._op_local.inside = False
            self._op_lock.release()

    def track_radio_operation(self, future):
        # Called under radio_operation() before an HTTP timeout can release its gate.
        with self._lock:
            self._operation = future

    def _clear(self):
        if self._store is not None:
            try:
                self._store.clear()
            except OSError as exc:
                with self._lock:
                    self.state = STATE_RESTORE_FAILED
                    self.last_error = "lease_checkpoint_error"
                    self._retry_at = self._monotonic() + 5
                self._publish()
                raise RadioLeaseError(
                    "Radio return checkpoint could not be cleared", 503, "lease_checkpoint_error"
                ) from exc
        with self._lock:
            self.state = STATE_IDLE
            self.lease_id = self.holder = self.expires_at = self.acquired_at = None
            self._owner = self._deadline = None
            self._gfsk_preset = 3
            self._target = None
            self._pause_all = False
            self.last_error = None
            self._borrower_closed = False
        self._publish()

    def _start_operation(self, coro):
        future = asyncio.run_coroutine_threadsafe(coro, self.event_loop)
        with self._lock:
            self._operation = future
        return future

    def _wait(self, future):
        try:
            return future.result(timeout=OPERATION_TIMEOUT_S)
        except FutureTimeoutError as exc:
            # Cancelling a to_thread() future does not stop its hardware work.
            # Keep the operation tracked; its coroutine owns rollback/completion.
            with self._lock:
                if self.state == STATE_ACQUIRING:
                    self._abandoned = True
                elif self.state == STATE_LEASED:
                    self._deadline = self._monotonic()
            raise RadioLeaseError(
                "Radio handover is still settling; recheck lease status",
                status=504,
                code="operation_pending",
            ) from exc

    def _duplex_active(self):
        session = getattr(self.daemon_instance, "_modem_session", None)
        return self.state == STATE_LEASED and getattr(session, "duplex", False) is True

    def _selection_view(self):
        if self._target is None:
            return {}
        return {
            "radio_id": self._target.radio_id,
            "pause_all": self._pause_all,
            "radio_type": radio_type_of(self._target.board),
        }

    def _tx_allowed(self):
        return modem_tx_policy(
            self._config(), self._target.board if self._target else self._config()
        )

    def _select_target(self, radio_id, pause_all):
        if type(pause_all) is not bool:
            raise RadioLeaseError("pause_all must be a boolean", 400, "invalid_pause_all")
        if radio_id is not None and (not isinstance(radio_id, str) or not radio_id.strip()):
            raise RadioLeaseError("Expected a non-empty radio ID", 400, "invalid_radio_id")
        targets = fabric_targets(self.daemon_instance)
        if targets is None:
            if radio_id is not None:
                raise RadioLeaseError("No such configured radio", 404, "unknown_radio")
            return None
        if radio_id is None:
            raise RadioLeaseError("Choose a fabric radio by ID", 400, "radio_id_required")
        if radio_id not in targets:
            raise RadioLeaseError("No such configured radio", 404, "unknown_radio")
        target = targets[radio_id]
        if not target.describe(self._config())["supported"]:
            raise RadioLeaseError("Selected radio is unavailable", code="unsupported_radio")
        return target

    def acquire(
        self,
        holder,
        ttl_s=DEFAULT_TTL_S,
        confirm_mesh_suspend=False,
        owner=None,
        *,
        gfsk_tx=False,
        gfsk_preset=_UNSET,
        radio_id=None,
        pause_all=False,
    ):
        if type(gfsk_tx) is not bool:
            raise RadioLeaseError("gfsk_tx must be a boolean", 400, "invalid_gfsk_tx")
        if confirm_mesh_suspend is not True:
            raise RadioLeaseError("confirm_mesh_suspend must be true", 400, "confirmation_required")
        ttl = clamp_ttl(ttl_s)
        holder = str(holder or "").strip()
        if not HOLDER_RE.fullmatch(holder):
            raise RadioLeaseError("holder must be a plugin id", 400, "invalid_holder")
        reason = self.unsupported_reason()
        if reason:
            raise RadioLeaseError(reason, code="unsupported_radio")
        with self.radio_operation("lease_held"):
            target = self._select_target(radio_id, pause_all)
            board = target.board if target else self._config()
            driver = target.physical if target else getattr(self.daemon_instance, "radio", None)
            if radio_type_of(board) in MODEM_RADIO_TYPES and (
                holder != "gdfu.updater" or not owner or owner[0] != "api_token"
            ):
                raise RadioLeaseError(
                    "Modem lease requires a managed GDFU API token", 403, "invalid_holder"
                )
            if gfsk_preset is _UNSET:
                gfsk_preset = 3
            elif (
                radio_type_of(board) not in MODEM_RADIO_TYPES
                or type(gfsk_preset) is not int
                or gfsk_preset not in gfsk_presets()
            ):
                raise RadioLeaseError("Unsupported modem preset", 400, "invalid_gfsk_preset")
            if gfsk_tx:
                if not modem_tx_policy(self._config(), board) or self._validate_holder is None:
                    raise RadioLeaseError("Modem TX is not allowed", 403, "gfsk_tx_denied")
                if not callable(getattr(driver, "open_gfsk_duplex", None)) or (
                    target and target.describe(self._config())["gfsk_tx_capable"] is False
                ):
                    raise RadioLeaseError("Modem duplex is unavailable", code="unsupported_radio")
            for check in self.busy_checks:
                busy = check()
                if busy:
                    raise RadioLeaseError(f"The radio is busy: {busy}", code="radio_busy")
            if self._validate_holder is not None and not self._validate_holder(holder):
                raise RadioLeaseError(
                    "The holder must be a running managed plugin", code="invalid_holder"
                )
            with self._lock:
                self._target = target
                self._pause_all = bool(target and (pause_all or len(target.fabric.radios) == 1))
                self.state = STATE_ACQUIRING
                self.holder, self._owner = holder, owner
                self.lease_id = secrets.token_hex(16)
                self._abandoned = self._borrower_closed = False
                self._radio_restored = False
                if self._store is not None:
                    try:
                        self._store.write(holder, self.lease_id, owner)
                    except OSError as exc:
                        self.state = STATE_IDLE
                        self._target = None
                        self._pause_all = False
                        self.lease_id = self.holder = self._owner = None
                        raise RadioLeaseError(
                            "Could not checkpoint the radio lease", 503, "lease_checkpoint_error"
                        ) from exc
            self._publish()
            self._start_watchdog()
            future = self._start_operation(self._acquire(holder, ttl, gfsk_tx, gfsk_preset))
        return self._wait(future)

    async def _acquire(self, holder, ttl, gfsk_tx, gfsk_preset):
        lease_id, owner = self.lease_id, self._owner

        def permitted():
            # Rechecked on the modem writer after any wait, without I/O.
            with self._lock:
                return (
                    self.state == STATE_ACQUIRING
                    and not self._abandoned
                    and not self._stopping
                    and self.lease_id == lease_id
                    and self._owner == owner
                    and self.holder == holder
                    and (not gfsk_tx or self._tx_allowed())
                )

        try:
            selection = (
                {"target": self._target, "pause_all": self._pause_all} if self._target else {}
            )
            board = self._target.board if self._target else self._config()
            if radio_type_of(board) in MODEM_RADIO_TYPES:
                selection["permitted"] = permitted
                if gfsk_preset != 3:
                    selection["gfsk_preset"] = gfsk_preset
            if gfsk_tx:
                await self.daemon_instance.suspend_radio(holder=holder, gfsk_tx=True, **selection)
                if (
                    getattr(getattr(self.daemon_instance, "_modem_session", None), "duplex", False)
                    is not True
                ):
                    raise RuntimeError("Duplex borrow not confirmed")
            else:
                await self.daemon_instance.suspend_radio(holder=holder, **selection)
            if radio_type_of(board) in MODEM_RADIO_TYPES:
                session = getattr(self.daemon_instance, "_modem_session", None)
                actual = getattr(session, "preset", 3)
                if type(actual) is not int or actual != gfsk_preset:
                    raise RuntimeError("Modem preset not confirmed")
        except RadioHandoverError as exc:
            self._radio_restored = True
            self._clear()  # Suspend guarantees the original radio is still running.
            raise RadioLeaseError(str(exc), code="suspend_failed") from exc
        except (Exception, asyncio.CancelledError) as exc:
            with self._lock:
                self._borrower_closed = True  # No successful handover was returned.
                cancelled = self._abandoned
            # Handback or checkpoint failure outranks an earlier busy response.
            await self._resume()
            if isinstance(exc, asyncio.CancelledError):
                raise
            if cancelled:
                raise RadioLeaseError("Radio request cancelled", 409, "lease_cancelled") from exc
            if isinstance(exc, ModemEnterRefused) and exc.code == ERR_CHANNEL_BUSY:
                raise RadioLeaseError(
                    "Modem reported LoRa RX busy. Mesh restored; wait and retry discovery.",
                    409,
                    "radio_busy",
                ) from exc
            raise RadioLeaseError("Could not suspend the radio", 500, "suspend_failed") from exc
        with self._lock:
            abandoned = self._abandoned or self._stopping or (gfsk_tx and not self._tx_allowed())
            if abandoned:
                self._borrower_closed = True
            else:
                self._gfsk_preset = gfsk_preset
                self.state = STATE_LEASED
                self.acquired_at = self._clock()
                self.expires_at = self.acquired_at + ttl
                self._deadline = self._monotonic() + ttl
                lease = self._lease_view(ttl)
        if abandoned:
            await self._resume()
            raise RadioLeaseError("Radio request cancelled", 409, "lease_cancelled")
        self._publish()
        logger.warning("Radio lent to %s for %d s", holder, ttl)
        return lease

    def _check_owner(self, owner):
        if self._owner != owner:
            raise RadioLeaseError(
                "The lease belongs to another authenticated caller", 403, "lease_owner_mismatch"
            )

    def _modem(self, lease_id, owner, *, tx=False):
        with self._lock:
            if (
                self._stopping
                or self.state != STATE_LEASED
                or not lease_id
                or lease_id != self.lease_id
            ):
                raise RadioLeaseError("No active modem lease", 404, "lease_not_found")
            self._check_owner(owner)
            if self._borrower_closed or self._monotonic() >= self._deadline:
                raise RadioLeaseError("Lease expired or returning", code="lease_expired")
            session = getattr(self.daemon_instance, "_modem_session", None)
            if self.holder != "gdfu.updater" or session is None:
                raise RadioLeaseError("Not a modem lease", code="unsupported_radio")
            if tx and not (self._duplex_active() and self._tx_allowed()):
                raise RadioLeaseError("Not a TX-enabled modem lease", 403, "gfsk_tx_denied")
            return session

    def _exchange(self, lease_id, owner, *, packet=None, tag=None):
        tx = packet is not None
        session = self._modem(lease_id, owner, tx=tx)
        gate = self._tx_write if tx else self._rx_read
        if not gate.acquire(blocking=False):
            raise RadioLeaseError("Another request is in progress", code="lease_busy")

        def permitted():
            # Called by Core on its writer thread, after pacing and queue waits.
            try:
                return self._modem(lease_id, owner, tx=True) is session
            except RadioLeaseError:
                return False

        try:
            if tx:
                operation = session.transmit(packet, tag=tag, permitted=permitted)
            else:
                operation = session.receive(0.2)
            future = asyncio.run_coroutine_threadsafe(operation, self.event_loop)
            try:
                result = future.result(timeout=6)
            except ValueError as exc:
                raise RadioLeaseError("Tag already consumed", 409, "gfsk_tag_reused") from exc
            except (RuntimeError, OSError, FutureTimeoutError) as exc:
                future.cancel()
                raise RadioLeaseError(
                    "Unconfirmed modem operation; release the lease", 503, "modem_offline"
                ) from exc
            if self._modem(lease_id, owner, tx=tx) is not session:
                raise RadioLeaseError("Session changed", code="lease_expired")
            return result
        finally:
            gate.release()

    def gfsk_rx(self, lease_id, owner):
        """One bounded receive on either type of modem session."""
        sample = self._exchange(lease_id, owner)
        if sample is None:
            return {"packet": None}
        raw, rssi = sample
        return {"packet": raw.hex(), "rssi": rssi}

    def gfsk_tx(self, lease_id, owner, tag, packet):
        """Transmit one opaque packet, never a host-supplied modem command."""
        if type(tag) is not int or not 1 <= tag <= 65535:
            raise RadioLeaseError("Expected a nonzero uint16 tag", 400, "invalid_gfsk_tag")
        if (
            not isinstance(packet, str)
            or not 2 <= len(packet) <= 510
            or not re.fullmatch(r"(?:[a-fA-F0-9]{2})+", packet)
        ):
            raise RadioLeaseError("Expected 1..255 hex bytes", 400, "invalid_gfsk_packet")
        result = self._exchange(lease_id, owner, packet=bytes.fromhex(packet), tag=tag)
        return {"tag": result.tag, "status": result.status, "rearm_us": result.rearm_us}

    def renew(self, lease_id, ttl_s=DEFAULT_TTL_S, owner=None):
        ttl = clamp_ttl(ttl_s)
        with self._lock:
            if self.state != STATE_LEASED or not lease_id or lease_id != self.lease_id:
                raise RadioLeaseError("No such lease", 404, "lease_not_found")
            self._check_owner(owner)
            if self._monotonic() >= self._deadline:
                raise RadioLeaseError("The lease has expired", 409, "lease_expired")
            self._deadline = self._monotonic() + ttl
            self.expires_at = self._clock() + ttl
            lease = self._lease_view(ttl)
        self._publish()
        return lease

    def release(self, lease_id=None, reason="released", owner=None, radio_closed=True):
        with self._lock:
            if self.state == STATE_IDLE:
                return {
                    "released": False,
                    "state": STATE_IDLE,
                    "radio_status": self._radio_status(),
                }
            if not lease_id or lease_id != self.lease_id:
                return {
                    "released": False,
                    "state": self.state,
                    "radio_status": self._radio_status(),
                }
            self._check_owner(owner)
            if radio_closed is not True:
                raise RadioLeaseError(
                    "Close the plugin radio before releasing", 400, "radio_close_required"
                )
            self._borrower_closed = True
        return self._restore(reason, expected_lease_id=lease_id)

    def release_holder(self, holder, reason="holder stopped"):
        # Fence again: another start request can race the API stop notification.
        with self._lock:
            if self.holder != holder or self.state == STATE_IDLE:
                return False
            if self.state == STATE_ACQUIRING:
                self._abandoned = True
                return True  # The in-flight coroutine still owns rollback.
            lease_id = self.lease_id
        try:
            self._restore(reason, expected_lease_id=lease_id)
        except RadioLeaseError as exc:
            if exc.code != "lease_busy":
                raise
        return True

    def _restore(self, reason, expected_lease_id):
        if not self._op_lock.acquire(blocking=False):
            raise RadioLeaseError("Radio handover in progress", code="lease_busy")
        try:
            with self._lock:
                if self._pending():
                    raise RadioLeaseError("Radio handover is still settling", code="lease_busy")
                if self.lease_id != expected_lease_id or self.state == STATE_IDLE:
                    return {
                        "released": False,
                        "state": self.state,
                        "radio_status": self._radio_status(),
                    }
                self.state = STATE_RESTORING
            self._publish()
            future = self._start_operation(self._resume())
        finally:
            self._op_lock.release()
        return self._wait(future)

    async def _resume(self):
        with self._lock:
            self.state = STATE_RESTORING
            closed, holder = self._borrower_closed, self.holder
        self._publish()
        try:
            if self._stopping:
                raise RuntimeError("Repeater is stopping; startup will recover the checkpoint")
            if not closed:
                if (
                    self._stop_holder is None
                    or await asyncio.to_thread(self._stop_holder, holder) is not True
                ):
                    raise RuntimeError("Borrower stop was not confirmed")
                with self._lock:
                    self._borrower_closed = True
            status = "ok" if self._radio_restored else await self.daemon_instance.resume_radio()
            if status != "ok":
                raise RuntimeError("Radio restoration was not confirmed")
            self._radio_restored = True
            self._clear()
        except Exception as exc:
            with self._lock:
                self.state = STATE_RESTORE_FAILED
                self.last_error = "restore_failed"
                self._retry_at = self._monotonic() + 5
            self._publish()
            logger.error("Radio lease restoration failed: %s", exc)
            raise RadioLeaseError(
                "Radio return is not confirmed; retry release", 503, "restore_failed"
            ) from exc
        return {"released": True, "state": STATE_IDLE, "radio_status": status}

    def _lease_view(self, ttl):
        data = {
            "lease_id": self.lease_id,
            "holder": self.holder,
            "expires_at": self.expires_at,
            "ttl_s": ttl,
            "radio_type": radio_type_of(self._config()),
            **self._selection_view(),
            "hardware": hardware_block(
                self._target.board if self._target else self._config(), self._gfsk_preset
            ),
            "protocol_version": 2,
        }

        if data["radio_type"] in MODEM_RADIO_TYPES:
            data["gfsk_tx"] = self._duplex_active()
        return data

    def _radio_status(self):
        return getattr(self.daemon_instance, "radio_status", None)

    def _publish(self):
        if self.daemon_instance is None:
            return
        with self._lock:
            self.daemon_instance.radio_lease = (
                None
                if self.state == STATE_IDLE
                else {
                    "state": self.state,
                    "holder": self.holder,
                    "expires_at": self.expires_at,
                    "acquired_at": self.acquired_at,
                    **self._selection_view(),
                    "error_code": self.last_error,
                }
            )

    def _start_watchdog(self):
        if self._watchdog is not None and self._watchdog.is_alive():
            return
        self._watchdog_stop.clear()
        self._watchdog = threading.Thread(
            target=self._watchdog_loop, name="radio-lease-watchdog", daemon=True
        )
        self._watchdog.start()

    def _watchdog_loop(self):
        while not self._watchdog_stop.wait(self._watchdog_interval):
            self.check_expiry()

    def check_expiry(self):
        with self._lock:
            if self.state == STATE_IDLE:
                return None
            expired = (
                self.state == STATE_LEASED
                and self._deadline is not None
                and self._monotonic() >= self._deadline
            )
            retry = self.state == STATE_RESTORE_FAILED and self._monotonic() >= self._retry_at
            if not (expired or retry) or self._pending():
                return False
            lease_id = self.lease_id
        try:
            self._restore("lease expired" if expired else "retry restore", lease_id)
        except RadioLeaseError:
            logger.warning("Radio return remains pending")
        return True

    def shutdown(self):
        self._stopping = True
        self._watchdog_stop.set()


def radio_operation(daemon):
    """The same admission gate for HTTP, CLI and MCP configuration writers."""
    engine = getattr(daemon, "radio_lease_engine", None)
    return engine.radio_operation() if isinstance(engine, RadioLeaseEngine) else nullcontext()
