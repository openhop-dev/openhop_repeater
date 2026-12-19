"""A single direct guest exchange. Runs on the daemon's dispatcher loop."""

import asyncio
import logging
import math
import re
import secrets
import struct
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone

from openhop_core.protocol.constants import (
    MAX_PACKET_PAYLOAD,
    PAYLOAD_TYPE_PATH,
    PAYLOAD_TYPE_REQ,
    PAYLOAD_TYPE_RESPONSE,
    PERM_ACL_ADMIN,
    PH_TYPE_SHIFT,
    REQ_TYPE_GET_STATUS,
    REQ_TYPE_GET_TELEMETRY_DATA,
    ROUTE_TYPE_DIRECT,
    acl_role,
)
from openhop_core.protocol.crypto import CryptoUtils
from openhop_core.protocol.identity import Identity, LocalIdentity
from openhop_core.protocol.packet import Packet
from openhop_core.protocol.packet_builder import PacketBuilder

from .exchange_frames import status, telemetry, unwrap
from .exchange_tx import Abort, pin, transmit

_LOGIN_SECONDS = 10.0
_SEND_SECONDS = 30.0
_SETTLE_SECONDS = 1.0
_FLOOD_SECONDS = 15.0
_REQUEST = {"status": REQ_TYPE_GET_STATUS, "telemetry": REQ_TYPE_GET_TELEMETRY_DATA}


def _response_seconds(handler, radio: str | None) -> float:
    # Like the neighbour scope sweep: one packet ahead, max-size answer,
    # and the responder's direct-TX jitter. Bound even malformed profiles.
    budget = handler.airtime_budgets.for_radio(radio)
    airtime = budget.calculate_airtime(MAX_PACKET_PAYLOAD + 2) / 1000
    jitter = 5 * max(0, handler.direct_tx_delay_factor)
    return min(120.0, max(10.0, 1.0 + (2 + jitter) * airtime))


@dataclass
class _Peer:
    target: str
    secret: bytes = field(repr=False)
    ingress: str | None
    tags: deque[int] = field(default_factory=lambda: deque(maxlen=16))
    fingerprints: deque[bytes] = field(default_factory=lambda: deque(maxlen=16))


@dataclass
class _Attempt:
    peer: _Peer
    radio: str
    method: str
    key: str
    flooded: bool = False
    received: asyncio.Event = field(default_factory=asyncio.Event)
    aborted: str | None = None
    handoff: asyncio.Future | None = None
    access: str | None = None
    tag: int | None = None
    sample: dict | None = None

    def abort(self, reason: str) -> None:
        self.aborted = self.aborted or reason
        if self.handoff is not None and not self.handoff.done():
            self.handoff.set_result(False)
        self.received.set()

    async def wait(self, seconds: float, timeout: str | None = None) -> None:
        """Wait for a reply or settle delay; a stop interrupts either."""
        try:
            if not self.received.is_set() and seconds > 0:
                await asyncio.wait_for(self.received.wait(), seconds)
        except asyncio.TimeoutError:
            if timeout:
                raise Abort(timeout) from None
        if self.aborted:
            raise Abort(self.aborted)
        self.received.clear()


class Exchange:
    def __init__(
        self,
        daemon,
        device: LocalIdentity,
        next_tag: Callable[[], int],
        allowed: Callable[[str, str], bool],
        on_admin: Callable[[str], None],
    ):
        self._daemon = daemon
        self._device = device
        self._next_tag = next_tag
        self._allowed = allowed
        self._on_admin = on_admin
        self._dispatcher = None
        self._active: _Attempt | None = None
        self._tx: asyncio.Task | None = None
        # A cancelled caller must not leave a late privilege grant unobserved.
        self._recent: dict[str, _Peer] = {}
        self._failed_stops: set[str] = set()

        self._drain: asyncio.TimerHandle | None = None

    def start(self) -> None:
        if self._drain is not None:
            self._drain.cancel()
            self._drain = None
        if self._dispatcher is None:
            self._dispatcher = self._daemon.dispatcher
            self._dispatcher.add_raw_packet_subscriber(self._receive)

    def close(self, *, drain=False) -> None:
        if self._dispatcher is None:
            return
        if self._active:
            self._active.abort("send_failed")
        if self._tx is not None and not self._tx.done():
            self._tx.cancel()
        if drain and self._recent:
            # RX only: a login already handed to the modem can still return a
            # privileged grant. Reuse this listener across worker generations.
            if self._drain is None:
                self._drain = asyncio.get_running_loop().call_later(
                    _SEND_SECONDS + _LOGIN_SECONDS, self.close
                )
            return
        if self._drain is not None:
            self._drain.cancel()
            self._drain = None
        self._dispatcher.remove_raw_packet_subscriber(self._receive)
        self._dispatcher = None
        self._recent.clear()

    def _receive(self, packet: Packet, raw: bytes) -> None:
        if not self._recent or packet.get_payload_type() not in (
            PAYLOAD_TYPE_RESPONSE,
            PAYLOAD_TYPE_PATH,
        ):
            return
        body = packet.get_payload()
        if len(body) < 20 or body[0] != self._device.get_public_key()[0]:
            return
        for peer in reversed(self._recent.values()):
            if body[1] != bytes.fromhex(peer.target)[0]:
                continue
            try:
                plain = CryptoUtils.mac_then_decrypt(peer.secret[:16], peer.secret, body[2:])
                break
            except ValueError:
                continue
        else:
            return
        packet.mark_do_not_retransmit()
        if getattr(packet, "_rx_radio_id", None) != peer.ingress:
            return
        if packet.is_route_direct() and packet.get_path_hash_count():
            return  # transit DIRECT, not a final delivery
        if packet.get_payload_type() == PAYLOAD_TYPE_PATH:
            plain = unwrap(plain)
        if len(plain) < 6:
            return
        stamp = int.from_bytes(plain[:4], "little")
        data = plain[4:]
        attempt = self._active
        current = attempt is not None and attempt.peer is peer
        # Login replies carry the remote clock, *not* our login timestamp. A
        # short status can look identical. Remember request tags even on misses,
        # and fingerprint the clock, role and random bytes, not the PATH wrapper.
        fingerprint = plain[:12]
        if fingerprint in peer.fingerprints:
            return
        if stamp not in peer.tags and len(data) >= 4 and data[0] == 0 and data[2] <= 3:
            peer.fingerprints.append(fingerprint)
            role = acl_role(data[3])
            if data[2] == 1 or role == PERM_ACL_ADMIN:
                if attempt and attempt.peer.target == peer.target:
                    attempt.abort("admin_stop")
                try:
                    self._on_admin(peer.target)
                except Exception:  # noqa: BLE001 - a failed stop must remain latched in RAM
                    self._failed_stops.add(peer.target)
                    logging.getLogger(__name__).error("Cannot persist polling safety stop")
            elif current and attempt.access is None and not attempt.aborted:
                attempt.access = ("guest", "read_only", "read_write")[role]
                attempt.flooded = packet.is_route_flood()
                attempt.received.set()
            return
        if current and stamp == attempt.tag and not attempt.received.is_set():
            gps = self._daemon.config.get("mqtt_brokers", {}).get("polling", {}).get("gps") is True
            fields = status(data) if attempt.method == "status" else telemetry(data, gps)
            if not fields:
                return
            attempt.sample = {
                "method": attempt.method,
                "tag": stamp,
                "packet_hash": packet.calculate_packet_hash()[:8].hex().upper(),
                "sampled_at": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                "access": attempt.access,
                "key": attempt.key,
                "reply_hops": packet.get_path_hash_count(),
                **fields,
            }
            if packet.is_route_flood():
                attempt.sample["flooded"] = True  # scheduler backoff, not a wire field
            if isinstance(packet.snr, (int, float)) and math.isfinite(packet.snr):
                attempt.sample["snr"] = round(max(-30.0, min(packet.snr, 30.0)), 1)
            if isinstance(packet.rssi, (int, float)) and -200 <= packet.rssi <= 0:
                attempt.sample["rssi"] = int(packet.rssi)
            attempt.received.set()

    async def _send(self, attempt: _Attempt, packet: Packet, tag: int | None = None) -> None:
        peer = attempt.peer
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _SEND_SECONDS
        # Await this Future directly. Cancelling the owner invalidates admission
        # immediately, before even an already-woken lock waiter can run.
        handoff = attempt.handoff = loop.create_future()

        def admit():
            if attempt.aborted:
                raise Abort(attempt.aborted)
            if handoff.done() or loop.time() >= deadline:
                raise Abort("send_failed")
            if self._dispatcher is None or attempt is not self._active:
                raise Abort("send_failed")
            if pin(self._dispatcher, attempt.radio) != peer.ingress or not self._allowed(
                peer.target, attempt.radio
            ):
                raise Abort("not_direct")
            if tag is not None:
                peer.tags.append(tag)
                attempt.tag = tag
                attempt.received.clear()
            elif attempt.access is None:
                previous = self._recent.pop(peer.target, None)
                if previous:
                    peer.tags = previous.tags
                    peer.fingerprints = previous.fingerprints
                if len(self._recent) >= 16:
                    del self._recent[next(iter(self._recent))]
                self._recent[peer.target] = peer

        # wait_for alone can stay stuck in a driver's cancellation cleanup.
        # Do not release its locks early or start another poll over that handoff.
        task = self._tx = asyncio.create_task(
            transmit(self._daemon, self._dispatcher, peer.ingress, packet, admit)
        )

        def signal(sent: bool):
            if not handoff.done():
                handoff.set_result(sent)

        def finished(task: asyncio.Task):
            if self._tx is task:
                self._tx = None
            if not task.cancelled():
                task.exception()  # also retrieve errors after timeout or cancellation
            signal(True)

        task.add_done_callback(finished)
        timer = loop.call_at(deadline, signal, False)
        try:
            done = await handoff
            if attempt.aborted:
                raise Abort(attempt.aborted)
            if not done or task.cancelled() or loop.time() >= deadline:
                raise Abort("send_failed")
            task.result()
        finally:
            timer.cancel()
            attempt.handoff = None
            if not task.done():
                task.cancel()

    def _identity(self, target: str) -> tuple[Identity, bytes]:
        if not isinstance(target, str) or not re.fullmatch("[0-9a-f]{64}", target):
            raise Abort("not_direct")
        public = bytes.fromhex(target)
        node = self._daemon.local_identity.get_public_key()
        device = self._device.get_public_key()
        if node == device or public in (node, device):
            raise Abort("not_direct")
        try:
            remote = Identity(public)
            secret = remote.calc_shared_secret(self._device.get_private_key())
        except (ValueError, RuntimeError):
            raise Abort("not_direct") from None
        if not any(secret):
            raise Abort("not_direct")
        return remote, secret

    async def poll(
        self, target: str, radio: str, method: str, password: bytes | None
    ) -> tuple[str, dict | None]:
        """One authorized login, route teach and request; no fallback credentials."""
        if (
            self._active is not None
            or (self._tx is not None and not self._tx.done())
            or self._drain is not None
            or not self._dispatcher
        ):
            return "send_failed", None
        if method not in _REQUEST or (
            password is not None
            and (
                not isinstance(password, bytes) or not 1 <= len(password) <= 15 or b"\0" in password
            )
        ):
            return "send_failed", None
        try:
            if target in self._failed_stops:
                return "admin_stop", None
            if not self._allowed(target, radio):
                return "not_direct", None
            remote, secret = self._identity(target)
            peer = _Peer(target, secret, pin(self._dispatcher, radio))
            attempt = self._active = _Attempt(
                peer, radio, method, "password" if password else "own"
            )
            login = PacketBuilder.create_anon_req(
                remote,
                self._device,
                secret,
                struct.pack("<I", self._next_tag()) + (password or b""),
                route_type="direct",
            )
            await self._send(attempt, login)
            # Silence cannot distinguish a lost packet from a refused login.
            await attempt.wait(_LOGIN_SECONDS, "login_timeout")
            if attempt.flooded:
                await attempt.wait(_FLOOD_SECONDS)
            teach = PacketBuilder.create_path_return(
                remote.get_public_key()[0], self._device.get_public_key()[0], secret, []
            )
            # The Core return-path builder defaults to FLOOD; never use that route.
            teach.header = PAYLOAD_TYPE_PATH << PH_TYPE_SHIFT | ROUTE_TYPE_DIRECT
            await self._send(attempt, teach)
            await attempt.wait(_SETTLE_SECONDS)

            tag = self._next_tag()
            request = PacketBuilder.create_datagram(
                PAYLOAD_TYPE_REQ,
                remote,
                self._device,
                secret,
                struct.pack("<IB4x4s", tag, _REQUEST[method], secrets.token_bytes(4)),
                route_type="direct",
            )
            await self._send(attempt, request, tag)
            timeout = _response_seconds(self._daemon.repeater_handler, peer.ingress)
            await attempt.wait(timeout, "no_reply")
            if not self._allowed(target, radio):
                return "not_direct", None
            return "ok", attempt.sample
        except Abort as exc:
            return str(exc), None
        except (OSError, ValueError, RuntimeError, TypeError, struct.error, OverflowError) as exc:
            logging.getLogger(__name__).warning("Polling handoff failed (%s)", type(exc).__name__)
            return "send_failed", None
        finally:
            self._active = None
