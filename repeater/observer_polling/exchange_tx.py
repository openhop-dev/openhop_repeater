"""One zero-hop handoff, using the daemon's own TX locks, policy and airtime ledger."""

import math

from openhop_core.node.dispatcher import Dispatcher, DispatcherState
from openhop_core.protocol.constants import (
    PAYLOAD_TYPE_ANON_REQ,
    PAYLOAD_TYPE_PATH,
    PAYLOAD_TYPE_REQ,
    ROUTE_TYPE_DIRECT,
)
from openhop_core.protocol.packet import Packet
from openhop_core.rf_fabric import FabricRadio, RFFabric

from repeater.config import NullRadio


class Abort(Exception):
    """Stop the entire exchange; never retry a failed admission on another route."""


def registered_radios(radio):
    """Return the current fabric inventory, distinct from a single physical port."""
    if isinstance(radio, FabricRadio):
        return radio.fabric.radios
    if isinstance(radio, RFFabric):
        return radio.radios
    return None


def pin(dispatcher: Dispatcher, requested: str) -> str | None:
    """Resolve even a single-radio fabric explicitly. None means physical, not auto."""
    radio = dispatcher.radio
    ids = registered_radios(radio)
    if ids is None:
        if requested not in ("", "radio0") or getattr(radio, "fabric", None) is not None:
            raise Abort("not_direct")
        if isinstance(radio, NullRadio) or radio is None:
            raise Abort("send_failed")
        return None
    name = next(iter(ids)) if not requested and len(ids) == 1 else requested
    if not name or name not in ids:
        raise Abort("not_direct")
    if isinstance(ids[name], NullRadio):
        raise Abort("send_failed")
    return name


class _PinnedTX:
    """Call-local view of the real dispatcher, not a replacement or monkey patch.

    Core retries send(raw) without its radio_id on *any* TypeError, including one
    inside a physical driver. Bind the selected Fabric port up front and use the
    one-argument path, which doesn't retry. State, callbacks, counters and seen
    filter belong to the shared dispatcher throughout. Remove when Core offers
    strict egress and a pre-handoff guard under its lock.
    """

    def __init__(self, dispatcher: Dispatcher, name: str | None):
        object.__setattr__(self, "_dispatcher", dispatcher)
        object.__setattr__(self, "_name", name)

    @property
    def radio(self):
        return self

    async def send(self, raw: bytes):
        radio = self._dispatcher.radio
        if self._name is None:
            receipt = await radio.send(raw)
        else:
            receipt = await radio.send(raw, radio_id=self._name)
        if isinstance(receipt, dict):
            if receipt.get("ok") is False:
                return None
            if self._name and receipt.get("radio_id") != self._name:
                return None
        return receipt

    def __getattr__(self, key):
        return getattr(self._dispatcher, key)

    def __setattr__(self, key, value):
        setattr(self._dispatcher, key, value)

    def _resolve_tx_radio_id_for_log(self, *args):
        return self._name

    _transmit_locked = Dispatcher._transmit_locked


async def transmit(daemon, dispatcher, name: str | None, packet: Packet, admit) -> None:
    # The normal origin queue can fan out and retries failures. Follow its lock
    # order, but admit only a single send after *both* potentially long waits.
    handler = daemon.repeater_handler
    async with handler._tx_lock, dispatcher._tx_lock:
        if (
            dispatcher is not daemon.dispatcher
            or dispatcher is not handler.dispatcher
            or dispatcher._client_repeat_enabled
            or packet.get_route_type() != ROUTE_TYPE_DIRECT
            or packet.path_len
            or packet.path
            or packet.get_payload_type()
            not in (PAYLOAD_TYPE_ANON_REQ, PAYLOAD_TYPE_PATH, PAYLOAD_TYPE_REQ)
            or handler._radio_link_down(name)
        ):
            raise Abort("send_failed")
        mode = handler.config.get("repeater", {}).get("mode", "forward")
        if mode not in ("monitor", "forward"):
            raise Abort("send_failed")
        context = {
            "local_transmission": True,
            "mode": mode,
            "route_type": ROUTE_TYPE_DIRECT,
            "payload_type": packet.get_payload_type(),
            "payload_length": packet.payload_len,
            "path_hash_size": packet.get_path_hash_size(),
            "hop_count": 0,
            "rssi": 0,
            "snr": 0.0,
            "rx_radio_id": None,
        }
        if handler.policy_engine.evaluate(packet, context).action == "drop":
            raise Abort("send_failed")
        budgets = handler.airtime_budgets
        if budgets.multi and name not in budgets.radio_ids():
            raise Abort("not_direct")
        budget = budgets.for_radio(name)
        airtime = budget.calculate_airtime(packet.get_raw_length())
        if not math.isfinite(airtime) or airtime <= 0 or not budget.can_transmit(airtime)[0]:
            raise Abort("send_failed")
        port = _PinnedTX(dispatcher, name)
        admit()
        # Account conservatively, including cancellation after hardware handoff.
        try:
            sent, _, _ = await port._transmit_locked(packet, wait_for_ack=False)
        finally:
            if dispatcher.state == DispatcherState.TRANSMIT:
                dispatcher.state = DispatcherState.IDLE
            budget.record_tx(airtime)
        if not sent:
            raise Abort("send_failed")
        handler._record_packet_sent(packet)
