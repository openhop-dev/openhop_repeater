"""A packet is handled once by the identities hosted on the node; a repeat is not (#601).

MeshCore's Mesh::onRecvPacket wraps the handling of TXT_MSG, PATH, REQ, RESPONSE and ANON_REQ
in a seen-table check: the first copy wins. Here a copy relayed back by a neighbour was handled
again. A hosted room's own post reached the companion hosted beside it a second time, and the
route that companion answered with replaced the direct one.

The first half drives the router alone; the second half puts the real forwarding engine and
the real dispatcher behind it, on a radio that records what goes on the air.
"""

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from openhop_core.node.dispatcher import Dispatcher
from openhop_core.node.handlers.login_response import LoginResponseHandler
from openhop_core.node.handlers.path import PathHandler
from openhop_core.node.handlers.result import HandlerResult
from openhop_core.node.handlers.text import TextMessageHandler
from openhop_core.protocol import Packet
from openhop_core.protocol.constants import (
    PAYLOAD_TYPE_ANON_REQ,
    PAYLOAD_TYPE_GRP_TXT,
    PAYLOAD_TYPE_PATH,
    PAYLOAD_TYPE_REQ,
    PAYLOAD_TYPE_RESPONSE,
    PAYLOAD_TYPE_TXT_MSG,
    PH_TYPE_SHIFT,
    ROUTE_TYPE_FLOOD,
)
from openhop_core.protocol.packet_filter import PacketFilter
from openhop_core.protocol.packet_utils import PathUtils

import repeater.packet_router as packet_router
from repeater.engine import DropReason, RepeaterHandler
from repeater.packet_router import PacketRouter

US = bytes.fromhex("0abcaf")
COMPANION, ROOM = 0x85, 0x48
HELPERS = (
    "trace_helper",
    "discovery_helper",
    "advert_helper",
    "login_helper",
    "text_helper",
    "path_helper",
    "protocol_request_helper",
    "neighbor_scope_helper",
)


class Engine:
    """The forwarding engine, reduced to what the router asks of it: what it has seen."""

    claim_packet = RepeaterHandler.claim_packet

    def __init__(self):
        self._pending_packets = {}
        self.record_duplicate = MagicMock()
        self.seen = set()
        self.given = []
        self.local_hash_bytes = US
        self.policy_engine = None
        self.record_packet_only = MagicMock()

    def is_duplicate(self, packet, packet_hash=None):
        return bytes(packet.calculate_packet_hash()) in self.seen

    def mark_seen(self, packet, packet_hash=None):
        self.seen.add(bytes(packet.calculate_packet_hash()))

    async def __call__(self, packet, metadata=None, local_transmission=False):
        self.given.append(packet)
        first = not self.is_duplicate(packet)
        self.mark_seen(packet)
        return first


def a_node(bridges=None, engine=None, **helpers):
    daemon = MagicMock()
    daemon.repeater_handler = engine or Engine()
    for name in HELPERS:
        setattr(daemon, name, helpers.get(name))
    daemon.companion_bridges = bridges or {}
    daemon.companion_frame_servers = []
    daemon._on_raw_rx_for_companions = AsyncMock()
    daemon.local_hash = US[0]
    daemon.dispatcher = MagicMock()
    daemon.dispatcher._register_ack_received = AsyncMock()
    return daemon


def a_bridge(authenticates=True):
    bridge = MagicMock()
    result = HandlerResult.consumed() if authenticates else HandlerResult.not_for_us()
    bridge.process_received_packet = AsyncMock(return_value=result)
    return bridge


def a_packet(path=b"", body=b"x" * 18, kind=None, route=ROUTE_TYPE_FLOOD, dest=COMPANION, src=ROOM):
    packet = Packet()
    kind = TextMessageHandler.payload_type() if kind is None else kind
    packet.header = (kind << PH_TYPE_SHIFT) | route
    packet.path = bytearray(path)
    packet.path_len = PathUtils.encode_path_len(1, len(path))
    packet.payload = bytearray(bytes([dest, src]) + body)
    packet.payload_len = len(packet.payload)
    return packet


def hear(daemon, packet):
    asyncio.run(PacketRouter(daemon)._route_packet(packet))


def test_the_types_the_firmware_handles_once_are_all_named():
    # Two handler classes carry the PATH number, which once hid that RESPONSE was missing.
    assert packet_router.FIRST_COPY_ONLY_TYPES == {
        PAYLOAD_TYPE_REQ,
        PAYLOAD_TYPE_RESPONSE,
        PAYLOAD_TYPE_TXT_MSG,
        PAYLOAD_TYPE_ANON_REQ,
        PAYLOAD_TYPE_PATH,
    }


def test_the_first_copy_reaches_the_companion_and_the_relayed_one_does_not():
    companion = a_bridge()
    daemon = a_node({COMPANION: companion})
    hear(daemon, a_packet())
    companion.process_received_packet.assert_awaited_once()
    assert daemon.repeater_handler.given == []  # it arrived: nothing to relay

    relayed = a_packet(path=b"\xaa")  # the same packet, back from a neighbour
    hear(daemon, relayed)
    companion.process_received_packet.assert_awaited_once()  # still once
    assert daemon.repeater_handler.given == []
    daemon.repeater_handler.record_duplicate.assert_called_once()


def test_a_post_sent_from_here_is_not_handed_back_when_a_neighbour_relays_it():
    """Issue 601: the room's post was delivered in the process, then heard again over the air."""
    companion = a_bridge()
    text_helper = MagicMock()
    text_helper.handlers = {COMPANION: MagicMock()}
    text_helper.process_text_packet = AsyncMock(return_value=True)
    daemon = a_node({COMPANION: companion}, text_helper=text_helper)
    daemon.repeater_handler.mark_seen(a_packet())  # what sending it did

    hear(daemon, a_packet(path=b"\xaa"))
    companion.process_received_packet.assert_not_awaited()
    text_helper.process_text_packet.assert_not_awaited()


def test_a_route_answer_is_read_once():
    path_helper = MagicMock()
    path_helper.process_path_packet = AsyncMock(return_value=True)
    daemon = a_node(path_helper=path_helper)
    kind = PathHandler.payload_type()
    hear(daemon, a_packet(kind=kind, dest=ROOM, src=COMPANION))
    hear(daemon, a_packet(kind=kind, dest=ROOM, src=COMPANION, path=b"\xaa"))
    path_helper.process_path_packet.assert_awaited_once()


def test_an_answer_is_handed_over_once():
    companion = a_bridge()
    daemon = a_node({COMPANION: companion})
    kind = LoginResponseHandler.payload_type()
    assert kind == PAYLOAD_TYPE_RESPONSE
    hear(daemon, a_packet(kind=kind))
    hear(daemon, a_packet(kind=kind, path=b"\xaa"))
    companion.process_received_packet.assert_awaited_once()


def test_another_packet_is_a_first_copy_of_its_own():
    companion = a_bridge()
    daemon = a_node({COMPANION: companion})
    hear(daemon, a_packet(body=b"a" * 18))
    hear(daemon, a_packet(body=b"b" * 18))
    assert companion.process_received_packet.await_count == 2


def test_what_this_node_sends_is_still_delivered_to_its_own_identities():
    """A packet on its way out is not a repeat, although sending it has marked it as seen."""
    companion = a_bridge()
    daemon = a_node({COMPANION: companion})
    packet = a_packet()
    packet._injected_for_tx = True
    daemon.repeater_handler.mark_seen(packet)
    hear(daemon, packet)
    companion.process_received_packet.assert_awaited_once()


def test_a_channel_message_is_left_as_it_was():
    """Outside the five types nothing changes: companions sort channel copies themselves."""
    companion = a_bridge()
    daemon = a_node({COMPANION: companion})
    hear(daemon, a_packet(kind=PAYLOAD_TYPE_GRP_TXT))
    hear(daemon, a_packet(kind=PAYLOAD_TYPE_GRP_TXT, path=b"\xaa"))
    assert companion.process_received_packet.await_count == 2


# --- Two copies at once ---------------------------------------------------------------------
#
# The router handles several packets at a time, and an identity that answers on the air holds
# the first copy for longer than a neighbour takes to relay the packet back.


@pytest.mark.asyncio
async def test_a_handler_that_fails_does_not_keep_the_packet_in_hand():
    text_helper = MagicMock()
    text_helper.handlers = {ROOM: MagicMock()}
    text_helper.process_text_packet = AsyncMock(side_effect=[RuntimeError("broken"), True])
    daemon = a_node(text_helper=text_helper)
    router = PacketRouter(daemon)
    with pytest.raises(RuntimeError):
        await router._route_packet(a_packet(dest=ROOM, src=COMPANION))
    assert not daemon.repeater_handler._pending_packets
    # Nothing was handled, so nothing is remembered: the next copy gets its chance, at once.
    await asyncio.wait_for(
        router._route_packet(a_packet(dest=ROOM, src=COMPANION, path=b"\xaa")), timeout=2.0
    )
    assert text_helper.process_text_packet.await_count == 2
    assert not daemon.repeater_handler._pending_packets


# --- With the real engine and the real dispatcher -------------------------------------------


class Radio:
    """A radio that records what is sent on the air."""

    def __init__(self):
        self.frames = []
        self.rx_callback = None
        self.is_connected = True
        self.is_degraded = False

    def set_rx_callback(self, cb):
        self.rx_callback = cb

    async def send(self, data: bytes):
        self.frames.append(bytes(data))
        return {"ok": True}


CONFIG = {
    "repeater": {"mode": "forward", "cache_ttl": 3600, "send_advert_interval_hours": 0},
    "mesh": {"unscoped_flood_allow": True, "loop_detect": "off"},
    "delays": {
        "tx_delay_factor": 1.0,
        "direct_tx_delay_factor": 0.5,
        "local_tx_link_wait_seconds": 0.2,
    },
    "duty_cycle": {"max_airtime_per_minute": 3600, "enforcement_enabled": True},
    "radio": {"spreading_factor": 7, "bandwidth": 62500, "coding_rate": 5, "preamble_length": 16},
}


async def router_idle(router):
    while not router.queue.empty() or router._in_flight:
        await asyncio.sleep(0.001)


class RealNode:
    def __init__(self, bridges):
        self.radio = Radio()
        dispatcher = Dispatcher(radio=self.radio, packet_filter=PacketFilter())
        with (
            patch("repeater.engine.StorageCollector"),
            patch("repeater.engine.RepeaterHandler._start_background_tasks"),
        ):
            self.engine = RepeaterHandler(CONFIG, dispatcher, US[0], local_hash_bytes=US)
        self.engine._calculate_tx_delay = lambda packet, snr=0.0: 0.0
        daemon = a_node(bridges, engine=self.engine)
        daemon.dispatcher = dispatcher
        daemon.config = CONFIG
        self.router = PacketRouter(daemon)

    @asynccontextmanager
    async def routing(self, packet, entered):
        """Run the queue until the first copy reaches the blocked handler."""
        await self.router.start()
        try:
            await self.router.enqueue(packet)
            await asyncio.wait_for(entered.wait(), 1)
            (task,) = self.router._route_tasks
            yield task
        finally:
            for task in self.router._route_tasks:
                task.cancel()
            await self.router.stop()

    def stored(self):
        return [c.args[0] for c in self.engine.storage.record_packet.call_args_list]

    async def settle(self, frames, timeout=3.0):
        """Wait until that many frames are on the air, then a little more for a frame too many."""
        deadline = time.monotonic() + timeout
        while len(self.radio.frames) < frames:
            assert time.monotonic() < deadline, f"{len(self.radio.frames)} frame(s), not {frames}"
            await asyncio.sleep(0.005)
        await asyncio.sleep(0.15)
        assert len(self.radio.frames) == frames


def heard(packet):
    packet._rssi, packet._snr = -80, 5.0
    return packet


@pytest.mark.asyncio
async def test_real_engine_a_post_sent_from_here_and_relayed_back_reaches_the_companion_once(
    caplog,
):
    companion = a_bridge()
    node = RealNode({COMPANION: companion})
    post = a_packet()  # the room hosted here writes to the companion hosted beside it

    assert await node.router.inject_packet(post, origin_hash=f"0x{ROOM:02x}") is True
    await node.router._route_packet(node.router.queue.get_nowait())
    companion.process_received_packet.assert_awaited_once()
    await node.settle(frames=1)  # the post, on the air once

    with caplog.at_level(logging.WARNING):
        await node.router._route_packet(heard(a_packet(path=b"\xaa")))  # a neighbour relays it
    await node.settle(frames=1)  # nothing more on the air
    companion.process_received_packet.assert_awaited_once()  # and not handed over again
    assert node.stored()[-1]["drop_reason"] == DropReason.DUPLICATE
    assert not [r for r in caplog.records if r.levelno >= logging.WARNING]


@pytest.mark.asyncio
async def test_real_engine_a_packet_that_arrived_here_is_not_relayed_when_its_copy_comes():
    companion = a_bridge()
    node = RealNode({COMPANION: companion})

    await node.router._route_packet(heard(a_packet()))
    await node.router._route_packet(heard(a_packet(path=b"\xaa")))
    await node.settle(frames=0)  # it was for an identity hosted here: neither copy is relayed
    companion.process_received_packet.assert_awaited_once()
    assert node.stored()[-1]["drop_reason"] == DropReason.DUPLICATE


@pytest.mark.asyncio
async def test_real_engine_a_packet_for_someone_else_is_still_relayed_once():
    stranger = a_bridge(authenticates=False)  # shares the one-byte hash, cannot read the packet
    node = RealNode({COMPANION: stranger})

    await node.router._route_packet(heard(a_packet()))
    await node.settle(frames=1)  # relayed, as before
    await node.router._route_packet(heard(a_packet(path=b"\xaa\xbb")))
    await node.settle(frames=1)  # the copy is not relayed
    stranger.process_received_packet.assert_awaited_once()  # nor offered a second time


@pytest.mark.asyncio
@pytest.mark.parametrize("owned", [True, False], ids=["local", "forward"])
@pytest.mark.parametrize("kind", sorted(packet_router.FIRST_COPY_ONLY_TYPES))
async def test_pending_copy_alone_decides_forwarding(owned, kind):
    """A repeat must never reach the radio while the original awaits authentication."""
    bridge = a_bridge()
    node = RealNode({COMPANION: bridge})
    entered, release = asyncio.Event(), asyncio.Event()

    def copy_with_path(path):
        return heard(a_packet(kind=kind, path=path, body=b"x" * 50))

    async def slow_consumer(packet):
        entered.set()
        await release.wait()
        return HandlerResult.consumed() if owned else HandlerResult.not_for_us()

    bridge.process_received_packet.side_effect = slow_consumer
    async with node.routing(copy_with_path(b""), entered) as first:
        for path in (b"\xaa", b"\xbb"):
            await node.router.enqueue(copy_with_path(path))
        await node.settle(frames=0)
        assert node.router._waiting_count == 2
        assert not node.stored()
        release.set()
        await asyncio.wait_for(first, 2)

    assert node.engine.flood_dup_count == 2
    assert node.engine.airtime_stats()["total_rx_airtime_ms"] > 0
    assert len(node.stored()) == 3
    duplicates = [record for record in node.stored() if record["is_duplicate"]]
    assert len(duplicates) == 2
    for record in duplicates:
        assert not record["transmitted"]
        assert record["drop_reason"] == DropReason.DUPLICATE
        assert record["rssi"] == -80 and record["snr"] == 5.0

    await node.router._route_packet(copy_with_path(b"\xcc"))
    await node.settle(frames=0 if owned else 1)
    bridge.process_received_packet.assert_awaited_once()
    assert not node.engine._pending_packets
    assert len(node.engine.recent_packets) == 1
    assert len(node.engine.recent_packets[0]["duplicates"]) == 3
    assert node.engine.dropped_count == 3


@pytest.mark.asyncio
async def test_cancelling_first_copy_allows_a_later_retry():
    bridge = a_bridge()
    node = RealNode({COMPANION: bridge})
    entered = asyncio.Event()

    async def cancelled(packet):
        entered.set()
        await asyncio.Event().wait()

    bridge.process_received_packet.side_effect = cancelled
    async with node.routing(heard(a_packet()), entered) as first:
        assert not first.done()
        first.cancel()
        with pytest.raises(asyncio.CancelledError):
            await first
        assert not node.engine._pending_packets
        bridge.process_received_packet.side_effect = None
        await node.router.enqueue(heard(a_packet(path=b"\xaa")))
        await asyncio.wait_for(router_idle(node.router), 1)
    assert not node.engine._pending_packets
    assert bridge.process_received_packet.await_count == 2
    assert node.engine.is_duplicate(a_packet())


@pytest.mark.asyncio
@pytest.mark.parametrize("early", [0, 2, 26])
async def test_duplicate_history_and_counts_are_independent_of_arrival_time(early):
    bridge = a_bridge()
    node = RealNode({COMPANION: bridge})
    entered, release = asyncio.Event(), asyncio.Event()

    async def accept(packet):
        entered.set()
        await release.wait()
        return HandlerResult.consumed()

    bridge.process_received_packet.side_effect = accept
    copies = [heard(a_packet(path=bytes([n]))) for n in range(1, 27)]
    async with node.routing(heard(a_packet()), entered) as first:
        for copy in copies[:early]:
            await node.router.enqueue(copy)
        await asyncio.sleep(0)
        assert node.router._waiting_count == early
        assert not node.stored()
        release.set()
        await asyncio.wait_for(first, 2)
    for copy in copies[early:]:
        await node.router._route_packet(copy)

    engine = node.engine
    assert engine.dropped_count == engine.flood_dup_count == 26
    assert len(node.stored()) == 27
    assert len(engine.recent_packets) == 1
    original = engine.recent_packets[0]
    assert not original["is_duplicate"]
    assert len(original["duplicates"]) == engine.max_duplicates_per_packet
    assert [d["raw_packet"] for d in original["duplicates"]] == [
        p.write_to().hex() for p in copies[: engine.max_duplicates_per_packet]
    ]
    bridge.process_received_packet.assert_awaited_once()
    assert not node.radio.frames


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["forward", "monitor"])
async def test_unseen_first_copy_does_not_disqualify_a_shorter_path(mode):
    bridge = a_bridge()
    node = RealNode({COMPANION: bridge})
    node.engine.config = {**CONFIG, "repeater": {**CONFIG["repeater"], "mode": mode}}
    node.engine.max_flood_hops = 2
    entered, release = asyncio.Event(), asyncio.Event()

    async def reject(packet):
        entered.set()
        await release.wait()
        return HandlerResult.not_for_us()

    bridge.process_received_packet.side_effect = reject

    original = heard(a_packet(kind=PAYLOAD_TYPE_PATH, path=b"\xaa\xbb"))
    async with node.routing(original, entered) as first:
        await node.router.enqueue(heard(a_packet(kind=PAYLOAD_TYPE_PATH, path=b"")))
        await asyncio.sleep(0)
        assert node.router._waiting_count == 1
        assert not node.radio.frames
        release.set()
        await asyncio.wait_for(first, 2)
    await node.settle(frames=int(mode == "forward"))
    assert node.engine.flood_dup_count == 0
    assert len(node.stored()) == 2
    assert not any(record["is_duplicate"] for record in node.stored())
    if mode == "forward":
        assert node.stored()[1]["transmitted"]
    else:
        assert all(r["drop_reason"] == DropReason.REPEAT_DISABLED for r in node.stored())


@pytest.mark.asyncio
async def test_duty_cycle_rejection_keeps_original_even_with_full_duplicate_history():
    node = RealNode({})
    first = heard(a_packet())
    engine = node.engine
    engine.max_duplicates_per_packet = 2

    def reject(*args):
        for n in range(3):
            engine.record_duplicate(heard(a_packet(path=bytes([n]))))
        return False, 2.0

    with patch.object(engine, "_egress_can_transmit", side_effect=reject):
        await node.router._route_packet(first)
    assert engine.flood_dup_count == 3
    assert len(engine.recent_packets) == 1
    original = engine.recent_packets[0]
    assert not original["is_duplicate"]
    assert original["drop_reason"] == DropReason.DUTY_CYCLE_LIMIT
    assert len(original["duplicates"]) == 2
    assert len(node.stored()) == 4


@pytest.mark.asyncio
@pytest.mark.parametrize("missing", [True, False])
async def test_local_history_survives_missing_or_failing_storage(missing):
    node = RealNode({COMPANION: a_bridge()})
    if missing:
        node.engine.storage = None
    else:
        node.engine.storage.record_packet.side_effect = RuntimeError("unavailable")
    await node.router._route_packet(heard(a_packet()))
    await node.router._route_packet(heard(a_packet(path=b"\xaa")))
    (original,) = node.engine.recent_packets
    assert not original["is_duplicate"]
    assert len(original["duplicates"]) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("raises", [True, False])
async def test_failed_tx_keeps_original_and_releases_duplicates_before_tx_completes(raises, caplog):
    node = RealNode({})
    engine = node.engine
    pending = asyncio.get_running_loop().create_future()
    started = asyncio.Event()

    async def schedule(*args, **kwargs):
        started.set()
        return pending

    with patch.object(engine, "_schedule_egress_tx", side_effect=schedule):
        async with node.routing(heard(a_packet()), started) as first:
            await node.router.enqueue(heard(a_packet(path=b"\xaa")))
            await asyncio.sleep(0)
            assert not first.done()
            assert engine.flood_dup_count == 1
            if raises:
                error = RuntimeError("radio busy")
                pending.set_exception(error)
            else:
                pending.set_result(False)
            await asyncio.wait_for(first, 2)
            if raises:
                assert any(r.exc_info and r.exc_info[1] is error for r in caplog.records)
    (original,) = engine.recent_packets
    assert not original["is_duplicate"]
    assert original["drop_reason"] == "TX failed"
    assert len(original["duplicates"]) == 1
    assert engine.flood_dup_count == 1
    assert engine.dropped_count == 2
    assert not engine._pending_packets


@pytest.mark.asyncio
@pytest.mark.parametrize("dedupe", [False, True])
@pytest.mark.parametrize("arrival", ["pending", "settled", "expired"])
@pytest.mark.parametrize("case", ["consumed", "forwarded", "hop_limit"])
async def test_dispatcher_to_companion_accounts_for_each_path_once(dedupe, arrival, case):
    """Feed wire bytes through the actual fallback queue and read CMD_GET_STATS."""
    import struct

    from repeater.companion.frame_server import CompanionFrameServer
    from repeater.main import RepeaterDaemon

    bridge = a_bridge()
    node = RealNode({COMPANION: bridge})
    node.radio.crc_error_count = 7
    node.engine.max_flood_hops = 2
    daemon = RepeaterDaemon(CONFIG, radio=node.radio)
    daemon.companion_bridges = {COMPANION: bridge}
    daemon.repeater_handler = node.engine
    daemon.router = PacketRouter(daemon)
    dispatcher = daemon.dispatcher = node.engine.dispatcher
    dispatcher.dedupe_enabled = dedupe
    daemon._register_duplicate_logging_hook(dedupe)
    dispatcher.register_fallback_handler(daemon._router_callback)
    raw = MagicMock()
    dispatcher.add_raw_rx_subscriber(raw)
    entered, release = asyncio.Event(), asyncio.Event()

    async def authenticate(packet):
        entered.set()
        await release.wait()
        return HandlerResult.consumed() if case == "consumed" else HandlerResult.not_for_us()

    async def receive(path):
        data = bytes(a_packet(kind=PAYLOAD_TYPE_PATH, path=path).write_to())
        await dispatcher._process_received_packet(data, -80, 5.0)

    bridge.process_received_packet.side_effect = authenticate
    await daemon.router.start()
    try:
        await receive(b"\xaa\xbb" if case == "hop_limit" else b"\xaa")
        await asyncio.wait_for(entered.wait(), 1)
        if arrival != "pending":
            release.set()
            await asyncio.wait_for(router_idle(daemon.router), 2)
        if arrival == "expired":
            dispatcher.packet_filter.window_seconds = 0
        await receive(b"")
        if arrival == "pending":
            await asyncio.sleep(0)
            assert daemon.router._in_flight == 1
            assert daemon.router._waiting_count == 1
            assert not node.radio.frames
        release.set()
        await asyncio.wait_for(router_idle(daemon.router), 2)
    finally:
        release.set()
        await daemon.router.stop()

    tx = int(case != "consumed")
    assert len(node.radio.frames) == tx
    bridge.process_received_packet.assert_awaited_once()
    assert raw.call_count == len(node.stored()) == 2
    assert node.engine.flood_dup_count == int(case != "hop_limit")
    assert node.engine.dropped_count == 1
    server = CompanionFrameServer(bridge, "01", stats_getter=daemon._get_companion_stats)
    server._write_queue = asyncio.Queue()
    await server._handle_cmd(bytes([56, 2]))
    assert server._write_queue.get_nowait() == struct.pack(
        "<cHBB7I", b">", 30, 24, 2, 2, tx, tx, 0, 2, 0, 7
    )


@pytest.mark.asyncio
async def test_duplicate_burst_leaves_router_slots_for_unrelated_packets():
    bridge = a_bridge()
    node = RealNode({COMPANION: bridge})
    router = node.router
    entered, release, other = asyncio.Event(), asyncio.Event(), asyncio.Event()
    first = a_packet()

    async def authenticate(packet):
        if packet.payload == first.payload:
            entered.set()
            await release.wait()
        else:
            other.set()
        return HandlerResult.consumed()

    bridge.process_received_packet.side_effect = authenticate
    copies = router._max_in_flight + 5
    await router.start()
    try:
        await router.enqueue(heard(first))
        await asyncio.wait_for(entered.wait(), 1)
        for hop in range(copies):
            await router.enqueue(heard(a_packet(path=bytes([hop]))))
        await router.enqueue(heard(a_packet(body=b"z" * 18)))
        await asyncio.wait_for(other.wait(), 1)
        assert router._waiting_count == copies
        assert router._in_flight <= 2
        assert router._cap_drop_count == 0
    finally:
        release.set()
        await router.stop()

    assert bridge.process_received_packet.await_count == 2
    assert len(node.stored()) == copies + 2
    assert node.engine.flood_dup_count == copies
    assert not router._waiting_copies and router._waiting_count == 0
    assert not node.radio.frames


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", [PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_PATH, PAYLOAD_TYPE_RESPONSE])
async def test_cancel_after_authentication_keeps_local_delivery(kind):
    first, second = a_bridge(), a_bridge()
    node = RealNode({COMPANION: first, ROOM: second})
    entered = asyncio.Event()

    async def block(packet):
        entered.set()
        await asyncio.Event().wait()

    # Text tries a colliding local identity after the companion. PATH and
    # RESPONSE with an ephemeral destination try every hosted companion.
    dest = COMPANION if kind == PAYLOAD_TYPE_TXT_MSG else 0x42
    if kind == PAYLOAD_TYPE_TXT_MSG:
        helper = MagicMock()
        helper.handlers = {COMPANION: object()}
        helper.process_text_packet = block
        node.router.daemon.text_helper = helper
    else:
        second.process_received_packet.side_effect = block

    def copy_with_path(path):
        return heard(a_packet(kind=kind, dest=dest, path=path))

    async with node.routing(copy_with_path(b""), entered) as owner:
        # The original is already stored while the second candidate is pending.
        await node.router.enqueue(copy_with_path(b"\xbb"))
        await asyncio.sleep(0)
        assert node.engine.flood_dup_count == 1
        owner.cancel()
        with pytest.raises(asyncio.CancelledError):
            await owner
        await node.router.enqueue(copy_with_path(b"\xaa"))
        await asyncio.wait_for(router_idle(node.router), 1)
    first.process_received_packet.assert_awaited_once()
    assert [row["is_duplicate"] for row in node.stored()] == [False, True, True]
    (original,) = node.engine.recent_packets
    assert not original["is_duplicate"]
    assert len(original["duplicates"]) == 2
    assert not node.engine._pending_packets
    assert not node.radio.frames


@pytest.mark.asyncio
async def test_router_accounts_for_copy_while_radio_send_is_pending():
    node = RealNode({})
    pending = asyncio.get_running_loop().create_future()
    started = asyncio.Event()

    async def schedule(*args, **kwargs):
        started.set()
        return pending

    with patch.object(node.engine, "_schedule_egress_tx", side_effect=schedule):
        await node.router.start()
        try:
            await node.router.enqueue(heard(a_packet()))
            await asyncio.wait_for(started.wait(), 1)
            await node.router.enqueue(heard(a_packet(path=b"\xaa")))
            await asyncio.sleep(0)
            assert node.engine.flood_dup_count == 1
            assert node.router._in_flight == 1
        finally:
            pending.set_result(False)
            await node.router.stop()
    assert len(node.stored()) == 2
    (original,) = node.engine.recent_packets
    assert len(original["duplicates"]) == 1


@pytest.mark.asyncio
async def test_waiting_copy_limit_does_not_block_another_hash(caplog):
    bridge = a_bridge()
    node = RealNode({COMPANION: bridge})
    router = node.router
    router.queue = asyncio.Queue(maxsize=2)
    entered, release, other = asyncio.Event(), asyncio.Event(), asyncio.Event()

    async def authenticate(packet):
        if not entered.is_set():
            entered.set()
            await release.wait()
        else:
            other.set()
        return HandlerResult.consumed()

    bridge.process_received_packet.side_effect = authenticate
    await router.start()
    try:
        await router.enqueue(heard(a_packet()))
        await asyncio.wait_for(entered.wait(), 1)
        for hop in range(3):
            await router.enqueue(heard(a_packet(path=bytes([hop]))))
            await asyncio.sleep(0)
        await router.enqueue(heard(a_packet(body=b"q" * 18)))
        await asyncio.wait_for(other.wait(), 1)
        assert router._waiting_count == 2
        assert "Pending copy limit reached" in caplog.text
    finally:
        release.set()
        await router.stop()
    assert node.engine.flood_dup_count == 2
    assert not router._waiting_copies and router._waiting_count == 0
