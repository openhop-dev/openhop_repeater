"""MeshCore 1.19 telemetry SUBSCRIBE / UNSUBSCRIBE and the push loop."""

import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from openhop_core import LocalIdentity
from openhop_core.protocol import Identity
from openhop_core.protocol.cayenne_lpp import (
    encode_barometric_pressure,
    encode_relative_humidity,
    encode_temperature,
    encode_voltage,
)
from openhop_core.protocol.constants import (
    PH_ROUTE_MASK,
    ROUTE_TYPE_DIRECT,
    ROUTE_TYPE_TRANSPORT_FLOOD,
)
from openhop_core.protocol.region_map import RegionEntry, RegionMap
from openhop_core.protocol.transport_keys import get_auto_key_for

from repeater.handler_helpers.acl import (
    ACL,
    PERM_ACL_ADMIN,
    PERM_ACL_GUEST,
    PERM_ACL_READ_ONLY,
    ClientInfo,
)
from repeater.telemetry_subscriptions import (
    TelemetryPusher,
    handle_subscribe,
    handle_unsubscribe,
    telem_has_changed,
)

TEMP = 103
VOLT = 116


def _client(perms=PERM_ACL_READ_ONLY):
    c = ClientInfo(Identity(LocalIdentity().get_public_key()), perms)
    c.shared_secret = b"s" * 32
    return c


def _region(rid=7, name="#washington"):
    return RegionEntry(id=rid, parent=0, flags=0, name=name)


def _req(tag=b"TAG!", timeout=600, deltas=b"", declared=None):
    n = len(deltas) if declared is None else declared
    return tag + struct.pack("<H", timeout) + b"\x00" + bytes([n]) + deltas


def _temp_delta(channel=2, minimum=1.0):
    # channel, type, value (temperature: 2 bytes, 0.1 C, signed)
    return bytes([channel, TEMP]) + int(minimum * 10).to_bytes(2, "big")


def _sub(client, *, region=None, packet=None, clock=lambda: 1000, **kw):
    default = region if region is not None else _region()
    return handle_subscribe(
        client, _req(**kw), packet, default_region_fn=lambda: default, clock=clock
    )


@pytest.mark.parametrize("name", ["washington", "#washington"])
def test_subscribe_reply_and_state(name):
    c = _client()
    reply = _sub(c, region=_region(name=name), deltas=_temp_delta(), timeout=600)
    assert reply == struct.pack("<H", 600) + b"\x00\x00" + name.encode("utf-8")
    assert c.telem_push_tag == b"TAG!"
    assert c.telem_scope_region_id == 7
    assert c.telem_expiry == 1600
    assert c.telem_min_deltas == _temp_delta()


def test_subscribe_caps_the_timeout():
    c = _client()
    reply = _sub(c, deltas=_temp_delta(), timeout=60000)
    assert reply[:2] == struct.pack("<H", 3600)
    assert c.telem_expiry == 1000 + 3600


@pytest.mark.parametrize("perms", [PERM_ACL_GUEST])
def test_guest_gets_no_reply(perms):
    c = _client(perms)
    assert _sub(c, deltas=_temp_delta()) is None
    assert handle_unsubscribe(c, b"") is None


def test_admin_may_subscribe():
    assert _sub(_client(PERM_ACL_ADMIN), deltas=_temp_delta()) is not None


def test_short_body_gets_no_reply():
    c = _client()
    assert handle_subscribe(c, b"TAG!\x10\x00\x00", None, default_region_fn=_region) is None
    assert c.telem_push_tag == b"\x00" * 4


@pytest.mark.parametrize("declared", [0, 2, 15])
def test_bad_deltas_length_fails_but_stores_the_tag(declared):
    c = _client()
    _sub(c, tag=b"OLD!", deltas=_temp_delta())
    reply = _sub(c, tag=b"NEW!", deltas=b"\x01\x02", declared=declared, clock=lambda: 5000)
    assert reply == b"\x00" * 4
    assert c.telem_push_tag == b"NEW!"  # firmware writes it before validating
    assert c.telem_scope_region_id == 7  # the rest stays
    assert c.telem_expiry == 1600
    assert c.telem_min_deltas == _temp_delta()


def test_no_region_fails():
    c = _client()
    reply = handle_subscribe(c, _req(deltas=_temp_delta()), None, default_region_fn=lambda: None)
    assert reply == b"\x00" * 4
    assert c.telem_scope_region_id == 0


def test_request_region_wins_over_the_default_unless_wildcard():
    c = _client()
    pkt = SimpleNamespace(_recv_region_entry=_region(9, "oregon"))
    assert _sub(c, packet=pkt, deltas=_temp_delta()).endswith(b"oregon")
    assert c.telem_scope_region_id == 9

    wildcard = RegionMap().wildcard
    pkt = SimpleNamespace(_recv_region_entry=wildcard)
    assert _sub(c, packet=pkt, deltas=_temp_delta())[4:] == b"#washington"


def test_declared_length_past_the_body_reads_zeros():
    c = _client()
    _sub(c, deltas=_temp_delta()[:3], declared=4)
    assert c.telem_min_deltas == _temp_delta()[:3] + b"\x00"


def test_unsubscribe_clears_but_keeps_the_baseline():
    c = _client()
    _sub(c, deltas=_temp_delta())
    c.telem_prev[:4] = b"\x02\x67\x00\xc8"
    reply = handle_unsubscribe(c, b"")
    assert reply[:8] == b"\x00" * 8 and len(reply) == 10
    assert (c.telem_scope_region_id, c.telem_expiry, c.telem_min_deltas) == (0, 0, b"")
    assert c.telem_push_tag == b"\x00" * 4
    assert bytes(c.telem_prev[:4]) == b"\x02\x67\x00\xc8"


def test_delta_is_strict_and_snapshots_every_monitored_value():
    c = _client()
    c.telem_min_deltas = _temp_delta(2, 1.0) + bytes([1, VOLT]) + (50).to_bytes(2, "big")
    # Baseline zero. 1.0 C is not > 1.0 C, and 0.4 V is not > 0.5 V.
    assert telem_has_changed(c, encode_voltage(1, 0.4) + encode_temperature(2, 1.0)) is False
    assert telem_has_changed(c, encode_voltage(1, 0.4) + encode_temperature(2, 1.5)) is True
    # Both baselines moved (to 0.4 V and 1.5 C), not just the temperature.
    assert telem_has_changed(c, encode_voltage(1, 0.8) + encode_temperature(2, 1.5)) is False
    assert telem_has_changed(c, encode_voltage(1, 1.0) + encode_temperature(2, 1.5)) is True


def test_pressure_after_one_byte_humidity_is_found():
    """A BME sensor emits 1-byte humidity, then pressure. Walking at the
    table's 2-byte humidity width (firmware) misses the pressure."""
    c = _client()
    c.telem_min_deltas = bytes([1, 115]) + (5).to_bytes(2, "big")  # 0.5 hPa
    bme = encode_relative_humidity(1, 40.0) + encode_barometric_pressure(1, 1000.0)
    assert telem_has_changed(c, bme) is True
    assert telem_has_changed(c, bme) is False
    bme = encode_relative_humidity(1, 40.0) + encode_barometric_pressure(1, 1001.0)
    assert telem_has_changed(c, bme) is True


def test_humidity_delta_reads_the_one_byte_wire_value():
    c = _client()
    c.telem_min_deltas = bytes([1, 104]) + (20).to_bytes(2, "big")  # 2.0 % (table units)
    assert telem_has_changed(c, encode_relative_humidity(1, 50.0)) is True
    assert telem_has_changed(c, encode_relative_humidity(1, 51.5)) is False
    assert telem_has_changed(c, encode_relative_humidity(1, 52.5)) is True


def test_missing_value_counts_as_zero():
    c = _client()
    c.telem_min_deltas = _temp_delta(5, 1.0)
    c.telem_prev[:4] = bytes([5, TEMP]) + (30).to_bytes(2, "big")  # 3.0 C
    assert telem_has_changed(c, encode_voltage(1, 4.0)) is True


class _Fixture:
    def __init__(self, clock=lambda: 1000):
        self.local = LocalIdentity()
        self.acl = ACL(max_clients=4, local_identity=self.local)
        self.region = _region(7, "#washington")
        self.region_map = RegionMap([self.region])
        self.telemetry = encode_temperature(2, 20.0)
        self.injector = AsyncMock()
        self.pusher = TelemetryPusher(
            targets_fn=lambda: [(self.local, self.acl)],
            telemetry_fn=lambda: self.telemetry,
            region_map_fn=lambda: self.region_map,
            injector=self.injector,
            clock=clock,
        )

    def subscriber(self, out_path_len=-1):
        c = _client()
        self.acl.clients[c.id.get_public_key()] = c
        _sub(c, region=self.region, deltas=_temp_delta(2, 1.0))
        c.out_path_len = out_path_len
        c.out_path = bytearray(b"\xaa\xbb")
        return c


@pytest.mark.asyncio
async def test_push_floods_scoped_without_a_path():
    f = _Fixture()
    f.subscriber()
    assert await f.pusher.tick() == 1
    pkt = f.injector.await_args.args[0]
    assert pkt.header & PH_ROUTE_MASK == ROUTE_TYPE_TRANSPORT_FLOOD
    assert pkt.transport_codes[0] != 0
    assert pkt._flood_scope_applied is True
    assert await f.pusher.tick() == 0  # unchanged: no second push


@pytest.mark.asyncio
async def test_push_goes_direct_along_a_known_path():
    f = _Fixture()
    f.subscriber(out_path_len=2)
    assert await f.pusher.tick() == 1
    pkt = f.injector.await_args.args[0]
    assert pkt.header & PH_ROUTE_MASK == ROUTE_TYPE_DIRECT
    assert bytes(pkt.path) == b"\xaa\xbb"


@pytest.mark.asyncio
async def test_push_plaintext_is_tag_time_and_lpp():
    f = _Fixture()
    c = f.subscriber(out_path_len=2)
    built = f.pusher._build_push(f.local, c, f.telemetry, get_auto_key_for("washington"))
    assert built is not None
    # Two pushes in one second still carry distinct timestamps.
    assert f.pusher._unique_time() != f.pusher._unique_time()


@pytest.mark.asyncio
async def test_no_push_when_expired_unknown_region_or_no_key():
    now = [1000]
    f = _Fixture(clock=lambda: now[0])
    c = f.subscriber()
    now[0] = c.telem_expiry + 1
    assert await f.pusher.tick() == 0

    now[0] = 1000
    f.region_map = RegionMap()  # region gone
    assert await f.pusher.tick() == 0

    f.region_map = RegionMap([_region(7, "$private")])  # private, no stored key
    assert await f.pusher.tick() == 0
    # The baseline moved even though nothing could be sent (firmware order).
    f.region_map = RegionMap([f.region])
    assert await f.pusher.tick() == 0


@pytest.mark.asyncio
async def test_zero_permission_clients_are_skipped():
    f = _Fixture()
    c = f.subscriber()
    c.permissions = 0
    assert await f.pusher.tick() == 0


@pytest.mark.asyncio
async def test_one_key_subscribed_to_two_identities_holds_two_subscriptions():
    peer = LocalIdentity().get_public_key()
    a = ClientInfo(Identity(peer), PERM_ACL_READ_ONLY)
    b = ClientInfo(Identity(peer), PERM_ACL_READ_ONLY)
    _sub(a, deltas=_temp_delta())
    assert b.telem_scope_region_id == 0
    handle_unsubscribe(b, b"")
    assert a.telem_scope_region_id == 7


@pytest.mark.asyncio
async def test_pusher_start_and_stop():
    f = _Fixture()
    f.pusher.start()
    await f.pusher.stop()
    assert f.pusher._task is None


def test_only_repeaters_take_subscriptions():
    from openhop_core.node.handlers.protocol_request import (
        REQ_TYPE_SUBSCRIBE,
        REQ_TYPE_UNSUBSCRIBE,
    )

    from repeater.handler_helpers.protocol_request import ProtocolRequestHelper

    repeater, room = LocalIdentity(), LocalIdentity()
    while room.get_public_key()[0] == repeater.get_public_key()[0]:
        room = LocalIdentity()
    acls = {
        repeater.get_public_key()[0]: ACL(local_identity=repeater),
        room.get_public_key()[0]: ACL(local_identity=room),
    }
    helper = ProtocolRequestHelper(identity_manager=None, acl_dict=acls)
    helper.register_identity("repeater", repeater, "repeater")
    helper.register_identity("room", room, "room_server")

    def handlers(identity):
        return helper.handlers[identity.get_public_key()[0]]["handler"].request_handlers

    assert {REQ_TYPE_SUBSCRIBE, REQ_TYPE_UNSUBSCRIBE} <= set(handlers(repeater))
    assert REQ_TYPE_SUBSCRIBE not in handlers(room)
    assert [ident for ident, _ in helper.subscription_targets()] == [repeater]


@pytest.mark.asyncio
async def test_no_live_subscription_reads_no_telemetry():
    """With clients but no live subscription, the tick does no sensor work."""
    f = _Fixture()
    f.acl.clients[b"\x01" * 32] = _client()  # logged in, not subscribed
    lapsed = f.subscriber()
    lapsed.telem_expiry = 999
    reads = []
    f.pusher._telemetry_fn = lambda: reads.append(1) or f.telemetry

    assert await f.pusher.tick() == 0
    assert reads == []


@pytest.mark.asyncio
async def test_region_removed_while_an_earlier_push_waits_is_not_used():
    """[fails pre-fix] A send can wait for airtime; the next subscriber must
    see the region map as it is then, not as the tick began."""
    f = _Fixture()
    f.subscriber()
    f.subscriber()

    async def _slow_inject(packet, wait_for_ack=False):
        f.region_map = RegionMap([])  # the operator removes the region meanwhile

    f.injector.side_effect = _slow_inject
    assert await f.pusher.tick() == 1


@pytest.mark.asyncio
async def test_subscription_lapsing_while_an_earlier_push_waits_is_skipped():
    """[fails pre-fix] The clock is read per subscriber."""
    clock = {"t": 1000}
    f = _Fixture(clock=lambda: clock["t"])
    f.subscriber()
    second = f.subscriber()
    second.telem_expiry = 1005

    async def _slow_inject(packet, wait_for_ack=False):
        clock["t"] = 1010

    f.injector.side_effect = _slow_inject
    assert await f.pusher.tick() == 1


@pytest.mark.asyncio
async def test_a_refused_push_keeps_its_change_for_the_next_tick():
    """[fails pre-fix] The router answers False when it sends nothing."""
    f = _Fixture()
    f.subscriber()
    f.injector.return_value = False
    assert await f.pusher.tick() == 0
    f.injector.return_value = True
    assert await f.pusher.tick() == 1
