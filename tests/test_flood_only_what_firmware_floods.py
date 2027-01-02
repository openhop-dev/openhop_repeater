"""The repeater relays to all only what MeshCore firmware relays to all.

Firmware flood-routes a packet from the branch of its payload type, and only
once the payload holds that type's fixed fields (Mesh::onRecvPacket, 1.19.0).
Its "default" branch relays nothing. The engine used to relay any flood packet
with a non-empty payload: reserved payload types, and packets cut short of
their fixed fields. Those are what a damaged frame looks like (MeshCore issue
4039 counts reserved types 12 to 14 among them), and a firmware repeater stops
them where this node passed them on.
"""

import pytest
from openhop_core.protocol import Packet
from openhop_core.protocol.constants import (
    PH_TYPE_SHIFT,
    ROUTE_TYPE_DIRECT,
    ROUTE_TYPE_FLOOD,
    ROUTE_TYPE_TRANSPORT_FLOOD,
)

from tests.test_flood_loop_dedup import LOCAL_HASH_BYTES, _make_handler

# payload type -> the smallest payload firmware flood-routes
#   REQ 0, RESPONSE 1, TXT_MSG 2, PATH 8: dest hash, src hash, 2-byte MAC, then data
#   GRP_TXT 5, GRP_DATA 6: channel hash, 2-byte MAC, then data
#   ANON_REQ 7: dest hash, 32-byte key, 2-byte MAC, then data
#   ACK 3: the 4-byte CRC;  ADVERT 4: 32-byte key, timestamp, 64-byte signature
FIRMWARE_MINIMUM = {0: 5, 1: 5, 2: 5, 8: 5, 5: 4, 6: 4, 7: 36, 3: 4, 4: 100}
# TRACE 9 and CONTROL 11 sent as a flood, the reserved 12 to 14, RAW_CUSTOM 15
NEVER_FLOODED = [9, 11, 12, 13, 14, 15]


def _packet(payload_type, length, route=ROUTE_TYPE_FLOOD, path=b""):
    pkt = Packet()
    pkt.header = route | (payload_type << PH_TYPE_SHIFT)
    pkt.payload = bytearray((7 * i + payload_type) % 251 for i in range(length))
    pkt.payload_len = length
    pkt.path = bytearray(path)
    pkt.path_len = len(path)
    if route == ROUTE_TYPE_TRANSPORT_FLOOD:
        pkt.transport_codes = [0, 0]  # the wildcard scope: governed like a plain flood
    return pkt


@pytest.mark.parametrize("route", [ROUTE_TYPE_FLOOD, ROUTE_TYPE_TRANSPORT_FLOOD])
@pytest.mark.parametrize("payload_type, minimum", sorted(FIRMWARE_MINIMUM.items()))
def test_the_smallest_packet_firmware_relays_is_relayed(payload_type, minimum, route):
    handler = _make_handler()
    pkt = _packet(payload_type, minimum, route)
    payload = bytes(pkt.payload)

    forwarded = handler.flood_forward(pkt)

    assert forwarded is not None, pkt.drop_reason
    assert bytes(forwarded.payload) == payload
    assert bytes(forwarded.path) == LOCAL_HASH_BYTES[:1]


@pytest.mark.parametrize("route", [ROUTE_TYPE_FLOOD, ROUTE_TYPE_TRANSPORT_FLOOD])
@pytest.mark.parametrize("payload_type, minimum", sorted(FIRMWARE_MINIMUM.items()))
def test_one_byte_less_is_incomplete_and_not_relayed(payload_type, minimum, route):
    handler = _make_handler()
    pkt = _packet(payload_type, minimum - 1, route)

    assert handler.flood_forward(pkt) is None
    assert pkt.drop_reason == f"Incomplete packet ({minimum - 1} of {minimum} bytes)"
    assert bytes(pkt.path) == b""  # left as received


@pytest.mark.parametrize("route", [ROUTE_TYPE_FLOOD, ROUTE_TYPE_TRANSPORT_FLOOD])
@pytest.mark.parametrize("payload_type", NEVER_FLOODED)
def test_a_type_firmware_never_floods_is_not_relayed(payload_type, route):
    handler = _make_handler()
    pkt = _packet(payload_type, 40, route)

    assert handler.flood_forward(pkt) is None
    assert pkt.drop_reason == f"Payload type not flood-routed (type {payload_type})"


def test_the_table_covers_every_type_one_way_or_the_other():
    # MULTIPART (10) never reaches flood_forward: process_packet gives it its own branch.
    assert sorted([*FIRMWARE_MINIMUM, *NEVER_FLOODED, 10]) == list(range(16))
    handler = _make_handler()
    assert handler._FLOOD_MIN_PAYLOAD == FIRMWARE_MINIMUM


def test_a_refused_packet_is_not_remembered_as_seen():
    # Firmware marks a packet seen only once it is complete: the whole packet,
    # heard next, is new and is relayed.
    handler = _make_handler()
    short = _packet(2, 4)
    assert handler.flood_forward(short) is None
    assert not handler.is_duplicate(short)


@pytest.mark.parametrize("payload_type", [2, 13, 15])
def test_a_direct_packet_goes_to_its_next_hop_whatever_its_payload(payload_type):
    # Firmware forwards a routed packet to the next hop before it looks at the
    # payload (Mesh::onRecvPacket, direct branch): the rule is for floods only.
    handler = _make_handler()
    pkt = _packet(payload_type, 3, ROUTE_TYPE_DIRECT, path=LOCAL_HASH_BYTES[:1] + b"\x55")

    forwarded = handler.direct_forward(pkt)

    assert forwarded is not None, pkt.drop_reason
    assert bytes(forwarded.path) == b"\x55"
