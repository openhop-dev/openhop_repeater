"""mesh.advert_feature2: an optional feature 2 value in this node's own adverts."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from openhop_core.protocol import Identity, LocalIdentity
from openhop_core.protocol.constants import (
    ADVERT_FLAG_HAS_FEATURE2,
    ADVERT_FLAG_HAS_NAME,
    ADVERT_FLAG_IS_REPEATER,
    PUB_KEY_SIZE,
    SIGNATURE_SIZE,
    TIMESTAMP_SIZE,
)

from repeater.handler_helpers.room_server import RoomServer
from repeater.main import RepeaterDaemon
from repeater.utils_packet import advert_feature2, create_scoped_advert_packet

MARK = 0x5642
SIG_START = PUB_KEY_SIZE + TIMESTAMP_SIZE


def _appdata(packet) -> bytes:
    return bytes(packet.payload)[SIG_START + SIGNATURE_SIZE :]


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        ({}, 0),
        ({"mesh": {}}, 0),
        ({"mesh": {"advert_feature2": MARK}}, MARK),
        ({"mesh": {"advert_feature2": 0xFFFF}}, 0xFFFF),
        ({"mesh": {"advert_feature2": 0x10000}}, 0),
        ({"mesh": {"advert_feature2": -1}}, 0),
        ({"mesh": {"advert_feature2": "0x5642"}}, 0),
        ({"mesh": {"advert_feature2": True}}, 0),
        ({"mesh": None}, 0),
        (None, 0),
    ],
)
def test_advert_feature2_reads_mesh_setting(config, expected):
    assert advert_feature2(config) == expected


def _packet(feature2=None):
    identity = LocalIdentity()
    kwargs = {} if feature2 is None else {"feature2": feature2}
    packet, _ = create_scoped_advert_packet(
        local_identity=identity,
        node_name="node",
        latitude=51.5,
        longitude=-0.1,
        flags=ADVERT_FLAG_IS_REPEATER | ADVERT_FLAG_HAS_NAME,
        default_region=None,
        scope_label="advert",
        **kwargs,
    )
    return packet


def test_scoped_advert_has_no_feature2_by_default():
    assert not _appdata(_packet())[0] & ADVERT_FLAG_HAS_FEATURE2


def test_scoped_advert_carries_feature2_inside_signature():
    packet = _packet(MARK)
    payload = bytes(packet.payload)
    appdata = _appdata(packet)
    assert appdata[0] & ADVERT_FLAG_HAS_FEATURE2
    # flags, lat, lon, then feature 2 (no feature 1)
    assert int.from_bytes(appdata[9:11], "little") == MARK
    signature = payload[SIG_START : SIG_START + SIGNATURE_SIZE]
    assert Identity(payload[:PUB_KEY_SIZE]).verify(payload[:SIG_START] + appdata, signature)


class _FakeIdentity:
    def __init__(self, pubkey: bytes):
        self._pubkey = pubkey

    def get_public_key(self) -> bytes:
        return self._pubkey


def _daemon():
    config = {
        "repeater": {"node_name": "node-test", "mode": "forward"},
        "logging": {"level": "INFO"},
        "mesh": {"advert_feature2": MARK},
    }
    daemon = RepeaterDaemon(config, radio=object())
    daemon.dispatcher = SimpleNamespace(
        send_packet=AsyncMock(return_value=True),
        packet_filter=SimpleNamespace(track_packet=MagicMock()),
    )
    daemon.local_identity = _FakeIdentity(b"\x21" + b"x" * 31)
    daemon.repeater_handler = SimpleNamespace(mark_seen=MagicMock())
    return daemon


@pytest.mark.asyncio
async def test_repeater_advert_uses_mesh_advert_feature2():
    daemon = _daemon()
    packet = SimpleNamespace(calculate_packet_hash=lambda: b"\xab" * 16)
    with patch("openhop_core.protocol.PacketBuilder.create_advert", return_value=packet) as create:
        assert await daemon.send_advert() is True
    assert create.call_args.kwargs["feature2"] == MARK


@pytest.mark.asyncio
async def test_room_server_daemon_advert_uses_mesh_advert_feature2():
    daemon = _daemon()
    packet = SimpleNamespace(calculate_packet_hash=lambda: b"\xab" * 16)
    with patch("openhop_core.protocol.PacketBuilder.create_advert", return_value=packet) as create:
        ok = await daemon._send_room_server_advert(
            room_name="room-alpha",
            identity=_FakeIdentity(b"R" * 32),
            identity_config={"settings": {"node_name": "Room Alpha"}},
            advert_kind="scheduled",
        )
    assert ok is True
    assert create.call_args.kwargs["feature2"] == MARK


@pytest.mark.asyncio
async def test_room_server_cli_advert_uses_mesh_advert_feature2():
    config = {
        "mesh": {"advert_feature2": MARK},
        "identities": {
            "room_servers": [{"name": "room-alpha", "settings": {"node_name": "Room Alpha"}}]
        },
    }
    rs = RoomServer(
        room_hash=0x34,
        room_name="room-alpha",
        local_identity=_FakeIdentity(b"R" * 32),
        sqlite_handler=MagicMock(),
        packet_injector=AsyncMock(return_value=True),
        acl=MagicMock(),
        config_path="/tmp/room.yaml",
        config=config,
        config_manager=SimpleNamespace(),
    )
    with patch(
        "openhop_core.protocol.PacketBuilder.create_advert", return_value=SimpleNamespace()
    ) as create:
        assert await rs.cli.send_advert_callback() is True
    assert create.call_args.kwargs["feature2"] == MARK
