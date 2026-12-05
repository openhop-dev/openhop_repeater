"""Room post ACKs follow the store; CLI replies and push failures as firmware."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from openhop_core.node.handlers.text import TXT_ACK_DELAY_MS
from openhop_core.protocol import Identity
from openhop_core.protocol.constants import PAYLOAD_TYPE_ACK
from openhop_core.protocol.packet_builder import PacketBuilder

from repeater.handler_helpers.acl import ACL, PERM_ACL_READ_WRITE, ClientInfo
from repeater.handler_helpers.room_server import RoomServer
from repeater.handler_helpers.text import CORE_DEFERS_ACKS, TextHelper

from .test_handler_helpers_path_protocol_text import (
    _FakeACL,
    _FakeClient,
    _FakeId,
    _SendDest,
    _distinct_identities,
)


def _room_setup(add_post):
    server, sender = _distinct_identities(2)
    acl = ACL()
    client = ClientInfo(Identity(sender.get_public_key()), permissions=PERM_ACL_READ_WRITE)
    client.shared_secret = Identity(sender.get_public_key()).calc_shared_secret(
        server.get_private_key()
    )
    acl.clients[sender.get_public_key()] = client
    injector = AsyncMock(return_value=True)
    helper = TextHelper(
        identity_manager=MagicMock(),
        packet_injector=injector,
        acl_dict={server.get_public_key()[0]: acl},
    )
    room = MagicMock()
    room.add_post = add_post
    room.cli = None
    helper.register_identity("room", server, identity_type="room_server", radio_config={})
    helper.room_servers[server.get_public_key()[0]] = room
    return server, sender, client, helper, injector, room


def _post(server, sender, timestamp):
    packet, _crc = PacketBuilder.create_text_message(
        _SendDest(server.get_public_key()),
        sender,
        "hello room",
        0,
        "direct",
        None,
        0,
        timestamp=timestamp,
    )
    return packet


def _acks(injector):
    return sum(
        getattr(call.args[0], "get_payload_type", lambda: None)() == PAYLOAD_TYPE_ACK
        for call in injector.await_args_list
    )


async def _settle():
    await asyncio.sleep(TXT_ACK_DELAY_MS / 1000.0 + 0.3)


@pytest.mark.asyncio
async def test_a_post_the_room_could_not_store_is_not_acked_and_its_resend_is_new():
    """[fails pre-fix] simple_room_server adds the post, then ACKs it. A store
    that fails must not confirm delivery, and the sender's resend (same
    timestamp) must be stored rather than taken as a retry of a kept post."""
    if not CORE_DEFERS_ACKS:
        pytest.skip("installed openhop_core cannot defer an ACK")
    add_post = AsyncMock(side_effect=[False, True])
    server, sender, client, helper, injector, room = _room_setup(add_post)

    assert await helper.process_text_packet(_post(server, sender, 5000)) is True
    await _settle()
    assert _acks(injector) == 0
    assert client.last_timestamp == 0

    assert await helper.process_text_packet(_post(server, sender, 5000)) is True
    await _settle()
    assert add_post.await_count == 2
    assert _acks(injector) == 1


@pytest.mark.asyncio
async def test_a_stored_post_and_its_retry_are_both_acked():
    if not CORE_DEFERS_ACKS:
        pytest.skip("installed openhop_core cannot defer an ACK")
    add_post = AsyncMock(return_value=True)
    server, sender, client, helper, injector, room = _room_setup(add_post)

    await helper.process_text_packet(_post(server, sender, 6000))
    await helper.process_text_packet(_post(server, sender, 6000))
    await _settle()

    assert add_post.await_count == 1
    assert _acks(injector) == 2
    assert helper._room_post_ack_gates == {}


@pytest.mark.asyncio
async def test_room_text_resets_push_failures():
    """[fails pre-fix] firmware clears push_failures on any accepted text."""
    add_post = AsyncMock(return_value=True)
    server, sender, client, helper, injector, room = _room_setup(add_post)

    await helper.process_text_packet(_post(server, sender, 7000))
    await helper.process_text_packet(_post(server, sender, 7000))  # a retry too

    assert room.reset_push_failures.call_count == 2
    room.reset_push_failures.assert_called_with(sender.get_public_key())


def _room_server():
    room = RoomServer.__new__(RoomServer)
    room.room_name = "room"
    room.room_hash = 0x41
    room.db = MagicMock()
    room._activity_written = {}
    return room


def test_push_failure_resets_are_coalesced_until_a_failure():
    room = _room_server()
    key = b"\x01" * 32

    room.reset_push_failures(key)
    room.reset_push_failures(key)
    assert room.db.upsert_client_sync.call_count == 1

    room.db.get_client_sync.return_value = {"push_failures": 0}
    asyncio.run(room._handle_ack_timeout(key))
    room.db.upsert_client_sync.reset_mock()
    room.reset_push_failures(key)
    assert room.db.upsert_client_sync.call_count == 1
    assert room.db.upsert_client_sync.call_args.kwargs["push_failures"] == 0


def test_a_stale_activity_is_written_again():
    room = _room_server()
    key = b"\x02" * 32
    room.reset_push_failures(key)
    room._activity_written[key.hex()] -= 61
    room.reset_push_failures(key)
    assert room.db.upsert_client_sync.call_count == 2


def _cli_helper(out_path_len=-1):
    helper = TextHelper(identity_manager=MagicMock(), packet_injector=AsyncMock())
    sender = _FakeClient(
        pubkey=bytes([0x99]) + b"x" * 31, shared_secret=b"s" * 32, permissions=0x03
    )
    sender.out_path_len = out_path_len
    sender.last_timestamp = 0
    helper.acl_dict = {0x10: _FakeACL([sender])}
    helper._send_packet = AsyncMock(return_value=True)
    return helper


@pytest.mark.asyncio
async def test_two_cli_replies_in_one_second_differ():
    """[fails pre-fix] getCurrentTimeUnique: identical replies in one second
    would otherwise be one packet and the second dropped as a duplicate."""
    helper = _cli_helper()
    stamps = []

    def _datagram(**kwargs):
        stamps.append(int.from_bytes(kwargs["plaintext"][:4], "little"))
        return SimpleNamespace(path=bytearray(), path_len=0)

    original = SimpleNamespace(
        payload=bytearray([0x10, 0x99]),
        get_route_type=lambda: 1,
        decrypted={"sender_timestamp": 1},
    )
    with (
        patch("openhop_core.protocol.PacketBuilder.create_datagram", side_effect=_datagram),
        patch("repeater.handler_helpers.text.asyncio.sleep", new_callable=AsyncMock),
        patch("repeater.handler_helpers.text.time.time", return_value=4000.5),
    ):
        for _ in range(2):
            await helper._send_cli_reply(
                original_packet=original,
                reply_text="OK",
                handler_info={"identity": _FakeId(bytes([0x10]) + b"i" * 31)},
            )

    assert stamps == [4000, 4001]


@pytest.mark.asyncio
async def test_flooded_cli_reply_keeps_the_request_scope_and_hash_width():
    """[fails pre-fix] sendFloodReply(reply, delay, packet->getPathHashSize())."""
    helper = _cli_helper()
    request = SimpleNamespace(
        path_len=0x41,  # 2-byte hashes, one hop
        payload=bytearray([0x10, 0x99]),
        decrypted={"sender_timestamp": 1},
        get_route_type=lambda: 1,
    )
    reply = MagicMock()
    reply.path = bytearray()

    with (
        patch("openhop_core.protocol.PacketBuilder.create_datagram", return_value=reply),
        patch("repeater.handler_helpers.text.asyncio.sleep", new_callable=AsyncMock),
        patch("openhop_core.protocol.region_map.apply_reply_scope") as scope,
    ):
        await helper._send_cli_reply(
            original_packet=request,
            reply_text="OK",
            handler_info={"identity": _FakeId(bytes([0x10]) + b"i" * 31)},
        )

    reply.apply_path_hash_mode.assert_called_once_with(1, mark_applied=True)
    scope.assert_called_once_with(reply, request)


@pytest.mark.asyncio
async def test_cli_reply_bumped_past_the_command_stamp_stays_unique():
    """[fails pre-fix] The bump past the command's timestamp is what is sent,
    so it is what the next reply must exceed."""
    helper = _cli_helper()
    stamps = []

    def _datagram(**kwargs):
        stamps.append(int.from_bytes(kwargs["plaintext"][:4], "little"))
        return SimpleNamespace(path=bytearray(), path_len=0)

    with (
        patch("openhop_core.protocol.PacketBuilder.create_datagram", side_effect=_datagram),
        patch("repeater.handler_helpers.text.asyncio.sleep", new_callable=AsyncMock),
        patch("repeater.handler_helpers.text.time.time", return_value=4000.0),
    ):
        for command_stamp in (4000, 4002):
            await helper._send_cli_reply(
                original_packet=SimpleNamespace(
                    payload=bytearray([0x10, 0x99]),
                    get_route_type=lambda: 1,
                    decrypted={"sender_timestamp": command_stamp},
                ),
                reply_text="OK",
                handler_info={"identity": _FakeId(bytes([0x10]) + b"i" * 31)},
            )

    assert len(set(stamps)) == 2


@pytest.mark.asyncio
async def test_a_failed_insert_does_not_use_up_the_posting_limit():
    """[fails pre-fix] Ten failed inserts, then storage recovers in the same
    minute: the resend is stored."""
    from .test_handler_helpers_room_server import _make_room_server

    room = _make_room_server()
    room.db.insert_room_message.return_value = None
    for _ in range(10):
        assert await room.add_post(b"A" * 32, "hi", 1) is False
    room.db.insert_room_message.return_value = 7
    assert await room.add_post(b"A" * 32, "hi", 1) is True


def _keep_alive_room(applied=True):
    from .test_handler_helpers_room_server import _FakeClient, _make_room_server

    room = _make_room_server()
    room.db.upsert_client_sync.return_value = applied
    client = _FakeClient(b"C" * 32, out_path=b"\xaa", out_path_len=1)
    return room, client


@pytest.mark.asyncio
async def test_keep_alive_not_applied_is_not_acknowledged():
    """[fails pre-fix] An ACK tells the client its cursor was taken."""
    room, client = _keep_alive_room(applied=False)
    room.handle_keep_alive(client, 42, (30).to_bytes(4, "little"))
    await asyncio.sleep(0.6)
    room.packet_injector.assert_not_awaited()
    assert room._keep_alive_acks == {}


@pytest.mark.asyncio
async def test_a_newer_keep_alive_replaces_the_waiting_ack():
    """[fails pre-fix] Waiting KEEP_ALIVE ACKs stay one per client."""
    room, client = _keep_alive_room()
    for stamp in range(5):
        room.handle_keep_alive(client, 40 + stamp, bytes(4))
    assert len(room._keep_alive_acks) == 1
    await asyncio.sleep(0.6)
    assert room.packet_injector.await_count == 1
    await room.stop()


def test_failed_af_or_dutycycle_save_keeps_the_previous_budget():
    """[fails pre-fix] The config is saved from the live dict."""
    from .test_meshcore_1_19_cli import _cli, _run

    for command in ("set af 9", "set dutycycle 10"):
        cli, cfg = _cli()
        cfg["duty_cycle"] = {"max_airtime_per_minute": 3600}
        cli.config_manager.save_to_file.return_value = False
        assert _run(cli, command) == "Error: Failed to save config"
        assert cfg["duty_cycle"]["max_airtime_per_minute"] == 3600


def test_status_reads_the_sampled_noise_floor_not_the_modem():
    """[fails pre-fix] A KISS modem's noise-floor command can block the loop."""
    from .test_meshcore_1_19_status import _helper, _status_engine

    engine = _status_engine(get_cached_noise_floor=lambda: -97)
    helper = _helper(engine)
    helper.radio.get_noise_floor = MagicMock(side_effect=AssertionError("blocking call"))
    import struct

    data = bytes(helper._handle_get_status(None, 0, b"", hash_byte=1))
    assert struct.unpack_from("<h", data, 4)[0] == -97
