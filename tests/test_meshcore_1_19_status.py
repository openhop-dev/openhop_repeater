"""MeshCore 1.19 status parity: error flags, queue length, clear stats, rooms."""

import asyncio
import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from openhop_core.node.handlers.protocol_request import (
    REQ_TYPE_GET_NEIGHBOURS,
    REQ_TYPE_GET_STATUS,
    REQ_TYPE_KEEP_ALIVE,
)
from openhop_core.protocol import LocalIdentity
from openhop_core.protocol.constants import ERR_EVENT_DIAG1
from openhop_core.protocol.crypto import CryptoUtils

from repeater.handler_helpers.acl import ClientInfo
from repeater.handler_helpers.mesh_cli import MeshCLI
from repeater.handler_helpers.protocol_request import ProtocolRequestHelper
from repeater.handler_helpers.room_server import RoomServer

from .test_handler_helpers_path_protocol_text import _status_engine, _status_radio


def _helper(engine=None, room=None):
    return ProtocolRequestHelper(
        identity_manager=MagicMock(),
        packet_injector=AsyncMock(),
        radio=_status_radio(),
        engine=engine or _status_engine(),
        room_server_lookup=(lambda h: room) if room is not None else None,
    )


def test_error_flags_are_sticky_per_identity():
    helper = _helper()
    helper.note_error_event(0xAA, ERR_EVENT_DIAG1)

    mine = bytes(helper._handle_get_status(None, 0, b"", hash_byte=0xAA))
    other = bytes(helper._handle_get_status(None, 0, b"", hash_byte=0xBB))

    assert struct.unpack_from("<H", mine, 40)[0] == ERR_EVENT_DIAG1
    assert struct.unpack_from("<H", other, 40)[0] == 0


def test_queue_length_comes_from_the_engine():
    helper = _helper(_status_engine(pending_tx_count=3))
    data = bytes(helper._handle_get_status(None, 0, b"", hash_byte=1))
    assert struct.unpack_from("<H", data, 2)[0] == 3


def test_clear_stats_restarts_counters_and_flags_for_one_identity():
    engine = _status_engine()
    helper = _helper(engine)
    helper.note_error_event(1, ERR_EVENT_DIAG1)

    assert helper.clear_stats(1) is True
    engine.rx_count += 4
    engine.flood_dup_count += 2

    mine = bytes(helper._handle_get_status(None, 0, b"", hash_byte=1))
    other = bytes(helper._handle_get_status(None, 0, b"", hash_byte=2))

    assert struct.unpack_from("<I", mine, 8)[0] == 4  # n_packets_recv since clear
    assert struct.unpack_from("<H", mine, 46)[0] == 2  # n_flood_dups since clear
    assert struct.unpack_from("<H", mine, 40)[0] == 0  # err flags cleared
    assert struct.unpack_from("<I", other, 8)[0] == 11  # 7 + 4, untouched
    # Air time and uptime are not reset (firmware clearStats keeps them).
    assert struct.unpack_from("<I", mine, 16)[0] == 9


def test_room_status_is_the_52_byte_server_stats():
    room = SimpleNamespace(num_posted=0x10005, num_post_pushes=9)
    data = bytes(_helper(room=room)._handle_get_status(None, 0, b"", hash_byte=1, room=True))

    assert len(data) == 52
    assert struct.unpack_from("<HH", data, 48) == (5, 9)  # uint16 counters wrap


def _register(helper, identity_type):
    identity = LocalIdentity()
    hash_byte = identity.get_public_key()[0]
    helper.acl_dict = {hash_byte: MagicMock(get_all_clients=lambda: [])}
    helper.register_identity("x", identity, identity_type=identity_type)
    return helper.handlers[hash_byte]["handler"], hash_byte


def test_room_registers_room_handlers_and_replay_mode():
    helper = _helper()
    handler, _ = _register(helper, "room_server")
    assert handler.replay_mode == "room"
    assert handler.on_request_accepted is not None
    assert REQ_TYPE_KEEP_ALIVE in handler.request_handlers
    assert REQ_TYPE_GET_NEIGHBOURS not in handler.request_handlers

    handler, _ = _register(_helper(), "repeater")
    assert handler.replay_mode == "repeater"
    assert handler.on_request_accepted is None
    assert REQ_TYPE_GET_STATUS in handler.request_handlers


def test_room_access_list_has_admins_only():
    admin = ClientInfo(LocalIdentity(), permissions=0x03)
    member = ClientInfo(LocalIdentity(), permissions=0x02)
    acl = SimpleNamespace(get_all_clients=lambda: [admin, member])
    handler = _helper()._make_handle_get_access_list(acl, admins_only=True)

    out = handler(admin, 0, b"\x00\x00")
    assert out == admin.id.get_public_key()[:6] + bytes([0x03])


def test_accepted_room_request_resets_push_failures():
    room = MagicMock()
    helper = _helper(room=room)
    client = ClientInfo(LocalIdentity())
    helper._on_room_request_accepted(1, client, 100)
    room.reset_push_failures.assert_called_once_with(client.id.get_public_key())


def _room(db=None):
    room = RoomServer.__new__(RoomServer)
    room.room_hash = 0x42
    room.room_name = "r"
    room.db = db or MagicMock()
    room.packet_injector = AsyncMock()
    room._keep_alive_acks = {}
    room._activity_written = {}
    return room


@pytest.mark.asyncio
async def test_direct_keep_alive_acks_with_the_unsynced_count():
    db = MagicMock()
    db.get_first_room_post_timestamp_in_second.return_value = 1000.4
    db.get_client_sync.return_value = {"sync_since": 0}
    db.get_unsynced_count.return_value = 3
    room = _room(db)
    client = ClientInfo(LocalIdentity())
    client.out_path_len = 1
    client.out_path = bytearray(b"\x7a")
    since = struct.pack("<I", 1000)

    room.handle_keep_alive(client, 5555, since)
    await asyncio.sleep(0.6)

    kwargs = db.upsert_client_sync.call_args.kwargs
    assert kwargs["pending_ack_crc"] == 0
    assert kwargs["sync_since"] == 1000.4  # the stored post the client means
    packet = room.packet_injector.await_args.args[0]
    expected = CryptoUtils.sha256(
        struct.pack("<I", 5555) + bytes([REQ_TYPE_KEEP_ALIVE]) + since + client.id.get_public_key()
    )[:4]
    assert bytes(packet.payload) == expected + bytes([3])
    assert bytes(packet.path) == b"\x7a"


@pytest.mark.asyncio
async def test_keep_alive_without_a_path_updates_state_but_sends_nothing():
    room = _room()
    client = ClientInfo(LocalIdentity())
    room.handle_keep_alive(client, 1, b"")
    await asyncio.sleep(0.6)
    room.db.upsert_client_sync.assert_called_once()
    assert "sync_since" not in room.db.upsert_client_sync.call_args.kwargs
    room.packet_injector.assert_not_awaited()


def test_flood_keep_alive_is_ignored():
    room = MagicMock()
    helper = _helper(room=room)
    flood = SimpleNamespace(is_route_direct=lambda: False)
    assert helper._handle_room_keep_alive(None, 1, b"", packet=flood, hash_byte=1) is None
    room.handle_keep_alive.assert_not_called()


def test_clear_stats_cli_reply():
    cli = MeshCLI.__new__(MeshCLI)
    cli.clear_stats_callback = None
    assert cli._cmd_clear_stats() == "Error: stats unavailable"
    cli.clear_stats_callback = MagicMock(return_value=True)
    assert cli._cmd_clear_stats() == "(OK - stats reset)"


@pytest.mark.asyncio
async def test_engine_counts_scheduled_transmissions():
    from repeater.engine import RepeaterHandler

    engine = RepeaterHandler.__new__(RepeaterHandler)
    engine.pending_tx_count = 0
    task = asyncio.get_running_loop().create_task(asyncio.sleep(10))
    engine.pending_tx_count += 1
    task.add_done_callback(engine._tx_task_done)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0)  # done callbacks run on the next loop pass
    assert engine.pending_tx_count == 0
