"""End-to-end: repeater ACL role -> the bytes a MeshCore client actually reads.

The login reply is 13 bytes; byte 6 is the legacy is_admin flag and byte 7 is
the ACL permissions byte. A stock companion forwards both verbatim into
PUSH_CODE_LOGIN_SUCCESS, and modern clients derive the displayed role from
byte 7 with ``(perms & 3) == 3``. openhop_repeater issue #388 was exactly this
pair disagreeing: byte 6 said admin while byte 7 decoded as read-write.

These tests drive the real openhop_core LoginServerHandler with the real
repeater ACL as its authenticate callback, then decrypt the reply and assert
the wire bytes.
"""

import struct
import time

import pytest
from openhop_core.node.handlers.login_server import LoginServerHandler
from openhop_core.protocol import CryptoUtils, Identity, LocalIdentity, Packet
from openhop_core.protocol.constants import (
    PAYLOAD_TYPE_ANON_REQ,
    PAYLOAD_TYPE_RESPONSE,
    ROUTE_TYPE_FLOOD,
)

from openhop_core.protocol.acl_conformance import OUTBOUND

from repeater.handler_helpers.acl import ACL

ROOM_CFG = {
    "type": "room_server",
    "settings": {"admin_password": "room-admin", "guest_password": "room-guest"},
}

# How each conformance vector's (server_type, credential) is produced here.
# The ACL is built with these passwords; "" exercises allow_read_only.
CREDENTIALS = {
    ("repeater", "admin_password"): ("rpt-admin", None),
    ("repeater", "guest_password"): ("rpt-guest", None),
    ("repeater", "blank_read_only"): ("", None),
    ("room_server", "admin_password"): ("room-admin", ROOM_CFG),
    ("room_server", "guest_password"): ("room-guest", ROOM_CFG),
}


def _build_login_packet(
    client: LocalIdentity, server: LocalIdentity, password: str, *, room: bool = False
) -> Packet:
    """Build an ANON_REQ login packet the way a client does.

    Repeater format is ``timestamp(4) + password + NUL``; a room server inserts
    a 4-byte ``sync_since`` before the password (firmware reads it at data[8]).
    """
    server_id = Identity(server.get_public_key())
    shared_secret = server_id.calc_shared_secret(client.get_private_key())
    plaintext = struct.pack("<I", int(time.time()))
    if room:
        plaintext += struct.pack("<I", 0)  # sync_since
    plaintext += password.encode("utf-8") + b"\x00"
    encrypted = CryptoUtils.encrypt_then_mac(shared_secret[:16], shared_secret, plaintext)

    payload = bytes([server.get_public_key()[0]]) + client.get_public_key() + encrypted
    pkt = Packet()
    pkt.header = (PAYLOAD_TYPE_ANON_REQ << 2) | ROUTE_TYPE_FLOOD
    pkt.payload = bytearray(payload)
    pkt.payload_len = len(payload)
    pkt.path = bytearray()
    pkt.path_len = 0
    return pkt


async def _login_reply(
    acl: ACL, password: str, *, room_config: dict = None, async_check=False
) -> bytes:
    """Run a real login through the ACL + handler and return the 13 reply bytes."""
    server = LocalIdentity()
    client = LocalIdentity()

    def authenticate(client_identity, shared_secret, password_, timestamp, sync_since=None):
        authenticate = acl.authenticate_client_async if async_check else acl.authenticate_client
        return authenticate(
            client_identity=client_identity,
            shared_secret=shared_secret,
            password=password_,
            timestamp=timestamp,
            sync_since=sync_since,
            target_identity_name="node",
            target_identity_config=room_config or {},
        )

    sent = []
    handler = LoginServerHandler(
        local_identity=server,
        log_fn=lambda _msg: None,
        authenticate_callback=authenticate,
        is_room_server=bool(room_config),
    )
    handler.set_send_packet_callback(lambda pkt, *a, **kw: sent.append(pkt))

    await handler(_build_login_packet(client, server, password, room=bool(room_config)))
    assert sent, "handler sent no login response"

    shared_secret = Identity(client.get_public_key()).calc_shared_secret(server.get_private_key())
    plaintext = CryptoUtils.mac_then_decrypt(
        shared_secret[:16], shared_secret, bytes(sent[0].payload[2:])
    )
    # PATH return envelope: path_len(1) + path(0) + extra_type(1) + reply(13)
    assert plaintext[0] == 0
    assert plaintext[1] & 0x0F == PAYLOAD_TYPE_RESPONSE
    return plaintext[2:15]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "server_type, credential, admin_code, permissions",
    OUTBOUND,
    ids=[f"{srv}-{cred}" for srv, cred, _, _ in OUTBOUND],
)
async def test_outbound_conformance_vectors(server_type, credential, admin_code, permissions):
    """The real ACL plus the real core handler must emit the literal bytes.

    This is the only place both halves of the fix meet, and the expectations
    are literals from openhop_core.protocol.acl_conformance rather than
    PERM_ACL_* — a symbolic assertion would follow the constants if they ever
    drift away from the mesh again, which is exactly how #388 stayed hidden.
    """
    password, room_config = CREDENTIALS[(server_type, credential)]
    acl = ACL(
        admin_password="rpt-admin",
        guest_password="rpt-guest",
        allow_read_only=True,
    )
    reply = await _login_reply(acl, password, room_config=room_config)

    assert reply[6] == admin_code
    assert reply[7] == permissions


@pytest.mark.asyncio
async def test_admin_is_role_three_not_the_0x02_bit():
    """The single assertion that would have caught #388.

    A stock client computes (perms & 3) == 3. Our admin used to be 0x02, which
    that expression reads as READ_WRITE.
    """
    acl = ACL(admin_password="rpt-admin", guest_password="rpt-guest")
    reply = await _login_reply(acl, "rpt-admin")

    assert reply[7] & 0x03 == 3
    assert reply[7] != 0x02


@pytest.mark.asyncio
@pytest.mark.parametrize("password,role", [("rpt-admin", 3), ("rpt-ro", 1), ("rpt-guest", 0)])
async def test_hashed_credentials_keep_the_actual_meshcore_wire_roles(password, role):
    from repeater.passwords import hash_password

    acl = ACL(
        admin_password=hash_password("rpt-admin"),
        guest_password=hash_password("rpt-guest"),
        ro_password=hash_password("rpt-ro"),
    )
    reply = await _login_reply(acl, password, async_check=True)
    assert reply[7] == role
    assert reply[6] == (1 if role == 3 else 0)


@pytest.mark.asyncio
async def test_hashed_room_guest_is_not_shadowed_by_an_unused_readonly_password():
    from repeater.passwords import hash_password

    room_config = {
        "type": "room_server",
        "settings": {
            "admin_password": hash_password("room-admin"),
            "guest_password": hash_password("room-guest"),
        },
    }
    reply = await _login_reply(
        ACL(ro_password=hash_password("room-guest")),
        "room-guest",
        room_config=room_config,
        async_check=True,
    )
    assert reply[7] == 2 and reply[6] == 0


@pytest.mark.asyncio
async def test_a_blank_login_to_an_open_room_replies_read_write():
    """Firmware's room compares a blank login with an empty guest_password.

    The match grants READ_WRITE before allow_read_only is consulted, so an open
    room can be posted to. The reply byte is what the client's post path checks.
    """
    open_room = {"type": "room_server", "settings": {"admin_password": "room-admin"}}
    acl = ACL(admin_password="unused", guest_password="unused", allow_read_only=True)
    reply = await _login_reply(acl, "", room_config=open_room)

    assert reply[6] == 0
    assert reply[7] == 0x02


@pytest.mark.asyncio
async def test_repeater_and_room_guests_get_different_roles():
    """The split is observable on the wire, not just in our own vocabulary.

    GUEST and READ_WRITE were both 0x01 before, so these two logins were
    indistinguishable to every client.
    """
    rpt = await _login_reply(
        ACL(admin_password="rpt-admin", guest_password="rpt-guest"), "rpt-guest"
    )
    room = await _login_reply(ACL(), "room-guest", room_config=ROOM_CFG)

    assert rpt[7] == 0x00
    assert room[7] == 0x02
    assert rpt[7] != room[7]
