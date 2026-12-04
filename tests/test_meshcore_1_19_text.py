"""MeshCore 1.19 server text path: gates, DIAG1, echo guard, reply budget."""

from types import SimpleNamespace
from unittest.mock import MagicMock

from openhop_core.protocol.constants import ERR_EVENT_DIAG1
from openhop_core.protocol.text_guard import ReplyEchoGuard

from repeater.handler_helpers.mesh_cli import CLI_REPLY_TEXT_MAX, MeshCLI, _cut_utf8_text
from repeater.handler_helpers.text import (
    CORE_ACCEPTS_TEXT_GATES,
    TXT_TYPE_CLI_DATA,
    TXT_TYPE_PLAIN,
    TXT_TYPE_SIGNED_PLAIN,
    TextHelper,
)


def _helper(client=None):
    helper = TextHelper.__new__(TextHelper)
    helper.error_event_fn = None
    helper._echo_guards = {}
    helper._client_by_pubkey = lambda _h, _pk: client
    return helper


def test_core_offers_the_text_gates():
    assert CORE_ACCEPTS_TEXT_GATES


def test_repeater_gate_admits_only_admin_supported_types():
    admin = SimpleNamespace(is_admin=lambda: True)
    guest = SimpleNamespace(is_admin=lambda: False)
    gate = _helper(admin)._make_text_gate(1, "repeater")
    assert gate(b"k", TXT_TYPE_PLAIN, b"") is True
    assert gate(b"k", TXT_TYPE_CLI_DATA, b"") is True
    assert gate(b"k", TXT_TYPE_SIGNED_PLAIN, b"") is False
    assert _helper(guest)._make_text_gate(1, "repeater")(b"k", TXT_TYPE_PLAIN, b"") is False
    assert _helper(None)._make_text_gate(1, "repeater")(b"k", TXT_TYPE_PLAIN, b"") is False


def test_room_gate_checks_only_the_type():
    gate = _helper(None)._make_text_gate(1, "room_server")
    assert gate(b"k", TXT_TYPE_PLAIN, b"") is True
    assert gate(b"k", TXT_TYPE_SIGNED_PLAIN, b"") is False


def test_invalid_text_raises_diag1_for_that_identity():
    helper = _helper()
    helper.error_event_fn = MagicMock()
    helper._note_invalid_text(0x42, b"\x01\x02", TXT_TYPE_PLAIN)
    helper.error_event_fn.assert_called_once_with(0x42, ERR_EVENT_DIAG1)


def test_echo_guard_vetoes_our_own_reply():
    guard = ReplyEchoGuard()
    reply = b"\x10\x00\x00\x00\x04> OK"
    guard.note(reply)
    assert TextHelper._is_own_reply(guard, b"k", TXT_TYPE_CLI_DATA, reply + bytes(11)) is True
    assert TextHelper._is_own_reply(guard, b"k", TXT_TYPE_CLI_DATA, b"\x11" + reply[1:]) is False


def test_cli_reply_text_is_cut_to_160_bytes_after_the_prefix():
    cli = MeshCLI.__new__(MeshCLI)
    cli._route_command = lambda command, local=False: "é" * 100  # 200 bytes
    reply = cli.handle_command(b"k", "01|ver", is_admin=True)
    assert reply.startswith("01|")
    assert len(reply[3:].encode()) == CLI_REPLY_TEXT_MAX
    # The operator's own console is not cut.
    assert len(cli.handle_command(b"k", "ver", is_admin=True, local=True).encode()) == 200


def test_cut_never_splits_a_character():
    assert _cut_utf8_text("a" + "é" * 3, 4) == "aé"
