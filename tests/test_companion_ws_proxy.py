from types import SimpleNamespace
from unittest.mock import MagicMock

import cherrypy
import pytest
from ws4py.messaging import BinaryMessage, TextMessage

from repeater.web import companion_ws_proxy as proxy


@pytest.fixture
def cp_cfg(monkeypatch):
    cfg = {}
    monkeypatch.setattr(cherrypy, "config", cfg, raising=False)
    return cfg


def _ws(query_string, api_key=None):
    ws = object.__new__(proxy.CompanionFrameWebSocket)
    ws.environ = {"QUERY_STRING": query_string}
    if api_key is not None:
        ws.environ["HTTP_X_API_KEY"] = api_key
    ws.close = MagicMock()
    ws.send = MagicMock()
    ws._teardown = MagicMock()
    # Mechanical send/teardown tests construct an already-admitted socket.
    ws._authorization = SimpleNamespace(valid=lambda: True)
    return ws


def test_opened_rejects_missing_jwt_handler(cp_cfg):
    ws = _ws("token=t&companion_name=c1")
    ws.opened()
    ws.close.assert_called_once_with(code=1011, reason="server configuration error")


def test_opened_rejects_missing_token(cp_cfg):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: {"sub": "u"})
    ws = _ws("companion_name=c1")
    ws.opened()
    ws.close.assert_called_once_with(code=1008, reason="unauthorized")


def test_opened_rejects_invalid_token(cp_cfg):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: None)
    ws = _ws("token=t&companion_name=c1")
    ws.opened()
    ws.close.assert_called_once_with(code=1008, reason="unauthorized")


def test_opened_accepts_api_key_header(cp_cfg, monkeypatch):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: None)
    cp_cfg["token_manager"] = SimpleNamespace(
        verify_token=lambda t: {"name": "waev"} if t == "k" else None
    )
    ws = _ws("companion_name=c1", api_key="k")
    ws._resolve_tcp_endpoint = MagicMock(return_value=("127.0.0.1", 5000))
    fake_socket = MagicMock()
    monkeypatch.setattr(proxy.socket, "socket", lambda *_args, **_kwargs: fake_socket)
    monkeypatch.setattr(proxy.threading, "Thread", lambda **_kw: MagicMock())

    ws.opened()

    ws.close.assert_not_called()
    assert ws._companion_name == "c1"


def test_opened_accepts_api_token_in_query_like_packet_ws(cp_cfg, monkeypatch):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: None)
    cp_cfg["token_manager"] = SimpleNamespace(verify_token=lambda _t: {"name": "waev"})
    ws = _ws("token=k&companion_name=c1")
    ws._resolve_tcp_endpoint = MagicMock(return_value=("127.0.0.1", 5000))
    fake_socket = MagicMock()
    monkeypatch.setattr(proxy.socket, "socket", lambda *_args, **_kwargs: fake_socket)
    monkeypatch.setattr(proxy.threading, "Thread", lambda **_kw: MagicMock())

    ws.opened()

    ws.close.assert_not_called()


@pytest.fixture
def browser(cp_cfg):
    verify = MagicMock(side_effect=lambda t: {"sub": "u"} if t == "t" else None)
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=verify)
    cp_cfg["token_manager"] = SimpleNamespace(
        verify_token=lambda t: {"name": "u"} if t == "k" else None
    )
    ws = _ws("companion_name=c1")
    del ws._teardown
    ws.protocols = ["openhop.auth"]
    ws._resolve_tcp_endpoint = MagicMock(return_value=None)
    return ws


def test_auth_subprotocol_rejects_invalid_first_message(browser):
    # Valid upgrade credentials must not override an invalid first message.
    browser.environ = {"QUERY_STRING": "token=t&companion_name=c1", "HTTP_X_API_KEY": "k"}
    browser.opened()
    browser.opened()  # ws4py opens a socket twice after an in-process HTTP restart
    browser.close.assert_not_called()
    browser._resolve_tcp_endpoint.assert_not_called()

    browser.received_message(TextMessage("bad"))
    browser._reader.join(2)
    browser.close.assert_called_once_with(code=1008, reason="unauthorized")
    assert browser._closing
    browser.opened()  # a later callback must not replay the first message
    browser.close.assert_called_once()
    browser._resolve_tcp_endpoint.assert_not_called()


def test_auth_subprotocol_never_treats_binary_frames_as_a_token(cp_cfg, browser):
    browser.opened()
    browser.close.assert_not_called()
    browser.received_message(BinaryMessage(b"t"))
    browser.close.assert_called_once_with(code=1008, reason="unauthorized")
    cp_cfg["jwt_handler"].verify_jwt.assert_not_called()


def test_auth_subprotocol_drops_socket_without_first_message(browser, monkeypatch):
    browser.sock = MagicMock()
    monkeypatch.setattr(proxy.threading.Thread, "start", lambda _: None)
    browser.opened()
    browser.close.assert_not_called()
    with proxy.auth._awaiting_lock:
        proxy.auth._awaiting[browser] = 0
    # The deadline holds even when the message beats the timeout thread.
    browser.received_message(TextMessage("t"))
    browser._resolve_tcp_endpoint.assert_not_called()
    proxy.auth._drop_overdue()
    browser.sock.shutdown.assert_called_once_with(proxy.socket.SHUT_RDWR)
    # ws4py's reader then reports the socket closed, and its descriptor is released.
    browser.closed(1006, "Going away")
    browser.sock.close.assert_called_once_with()

    browser.received_message(TextMessage("t"))
    browser._resolve_tcp_endpoint.assert_not_called()


def test_auth_subprotocol_releases_slot_on_setup_error(browser, monkeypatch):
    slots = proxy.threading.BoundedSemaphore(1)
    browser._resolve_tcp_endpoint = MagicMock(side_effect=RuntimeError)
    browser.opened()
    browser.close.assert_not_called()
    monkeypatch.setattr(proxy.auth, "_connecting", slots)
    browser.received_message(TextMessage("t"))
    browser._reader.join(2)
    browser.close.assert_called_once_with(code=1011, reason="connection setup failed")
    assert slots.acquire(blocking=False)


@pytest.mark.parametrize("stop", ["disconnect", "revoke", "overflow"])
def test_auth_subprotocol_discards_pending_frames(stop, cp_cfg, browser, monkeypatch, caplog):
    browser.server_terminated = False
    browser._resolve_tcp_endpoint = lambda _: ("127.0.0.1", 5000)
    dialing, release = proxy.threading.Event(), proxy.threading.Event()
    tcp = MagicMock()

    def connect(_):
        dialing.set()
        assert release.wait(4)

    tcp.connect.side_effect = connect
    tcp.recv.return_value = b""
    monkeypatch.setattr(proxy.socket, "socket", lambda *_: tcp)

    browser.opened()
    browser.close.assert_not_called()
    browser.received_message(TextMessage("t"))
    try:
        assert dialing.wait(2)
        browser.received_message(SimpleNamespace(data=b"first"))
        if stop == "disconnect":
            browser.closed(1000)
        elif stop == "revoke":
            cp_cfg.clear()
        else:
            browser.received_message(SimpleNamespace(data=bytes(4096)))
    finally:
        release.set()
        browser._reader.join(2)
    tcp.sendall.assert_not_called()
    tcp.close.assert_called_once()
    if stop == "overflow":
        assert browser.close.call_args.kwargs["code"] == 1009
        assert "rejected: too much pending data" in caplog.text
    else:
        browser.close.assert_called_once()


def test_opened_rejects_unknown_api_key(cp_cfg, caplog):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: None)
    cp_cfg["token_manager"] = SimpleNamespace(verify_token=lambda _t: None)
    ws = _ws("companion_name=c1", api_key="bad")
    ws.opened()
    ws.close.assert_called_once_with(code=1008, reason="unauthorized")
    assert "rejected: invalid token" in caplog.text


def test_opened_rejects_api_key_without_token_manager(cp_cfg):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: None)
    ws = _ws("companion_name=c1", api_key="k")
    ws.opened()
    ws.close.assert_called_once_with(code=1008, reason="unauthorized")


def test_opened_rejects_missing_companion_name(cp_cfg):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: {"sub": "u"})
    ws = _ws("token=t")
    ws.opened()
    ws.close.assert_called_once_with(code=1008, reason="missing companion_name")


def test_opened_rejects_missing_companion_endpoint(cp_cfg):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: {"sub": "u"})
    ws = _ws("token=t&companion_name=c1")
    ws._resolve_tcp_endpoint = MagicMock(return_value=None)
    ws.opened()
    ws.close.assert_called_once_with(code=1008, reason="companion not found")


def test_opened_tcp_connect_failure(cp_cfg, monkeypatch):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: {"sub": "u"})
    ws = _ws("token=t&companion_name=c1")
    ws._resolve_tcp_endpoint = MagicMock(return_value=("127.0.0.1", 5000))

    fake_socket = MagicMock()
    fake_socket.connect.side_effect = RuntimeError("nope")
    monkeypatch.setattr(proxy.socket, "socket", lambda *_args, **_kwargs: fake_socket)

    ws.opened()
    ws.close.assert_called_once_with(code=1011, reason="TCP connect failed")


def test_opened_success_starts_reader_thread(cp_cfg, monkeypatch):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: {"sub": "u"})
    ws = _ws("token=t&companion_name=c1")
    ws._resolve_tcp_endpoint = MagicMock(return_value=("127.0.0.1", 5000))

    fake_socket = MagicMock()
    monkeypatch.setattr(proxy.socket, "socket", lambda *_args, **_kwargs: fake_socket)

    thread_started = {"started": False}

    class _T:
        def __init__(self, *args, **kwargs):
            self.args = args
            self.kwargs = kwargs

        def start(self):
            thread_started["started"] = True

    monkeypatch.setattr(proxy.threading, "Thread", _T)

    ws.opened()
    assert ws._closing is False
    assert ws._companion_name == "c1"
    assert thread_started["started"] is True


def test_resolve_tcp_endpoint_paths(monkeypatch):
    ws = _ws("token=t")

    # no daemon
    proxy.set_daemon(None)
    assert ws._resolve_tcp_endpoint("c1") is None

    # daemon missing identity manager
    proxy.set_daemon(SimpleNamespace(companion_bridges={1: object()}, config={}))
    assert ws._resolve_tcp_endpoint("c1") is None

    # daemon with empty bridges
    daemon = SimpleNamespace(
        identity_manager=SimpleNamespace(
            get_identities_by_type=lambda _t: [
                ("c1", SimpleNamespace(get_public_key=lambda: b"\x01"), {})
            ]
        ),
        companion_bridges={},
        config={"identities": {"companions": []}},
    )
    proxy.set_daemon(daemon)
    assert ws._resolve_tcp_endpoint("c1") is None

    # found in identity+bridge and in config, bind 0.0.0.0 => loopback
    daemon = SimpleNamespace(
        identity_manager=SimpleNamespace(
            get_identities_by_type=lambda _t: [
                ("c1", SimpleNamespace(get_public_key=lambda: b"\x01"), {})
            ]
        ),
        companion_bridges={1: object()},
        config={
            "identities": {
                "companions": [
                    {"name": "c1", "settings": {"tcp_port": 6000, "bind_address": "0.0.0.0"}}
                ]
            }
        },
    )
    proxy.set_daemon(daemon)
    assert ws._resolve_tcp_endpoint("c1") == ("127.0.0.1", 6000)

    # found bridge but missing in config
    daemon.config = {"identities": {"companions": []}}
    assert ws._resolve_tcp_endpoint("c1") is None


def test_received_message_and_closed_paths():
    ws = _ws("token=t")
    ws._closing = False
    ws._tcp = MagicMock()

    ws.received_message(SimpleNamespace(data="abc"))
    ws._tcp.sendall.assert_called_once_with(b"abc")

    ws._tcp.sendall.side_effect = RuntimeError("sendfail")
    ws.received_message(SimpleNamespace(data=b"x"))
    ws._teardown.assert_called_once()

    ws.closed(1000, "done")
    assert ws._teardown.call_count == 2


def test_closed_releases_the_old_companion_connection(cp_cfg, monkeypatch):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: {"sub": "u"})
    reading = proxy.threading.Event()

    class ReaderSocket(proxy.socket.socket):
        def recv(self, size):
            reading.set()
            return super().recv(size)

    def connect():
        ws = _ws("token=t&companion_name=c1")
        del ws._teardown
        ws._resolve_tcp_endpoint = MagicMock(return_value=server.getsockname())
        ws.opened()
        peer, _ = server.accept()
        peer.settimeout(2)
        return ws, peer

    with proxy.socket.create_server(("127.0.0.1", 0)) as server:
        server.settimeout(2)
        monkeypatch.setattr(proxy.socket, "socket", ReaderSocket)
        old, first = connect()
        with first:
            assert reading.wait(2)
            tcp = old._tcp
            new, second = connect()
            with second:
                old.closed(1000, "renewal")
                # Both ends must be done before the reader's 5 s timeout.
                assert first.recv(1) == b""
                old._reader.join(2)
                assert not old._reader.is_alive()
                assert tcp.fileno() == -1
                old.close.assert_called_once_with()

                # The replacement still carries binary traffic both ways.
                delivered = proxy.threading.Event()
                new.send.side_effect = lambda *args, **kwargs: delivered.set()
                second.sendall(b"\x80")
                assert delivered.wait(2)
                new.send.assert_called_once_with(b"\x80", binary=True)
                new.received_message(SimpleNamespace(data=b"\xff"))
                assert second.recv(1) == b"\xff"
                new.close.assert_not_called()
                new.closed(1000, "done")
                new._reader.join(2)
                assert not new._reader.is_alive()


def test_tcp_to_ws_and_teardown():
    ws = _ws("token=t")
    ws._teardown = MagicMock()
    ws._companion_name = "c1"
    ws._closing = False

    tcp = MagicMock()
    tcp.recv.side_effect = [b"a", b""]
    ws._tcp = tcp
    ws._tcp_to_ws()
    ws.send.assert_called_once_with(b"a", binary=True)
    ws._teardown.assert_called_once()

    # teardown wakes the reader and closes the websocket when active
    ws2 = _ws("token=t")
    ws2._closing = False
    ws2._companion_name = "c2"
    tcp_ref = MagicMock()
    ws2._tcp = tcp_ref
    ws2._teardown = proxy.CompanionFrameWebSocket._teardown.__get__(
        ws2, proxy.CompanionFrameWebSocket
    )
    ws2._teardown()
    tcp_ref.shutdown.assert_called_once_with(proxy.socket.SHUT_RDWR)
    tcp_ref.close.assert_not_called()
    ws2.close.assert_called_once()
