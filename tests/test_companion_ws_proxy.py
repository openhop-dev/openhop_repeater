import json
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import cherrypy
import pytest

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


def test_auth_subprotocol_rejects_invalid_first_message(cp_cfg, monkeypatch):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda t: {"sub": "u"} if t == "t" else None)
    cp_cfg["token_manager"] = SimpleNamespace(
        verify_token=lambda t: {"name": "u"} if t == "k" else None
    )
    # A negotiated first message is authoritative even with valid upgrade credentials.
    ws = _ws("token=t&companion_name=c1", api_key="k")
    ws.protocols = ["openhop.auth"]
    ws._resolve_tcp_endpoint = MagicMock(return_value=None)
    monkeypatch.setattr(proxy, "_dropping", True, raising=False)

    ws.opened()
    ws.opened()  # ws4py opens a socket twice after an in-process HTTP restart
    ws.close.assert_not_called()
    ws._resolve_tcp_endpoint.assert_not_called()

    ws.received_message(SimpleNamespace(data=b"bad"))
    ws.close.assert_called_once_with(code=1008, reason="unauthorized")
    ws.opened()  # a later callback must not replay the first message
    ws.close.assert_called_once()
    ws._resolve_tcp_endpoint.assert_not_called()


def test_auth_subprotocol_drops_socket_without_first_message(cp_cfg, monkeypatch):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: {"sub": "u"})
    ws = _ws("companion_name=c1")
    ws.protocols = ["openhop.auth"]
    ws.sock = MagicMock()
    ws._resolve_tcp_endpoint = MagicMock(return_value=None)
    monkeypatch.setattr(proxy, "AUTH_TIMEOUT", 0, raising=False)
    # The test is the one thread that drops overdue sockets.
    monkeypatch.setattr(proxy, "_dropping", True, raising=False)

    ws.opened()
    ws.close.assert_not_called()
    # The deadline holds even when the message beats the timeout thread.
    ws.received_message(SimpleNamespace(data=b"t"))
    ws._resolve_tcp_endpoint.assert_not_called()
    proxy._drop_overdue()
    ws.sock.shutdown.assert_called_once_with(proxy.socket.SHUT_RDWR)
    # ws4py's reader then reports the socket closed, and its descriptor is released.
    ws.closed(1006, "Going away")
    ws.sock.close.assert_called_once_with()

    ws.received_message(SimpleNamespace(data=b"t"))
    ws._resolve_tcp_endpoint.assert_not_called()


def test_auth_subprotocol_takes_token_from_first_message(tmp_path):
    script = r"""
import json, queue, socket, sys, threading
from types import SimpleNamespace
from ws4py.client.threadedclient import WebSocketClient
from repeater.web import http_server as hs
from repeater.web import companion_ws_proxy as proxy

listener = socket.create_server(("127.0.0.1", 0))
tcp_port = listener.getsockname()[1]
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
received = bytearray()
def companion():
    conn, _ = listener.accept()
    with conn:
        while data := conn.recv(4096):
            received.extend(data)
            if len(received) >= 2:
                conn.sendall(b"ok")
threading.Thread(target=companion, daemon=True).start()
config = {"repeater": {"security": {"jwt_secret": "companion-ws-test-only-secret-key"}},
          "storage": {"storage_dir": sys.argv[1]},
          "identities": {"companions": [
              {"name": "c1", "settings": {"tcp_port": tcp_port, "bind_address": "127.0.0.1"}}]}}
daemon = SimpleNamespace(
    identity_manager=SimpleNamespace(get_identities_by_type=lambda _type: [
        ("c1", SimpleNamespace(get_public_key=lambda: b"\x01"), {})]),
    companion_bridges={1: object()}, config=config)
server = hs.HTTPStatsServer(host="127.0.0.1", port=port, config=config, daemon_instance=daemon)
answers, closes = queue.Queue(), queue.Queue()
class Client(WebSocketClient):
    def received_message(self, message):
        answers.put(message.data.decode())
url = f"ws://127.0.0.1:{port}/ws/companion_frame?companion_name=c1"
proxy.AUTH_TIMEOUT = 1
try:
    server.start()
    ws = Client(url, protocols=["openhop.auth"])
    ws.connect()
    ws.send(server.jwt_handler.create_jwt("admin", "test-client"))
    silent = Client(url, protocols=["openhop.auth"])
    silent.closed = lambda code, reason=None: closes.put(code)
    silent.connect()
    dropped = closes.get(timeout=5)
    # Only the silent connection should have been dropped.
    ws.send(b"\x01\x02", binary=True)
    answer = answers.get(timeout=5)
    print(json.dumps({"protocols": [p.decode() for p in ws.protocols],
                     "answer": answer, "companion": received.hex(), "silent": dropped}))
finally:
    server.stop()
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    facts = json.loads(result.stdout.strip().splitlines()[-1])
    # The reply names the subprotocol, and the companion receives the frame, not the token.
    # A socket that sends no token is dropped (1006), not refused with a close frame.
    assert facts == {
        "protocols": ["openhop.auth"],
        "answer": "ok",
        "companion": "0102",
        "silent": 1006,
    }


def test_opened_rejects_unknown_api_key(cp_cfg):
    cp_cfg["jwt_handler"] = SimpleNamespace(verify_jwt=lambda _t: None)
    cp_cfg["token_manager"] = SimpleNamespace(verify_token=lambda _t: None)
    ws = _ws("companion_name=c1", api_key="bad")
    ws.opened()
    ws.close.assert_called_once_with(code=1008, reason="unauthorized")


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

    # teardown closes tcp and closes websocket when active
    ws2 = _ws("token=t")
    ws2._closing = False
    ws2._companion_name = "c2"
    tcp_ref = MagicMock()
    ws2._tcp = tcp_ref
    ws2._teardown = proxy.CompanionFrameWebSocket._teardown.__get__(
        ws2, proxy.CompanionFrameWebSocket
    )
    ws2._teardown()
    tcp_ref.close.assert_called_once()
    ws2.close.assert_called_once()
