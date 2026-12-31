"""Exercise browser packet authentication and both WebSocket upgrades."""

import json
import queue
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import MagicMock

import cherrypy
import pytest
from ws4py.messaging import BinaryMessage, TextMessage

from repeater.data_acquisition import websocket_handler as packets


@pytest.fixture
def client(monkeypatch):
    def jwt(token):
        return {"sub": "operator", "client_id": "test"} if token == "jwt" else None

    source = SimpleNamespace(recent_packets=[], storage=SimpleNamespace(websocket_available=True))
    manager = SimpleNamespace(verify_token=lambda t: {"name": "reader"} if t == "key" else None)
    handler = SimpleNamespace(verify_jwt=MagicMock(wraps=jwt))
    monkeypatch.setitem(cherrypy.config, "jwt_handler", handler)
    monkeypatch.setitem(cherrypy.config, "token_manager", manager)
    monkeypatch.setitem(cherrypy.config, "packet_source", source)
    ws = packets.PacketWebSocket(None, protocols=["openhop.auth"], environ={})
    ws.send = MagicMock()
    ws.close = MagicMock()
    yield ws
    ws.closed(1000)
    if getattr(ws, "_reader", None) and ws._reader.is_alive():
        ws._reader.join(2)
        assert not ws._reader.is_alive()


@pytest.mark.parametrize(
    "first", [TextMessage("bad"), TextMessage(""), BinaryMessage(b"jwt"), TextMessage("x" * 8193)]
)
def test_first_message_replaces_upgrade_credentials(client, first, caplog):
    client.environ = {"QUERY_STRING": "token=jwt", "HTTP_X_API_KEY": "key"}
    client.opened()
    packets.broadcast_packet({"seq": 0})
    client.send.assert_not_called()
    client.received_message(first)
    if hasattr(client, "_reader"):
        client._reader.join(2)
    client.received_message(TextMessage("jwt"))
    client.opened()
    client.close.assert_called_once_with(code=1008, reason="unauthorized")
    assert "PacketWebSocket rejected" in caplog.text
    assert client not in packets._connected_clients


@pytest.mark.parametrize("client_id", ["test", "other"])
def test_negotiated_session_checks_client_id(client, client_id, monkeypatch, caplog):
    client.environ = {"QUERY_STRING": f"client_id={client_id}"}
    client.opened()
    client.close.assert_not_called()
    # ws4py clears the message as soon as received_message returns.
    monkeypatch.setattr(threading.Thread, "start", lambda _: None)
    client._drain = MagicMock()  # Stop at ready when running the worker inline.
    message = TextMessage("jwt")
    client.received_message(message)
    message.data = None
    client._reader.run()
    cherrypy.config["jwt_handler"].verify_jwt.assert_called_once_with("jwt")
    if client_id == "test":
        client.close.assert_not_called()
        assert json.loads(client.send.call_args.args[0])["type"] == "ready"
    else:
        client.send.assert_not_called()
        client.close.assert_called_once_with(code=1008, reason="unauthorized")
        assert "rejected: client_id mismatch" in caplog.text


def _login(client, token="jwt"):
    client.opened()
    client.close.assert_not_called()
    client.received_message(TextMessage(token))


@pytest.mark.parametrize("stop", ["disconnect", "shutdown"])
def test_disconnect_during_api_key_lookup(client, stop):
    entered, release = threading.Event(), threading.Event()

    def lookup(_):
        entered.set()
        assert release.wait(4)
        return {"name": "reader"}

    cherrypy.config["token_manager"].verify_token = lookup
    _login(client, "key")
    try:
        assert entered.wait(2)
        client.received_message(TextMessage('{"type":"ping"}'))
        if stop == "shutdown":
            packets.shutdown_websocket()
        else:
            client.closed(1000)
    finally:
        release.set()
        client._reader.join(2)
    assert client not in packets._connected_clients
    client.send.assert_not_called()


@contextmanager
def _hold_write(client, held):
    writes, release = queue.Queue(), threading.Event()

    def write(message):
        kind = json.loads(message)["type"]
        writes.put(kind)
        if kind == held:
            assert release.wait(5)

    client.send.side_effect = write
    _login(client)
    with ThreadPoolExecutor(2) as pool:
        try:
            assert writes.get(timeout=2) == "ready"
            if held == "stats":
                pool.submit(packets.broadcast_stats, {"system_stats": {"uptime_seconds": 1}})
                assert writes.get(timeout=2) == "stats"
            yield pool
        finally:
            release.set()
    client._reader.join(2)
    assert not client._reader.is_alive()


@pytest.mark.parametrize("held", ["ready", "stats"])
def test_slow_packet_client_does_not_hold_writer_or_dispatcher(client, held):
    with _hold_write(client, held) as pool:
        # ws4py dispatches all readers serially. Storage broadcasts on its sole writer.
        pool.submit(client.received_message, TextMessage('{"type":"pong"}')).result(1)
        pool.submit(client.received_message, TextMessage('{"type":"ping"}')).result(1)
        pool.submit(packets.broadcast_packet, {"seq": 1}).result(1)
        cherrypy.config.pop("jwt_handler")
    client.close.assert_called_once_with(code=1008, reason="unauthorized")
    assert client.send.call_count == (1 if held == "ready" else 2)


def test_slow_packet_client_disconnects_on_overflow(client):
    client.sock = MagicMock()
    with _hold_write(client, "ready"):
        for seq in range(64):
            packets.broadcast_packet({"seq": seq})
        assert client in packets._connected_clients
        assert client._outbox.qsize() == 64
        client.sock.shutdown.assert_not_called()
        packets.broadcast_packet({"seq": 64})
        client.sock.shutdown.assert_called_once()
        assert client not in packets._connected_clients
    client.closed(1006)
    client.sock.close.assert_called_once()
    client.send.assert_called_once()


@pytest.mark.parametrize("failed", ["ready", "packet"])
def test_failed_send_disconnects_packet_client(client, failed):
    # The socket timeout can expire long before 64 messages are waiting.
    client.sock = MagicMock()
    sent = queue.Queue()

    def write(message):
        kind = json.loads(message)["type"]
        sent.put(kind)
        if kind == failed:
            raise TimeoutError("timed out")

    client.send.side_effect = write
    _login(client)
    assert sent.get(timeout=2) == "ready"
    packets.broadcast_packet({"seq": 1})
    client._reader.join(2)
    assert not client._reader.is_alive()
    client.sock.shutdown.assert_called_once()
    assert client not in packets._connected_clients


def test_packet_feed_and_dashboard_share_the_stats_beat(client):
    from repeater.data_acquisition.storage_collector import StorageCollector

    frames = queue.Queue()
    client.send = frames.put
    _login(client)
    assert json.loads(frames.get(timeout=2))["type"] == "ready"
    source = cherrypy.config["packet_source"]
    source.uptime_seconds, source.rx_count = 100, 42
    collector = object.__new__(StorageCollector)
    collector._stats_stop_event = MagicMock()
    collector._stats_stop_event.wait.side_effect = [False, True, False, True]
    collector._ws_stats_broadcast_interval_sec = 5
    collector._stats_broadcast_seq = 0
    collector.sqlite_handler = MagicMock()
    collector.sqlite_handler.get_packet_stats.return_value = {"total_packets": 9}
    collector.repeater_handler = source
    collector.config = {}
    collector._last_noise_floor_dbm = -95
    collector.advert_stats_getter = collector.modem_status_getter = None
    collector.websocket_has_connected_clients = packets.has_connected_clients
    collector.websocket_broadcast_stats = packets.broadcast_stats

    collector._stats_broadcast_loop()
    collector.sqlite_handler.get_packet_stats.assert_not_called()
    vitals = json.loads(frames.get(timeout=2))
    assert vitals["data"] == {
        "system_stats": {"uptime_seconds": 100, "rx_count": 42, "noise_floor_dbm": -95}
    }

    dashboard = packets.PacketWebSocket(None, environ={"HTTP_X_API_KEY": "key"})
    dashboard_frames = []
    dashboard.send = dashboard_frames.append
    dashboard.opened()
    try:
        collector._stats_broadcast_loop()
        data = json.loads(dashboard_frames.pop())["data"]
        assert data["packet_stats"]["total_packets"] == 9
        assert "password_storage" in data["system_stats"]
        assert "rx_count" not in data["system_stats"]
        assert json.loads(frames.get(timeout=2)) == vitals
        # A dashboard can join after the collector checks for subscribers.
        collector._broadcast_stats_once(dashboard=False)
        assert json.loads(dashboard_frames.pop())["data"]["system_stats"]["mode"] == "forward"
    finally:
        dashboard.closed(1000)

    collector._broadcast_stats_once()
    collector.sqlite_handler.get_packet_stats.assert_called_once()


@pytest.mark.parametrize("route", ["packets", "companion_frame?companion_name=c1"])
def test_browser_socket_on_stats_server(tmp_path, unused_tcp_port, route):
    # CherryPy and ws4py share process-wide state. Start a clean server for each route.
    script = r"""
import json, queue, secrets, socket, sys, threading
from types import SimpleNamespace
from urllib.request import Request, urlopen
from ws4py.client.threadedclient import WebSocketClient
from repeater.web import http_server as hs
from repeater.data_acquisition import websocket_handler as packets

route, port = sys.argv[2], int(sys.argv[3])
config = {"repeater": {"security": {"jwt_secret": secrets.token_hex(32)}},
          "storage": {"storage_dir": sys.argv[1]}}
source = SimpleNamespace(storage=None, recent_packets=[])
daemon = SimpleNamespace(repeater_handler=source, config=config)
if route != "packets":
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(4)
    settings = {"tcp_port": listener.getsockname()[1], "bind_address": "127.0.0.1"}
    config["identities"] = {"companions": [{"name": "c1", "settings": settings}]}
    daemon.identity_manager = SimpleNamespace(get_identities_by_type=lambda _type: [
        ("c1", SimpleNamespace(get_public_key=lambda: b"\x01"), {})])
    daemon.companion_bridges = {1: object()}

server = hs.HTTPStatsServer(host="127.0.0.1", port=port, config=config,
    stats_getter=lambda: {"recent_packets": source.recent_packets}, daemon_instance=daemon)
entered, release = threading.Event(), threading.Event()
class Client(WebSocketClient):
    def received_message(self, message):
        self.events.put(json.loads(str(message)) if route == "packets" else message.data.decode())
    def closed(self, code, reason=None):
        self.events.put(code)
def connect(blocked_key=None):
    ws = Client(f"ws://127.0.0.1:{port}/ws/{route}", protocols=["openhop.auth"])
    ws.events = queue.Queue()
    ws.connect()
    assert ws.protocols == [b"openhop.auth"]
    if blocked_key is not None:
        ws.send(blocked_key)
        assert entered.wait(4)
    return ws

try:
    server.start()
    token = server.jwt_handler.create_jwt("admin", "test")
    token_id, key = server.token_manager.create_token("test")
    if route == "packets":
        request = Request(f"http://127.0.0.1:{port}/api/stats", headers={"Authorization": "Bearer " + token})
        with urlopen(request, timeout=5) as response:
            assert "packet_ws_protocol" not in json.load(response)
        source.storage = SimpleNamespace(websocket_available=True)
        with urlopen(request, timeout=5) as response:
            assert json.load(response)["packet_ws_protocol"] == "openhop.auth"
        ws = connect()
        source.recent_packets.append({"seq": 1})
        ws.send(token)
        ready = {"type":"ready", "data":{"recent_packets":[{"seq":1}]}}
        assert ws.events.get(timeout=4) == ready
        packets.broadcast_packet({"seq":2})
        assert ws.events.get(timeout=4) == {"type":"packet","data":{"seq":2}}

        # An API token lookup can wait on SQLite. The first client must still get a reply.
        verify = server.token_manager.verify_token
        def held(key):
            entered.set()
            assert release.wait(10)
            return verify(key)
        server.token_manager.verify_token = held
        slow = connect(blocked_key=key)
        ws.send('{"type":"ping"}')
        assert ws.events.get(timeout=4) == {"type":"pong"}
        release.set()
        assert slow.events.get(timeout=4) == ready
        assert server.token_manager.revoke_token(token_id)
        packets.broadcast_packet({"seq":3})
        assert slow.events.get(timeout=4) == 1008
        assert ws.events.get(timeout=4) == {"type":"packet","data":{"seq":3}}
    else:
        ws = connect()
        ws.send(token)
        peer, _ = listener.accept()
        peer.settimeout(4)
        silent = connect()
        assert silent.events.get(timeout=14) == 1006
        # Hold the second dial. ws4py must still process the first client's frame.
        original = socket.socket.connect
        def delayed(sock, address):
            if address == listener.getsockname():
                entered.set()
                assert release.wait(10)
            return original(sock, address)
        socket.socket.connect = delayed
        slow = connect(blocked_key=key)
        slow.send(b"\x01", binary=True)
        slow.send(b"\x02", binary=True)
        ws.send(b"\x80", binary=True)
        assert peer.recv(1) == b"\x80"
        peer.sendall(b"ok")
        assert ws.events.get(timeout=4) == "ok"
        release.set()
        second, _ = listener.accept()
        second.settimeout(4)
        with second.makefile("rb") as stream:
            assert stream.read(2) == b"\x01\x02"
finally:
    release.set()
    server.stop()
"""
    args = [sys.executable, "-c", script, str(tmp_path), route, str(unused_tcp_port)]
    subprocess.run(args, check=True, timeout=30)
