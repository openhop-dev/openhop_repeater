"""Revocation reaches existing connections without real network or radio I/O."""

import io
from datetime import datetime, timezone
from types import SimpleNamespace

import cherrypy
import jwt
import pytest
from wsgiref.util import setup_testing_defaults

from repeater.authentication import admin_credential_state
from repeater.data_acquisition.sqlite_handler import SQLiteHandler
from repeater.data_acquisition import websocket_handler as packets
from repeater.web import companion_ws_proxy as proxy
from repeater.web.auth.api_tokens import APITokenManager
from repeater.web.auth.cherrypy_tool import register_require_auth_tool
from repeater.web.auth.jwt_handler import JWTHandler


@pytest.fixture(params=["password_rotation", "jwt_expiry", "api_key_revocation"])
def authorization(request, tmp_path, monkeypatch):
    config = {"repeater": {"security": {"admin_password": "initial-test"}}}
    secret = "synthetic-live-auth-test-secret-32-bytes"
    handler = JWTHandler(secret, credential_state=lambda: admin_credential_state(config))
    db = SQLiteHandler(tmp_path)
    manager = APITokenManager(db, secret)
    token_id, api_key = manager.create_token("live-test")
    token = (
        api_key
        if request.param == "api_key_revocation"
        else handler.create_jwt("admin", "live-test")
    )
    monkeypatch.setitem(cherrypy.config, "jwt_handler", handler)
    monkeypatch.setitem(cherrypy.config, "token_manager", manager)

    def revoke():
        if request.param == "password_rotation":
            config["repeater"]["security"]["admin_password"] = "new-test"
        elif request.param == "api_key_revocation":
            assert manager.revoke_token(token_id)
        else:
            monkeypatch.setattr(
                jwt.api_jwt,
                "datetime",
                SimpleNamespace(now=lambda **_: datetime(2035, 1, 1, tzinfo=timezone.utc)),
            )

    yield SimpleNamespace(token=token, api_key=request.param == "api_key_revocation", revoke=revoke)
    db._local.conn.close()


class PacketSocket(packets.PacketWebSocket):
    def __init__(self, token):
        self.environ = {"QUERY_STRING": "token=" + token}
        self.sent, self.closes = [], []

    def send(self, value, **kwargs):
        self.sent.append(value)

    def close(self, **kwargs):
        self.closes.append(kwargs)


@pytest.mark.parametrize("broadcast", [packets.broadcast_packet, packets.broadcast_stats])
def test_existing_packet_socket_stops_after_revocation(authorization, broadcast):
    ws = PacketSocket(authorization.token)
    try:
        ws.opened()
        broadcast({"before": True})
        assert len(ws.sent) == 1
        authorization.revoke()
        broadcast({"after": True})
        assert len(ws.sent) == 1 and ws.closes
        assert ws not in packets._connected_clients
    finally:
        packets._connected_clients.discard(ws)


def test_packet_socket_stops_replying_after_revocation(authorization):
    ws = PacketSocket(authorization.token)
    try:
        ws.opened()
        ws.received_message('{"type":"ping"}')
        assert len(ws.sent) == 1
        authorization.revoke()
        ws.received_message('{"type":"ping"}')
        assert len(ws.sent) == 1 and ws.closes
    finally:
        packets._connected_clients.discard(ws)


class TCPSink:
    def __init__(self):
        self.sent, self.closed = [], False
        self.shutdown_called = False

    def settimeout(self, timeout):
        self.timeout = timeout

    def connect(self, endpoint):
        pass

    def sendall(self, value):
        self.sent.append(value)

    def shutdown(self, how):
        self.shutdown_called = True

    def close(self):
        self.closed = True


@pytest.fixture
def companion(authorization, monkeypatch):
    ws = object.__new__(proxy.CompanionFrameWebSocket)
    ws.environ = {"QUERY_STRING": "token=" + authorization.token + "&companion_name=test"}
    sent, closes = [], []
    ws.send = lambda data, **kwargs: sent.append(data)
    ws.close = lambda **kwargs: closes.append(kwargs)
    ws._resolve_tcp_endpoint = lambda name: ("127.0.0.1", 1)
    tcp = TCPSink()
    monkeypatch.setattr(proxy.socket, "socket", lambda *args, **kwargs: tcp)
    monkeypatch.setattr(
        proxy.threading, "Thread", lambda **kwargs: SimpleNamespace(start=lambda: None)
    )
    ws.opened()
    assert not closes
    return SimpleNamespace(ws=ws, tcp=tcp, sent=sent, closes=closes)


def test_existing_companion_socket_stops_commands_after_revocation(authorization, companion):
    companion.ws.received_message(SimpleNamespace(data=b"before"))
    assert companion.tcp.sent == [b"before"]
    authorization.revoke()
    companion.ws.received_message(SimpleNamespace(data=b"after"))
    assert companion.tcp.sent == [b"before"]
    assert companion.tcp.shutdown_called and companion.closes


def test_companion_does_not_deliver_data_received_during_revocation(authorization, companion):
    def receive(size):
        authorization.revoke()
        return b"after"

    companion.tcp.recv = receive
    # Bound the old reader as well, so a failing regression never loops.
    companion.ws.send = lambda data, **kwargs: (
        companion.sent.append(data),
        setattr(companion.ws, "_closing", True),
    )
    companion.ws._tcp_to_ws()
    assert not companion.sent
    assert companion.tcp.closed and companion.closes


def test_idle_companion_rechecks_after_a_read_timeout(authorization, companion):
    reads = []

    def receive(size):
        reads.append(True)
        if len(reads) == 2:
            authorization.revoke()
        assert len(reads) <= 2, "revoked idle connection kept reading"
        raise proxy.socket.timeout()

    assert companion.tcp.timeout is not None and companion.tcp.timeout > 0
    companion.tcp.recv = receive
    companion.ws._tcp_to_ws()
    assert len(reads) == 2
    assert not companion.sent and companion.tcp.closed and companion.closes


def test_streaming_http_response_stops_after_revocation(authorization):
    register_require_auth_tool()
    closed = []
    bodies = []

    class Root:
        @cherrypy.expose
        def events(self):
            cherrypy.response.stream = True

            def body():
                try:
                    yield b"before"
                    yield b"after"
                finally:
                    closed.append(True)

            iterator = body()
            bodies.append(iterator)  # Cleanup must not depend on garbage collection.
            return iterator

    app = cherrypy.Application(Root(), config={"/": {"tools.require_auth.on": True}})
    environ = {}
    setup_testing_defaults(environ)
    environ.update(
        PATH_INFO="/events",
        QUERY_STRING="" if authorization.api_key else "token=" + authorization.token,
        **{"wsgi.input": io.BytesIO()},
    )
    if authorization.api_key:
        environ["HTTP_X_API_KEY"] = authorization.token
    responses = []
    stream = app(environ, lambda status, headers, exc_info=None: responses.append(status))
    try:
        assert next(stream) == b"before"
        assert responses == ["200 OK"]
        authorization.revoke()
        assert list(stream) == []
        assert closed == [True]
    finally:
        stream.close()


def test_streaming_http_response_closes_source_on_disconnect(authorization):
    register_require_auth_tool()
    closed, bodies = [], []

    class Root:
        @cherrypy.expose
        def events(self):
            cherrypy.response.stream = True

            def body():
                try:
                    yield b"before"
                    yield b"after"
                finally:
                    closed.append(True)

            iterator = body()
            bodies.append(iterator)
            return iterator

    app = cherrypy.Application(Root(), config={"/": {"tools.require_auth.on": True}})
    environ = {}
    setup_testing_defaults(environ)
    environ.update(
        PATH_INFO="/events",
        QUERY_STRING="" if authorization.api_key else "token=" + authorization.token,
        **{"wsgi.input": io.BytesIO()},
    )
    if authorization.api_key:
        environ["HTTP_X_API_KEY"] = authorization.token
    stream = app(environ, lambda status, headers, exc_info=None: None)
    try:
        assert next(stream) == b"before"
    finally:
        stream.close()
    assert closed == [True]
