"""
WebSocket proxy for the companion frame protocol.

Bridges browser WebSocket to the companion TCP frame server.
Raw byte pipe — no parsing, all protocol logic lives in the client.

A browser cannot set a header on a WebSocket, and a reverse proxy logs the URL
of the upgrade. A client that offers the ``openhop.auth`` subprotocol therefore
sends its JWT or API token as the first message, not in ``?token=``; what follows
is piped as usual, and a socket that sends none within AUTH_TIMEOUT is dropped.
The reply to the upgrade names ``openhop.auth``. A Repeater without this support
names no subprotocol, so a browser sees an empty ``ws.protocol``, or a socket
that never opens, and must send nothing.
"""

import logging
import socket
import threading
import time
from urllib.parse import parse_qs

import cherrypy
from ws4py.websocket import WebSocket

from .auth.live import LiveAuthorization

logger = logging.getLogger("CompanionWSProxy")

AUTH_SUBPROTOCOL = "openhop.auth"
# Seconds a socket that offered AUTH_SUBPROTOCOL may wait before its first message
AUTH_TIMEOUT = 10.0

# Sockets still waiting for that message, oldest first, with their deadlines.
# One thread drops the overdue ones; it ends when no socket is waiting.
_awaiting = {}
_awaiting_lock = threading.Lock()
_dropping = False

# Set by http_server.py before CherryPy starts
_daemon = None


def set_daemon(instance):
    global _daemon
    _daemon = instance


def _drop_overdue():
    global _dropping
    while True:
        with _awaiting_lock:
            if not _awaiting:
                _dropping = False
                return
            ws, deadline = next(iter(_awaiting.items()))
            wait = deadline - time.monotonic()
            if wait <= 0:
                del _awaiting[ws]
        if wait > 0:
            time.sleep(wait)
            continue
        logger.warning("Connection dropped: no token received")
        try:
            # Not a close frame: the write could block this thread, and ws4py never
            # calls closed() once a peer answers one. This ends the read that ws4py
            # polls, so its own thread terminates the socket.
            ws.sock.shutdown(socket.SHUT_RDWR)
        except Exception as exc:
            logger.debug(f"Dropping a socket without a token failed: {exc}")


class CompanionFrameWebSocket(WebSocket):
    def opened(self):
        """Authenticate, resolve companion, open TCP socket, start reader."""
        global _dropping
        # JWT or API-token auth — same pattern as PacketWebSocket
        jwt_handler = cherrypy.config.get("jwt_handler")
        token_manager = cherrypy.config.get("token_manager")

        qs = ""
        if hasattr(self, "environ"):
            qs = self.environ.get("QUERY_STRING", "")

        params = parse_qs(qs)
        token = params.get("token", [None])[0]
        companion_name = params.get("companion_name", [None])[0]

        api_key = self.environ.get("HTTP_X_API_KEY", "") if hasattr(self, "environ") else ""

        if not jwt_handler:
            logger.warning("Connection rejected: no JWT handler configured")
            self.close(code=1011, reason="server configuration error")
            return

        if AUTH_SUBPROTOCOL in (getattr(self, "protocols", None) or []):
            # The token is the first message; nothing is resolved until it arrives.
            if getattr(self, "_first_message", None) is None:
                self._first_message = None
                with _awaiting_lock:
                    _awaiting.setdefault(self, time.monotonic() + AUTH_TIMEOUT)
                    if not _dropping:
                        threading.Thread(
                            target=_drop_overdue, daemon=True, name="ws-auth-timeout"
                        ).start()
                        _dropping = True
                return
            token = self._first_message

        if not token and not api_key:
            logger.warning("Connection rejected: missing token")
            self.close(code=1008, reason="unauthorized")
            return

        user = None
        if token:
            try:
                payload = jwt_handler.verify_jwt(token)
                if payload:
                    user = payload.get("sub", "unknown")
                    self._authorization = LiveAuthorization("jwt", token)
            except Exception as e:
                logger.warning(f"Auth error: {e}")

        if user is None:
            api_token = api_key or token
            if api_token and token_manager:
                try:
                    token_info = token_manager.verify_token(api_token)
                    if token_info:
                        user = f"api_token:{token_info.get('name', 'unknown')}"
                        self._authorization = LiveAuthorization("api_token", api_token)
                except Exception as e:
                    logger.warning(f"API key auth error: {e}")

        if user is None:
            logger.warning("Connection rejected: invalid token")
            self.close(code=1008, reason="unauthorized")
            return

        if not companion_name:
            logger.warning("Connection rejected: missing companion_name")
            self.close(code=1008, reason="missing companion_name")
            return

        # Resolve companion TCP port + bind address from config
        resolved = self._resolve_tcp_endpoint(companion_name)
        if resolved is None:
            logger.warning(f"Connection rejected: companion '{companion_name}' not found")
            self.close(code=1008, reason="companion not found")
            return

        tcp_host, tcp_port = resolved

        # Open TCP socket to the companion frame server
        try:
            self._tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._tcp.settimeout(5.0)
            self._tcp.connect((tcp_host, tcp_port))
            # Retain the bounded read timeout so idle sessions recheck authority.
            logger.debug(f"TCP connected to {tcp_host}:{tcp_port} for '{companion_name}'")
        except Exception as e:
            logger.error(f"TCP connect failed for '{companion_name}' {tcp_host}:{tcp_port}: {e}")
            self._tcp = None
            self.close(code=1011, reason="TCP connect failed")
            return

        self._closing = False
        self._companion_name = companion_name
        self._reader = threading.Thread(
            target=self._tcp_to_ws, daemon=True, name=f"ws-tcp-{companion_name}"
        )
        self._reader.start()

        logger.info(
            f"Companion WS opened: user={user}, companion={companion_name}, tcp={tcp_host}:{tcp_port}"
        )

    def received_message(self, message):
        """WS → TCP"""
        if getattr(self, "_first_message", "") is None:
            with _awaiting_lock:
                if _awaiting.pop(self, None) is None:
                    return  # overdue: the socket is being dropped
            data = message.data
            self._first_message = data.decode("latin-1") if isinstance(data, bytes) else data
            self.opened()
            return
        tcp = getattr(self, "_tcp", None)
        if tcp is None or getattr(self, "_closing", True):
            return
        if not self._authorized():
            return
        try:
            data = message.data
            if isinstance(data, str):
                data = data.encode("latin-1")
            tcp.sendall(data)
        except Exception as e:
            name = getattr(self, "_companion_name", "?")
            logger.warning(f"WS→TCP send failed for '{name}': {e}")
            self._teardown()

    def closed(self, code, reason=None):
        name = getattr(self, "_companion_name", "?")
        logger.info(f"Companion WS closed: companion={name}, code={code}, reason={reason}")
        with _awaiting_lock:
            _awaiting.pop(self, None)
        if getattr(self, "_first_message", "") is None and self.sock:
            # ws4py gives up before close() when its shutdown() fails, as it does
            # on a socket already shut down, and would leave the descriptor open.
            try:
                self.sock.close()
            except Exception as exc:
                logger.debug(f"WS proxy socket close failed: {exc}")
        self._teardown()

    # ── internal ─────────────────────────────────────────────────────────

    def _authorized(self):
        authorization = getattr(self, "_authorization", None)
        if authorization is not None and authorization.valid():
            return True
        self._teardown()
        return False

    def _resolve_tcp_endpoint(self, companion_name):
        """Look up companion TCP host + port from daemon config.

        Returns ``(host, port)`` tuple or ``None`` if the companion can't be
        resolved.  When ``bind_address`` is ``0.0.0.0`` (all interfaces) we
        connect via ``127.0.0.1``; otherwise we use the configured address.
        """
        if not _daemon:
            logger.warning("_resolve_tcp_endpoint: daemon not set")
            return None

        identity_manager = getattr(_daemon, "identity_manager", None)
        bridges = getattr(_daemon, "companion_bridges", {})

        if not identity_manager:
            logger.warning("_resolve_tcp_endpoint: no identity_manager")
            return None
        if not bridges:
            logger.warning("_resolve_tcp_endpoint: no companion_bridges (dict empty or missing)")
            return None

        # Find the companion identity by name and verify its bridge is running
        found = False
        for name, identity, _cfg in identity_manager.get_identities_by_type("companion"):
            if name == companion_name:
                h = identity.get_public_key()[0]
                if h in bridges:
                    found = True
                else:
                    logger.warning(
                        f"_resolve_tcp_endpoint: companion '{companion_name}' identity found "
                        f"(hash=0x{h:02x}) but no bridge registered for that hash. "
                        f"Known bridge hashes: {[f'0x{k:02x}' for k in bridges.keys()]}"
                    )
                break
        else:
            # Loop completed without finding the name
            known = [n for n, _, _ in identity_manager.get_identities_by_type("companion")]
            logger.warning(
                f"_resolve_tcp_endpoint: companion '{companion_name}' not in identity_manager. "
                f"Known companions: {known}"
            )

        if not found:
            return None

        # Look up TCP port + bind address from config
        companions = _daemon.config.get("identities", {}).get("companions") or []
        for entry in companions:
            if entry.get("name") == companion_name:
                settings = entry.get("settings") or {}
                port = settings.get("tcp_port", 5000)
                bind = settings.get("bind_address", "0.0.0.0")  # nosec B104
                # 0.0.0.0 = all interfaces — connect via loopback
                host = "127.0.0.1" if bind == "0.0.0.0" else bind  # nosec B104
                logger.debug(f"_resolve_tcp_endpoint: '{companion_name}' → {host}:{port}")
                return (host, port)

        logger.warning(
            f"_resolve_tcp_endpoint: '{companion_name}' found in identity_manager but missing from config"
        )
        return None

    def _tcp_to_ws(self):
        """TCP → WS reader loop"""
        name = getattr(self, "_companion_name", "?")
        tcp = getattr(self, "_tcp", None)
        if tcp is None:
            return
        try:
            while not getattr(self, "_closing", True):
                if not self._authorized():
                    return
                try:
                    data = tcp.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    logger.info(f"TCP→WS: frame server closed connection for '{name}'")
                    break
                if not self._authorized():
                    return
                try:
                    self.send(data, binary=True)
                except Exception as e:
                    logger.warning(f"TCP→WS: WS send failed for '{name}': {e}")
                    break
        except OSError as e:
            # Socket error (connection reset, etc.) — normal during teardown
            if not getattr(self, "_closing", True):
                logger.warning(f"TCP→WS: socket error for '{name}': {e}")
        except Exception as e:
            logger.warning(f"TCP→WS: unexpected error for '{name}': {e}")
        finally:
            self._teardown()

    def _teardown(self):
        if getattr(self, "_closing", True):
            return
        self._closing = True

        name = getattr(self, "_companion_name", "?")
        logger.debug(f"Tearing down WS proxy for '{name}'")

        tcp = getattr(self, "_tcp", None)
        if tcp:
            try:
                tcp.close()
            except Exception as exc:
                logger.debug(f"WS proxy TCP close failed for {name!r}: {exc}")
            self._tcp = None

        try:
            self.close()
        except Exception as exc:
            logger.debug(f"WS proxy close failed for {name!r}: {exc}")
