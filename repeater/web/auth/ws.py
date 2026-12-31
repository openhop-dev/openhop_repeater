"""First-message authentication for the packet and Companion WebSockets."""

import logging
import socket
import threading
import time
from urllib.parse import parse_qs

import cherrypy

from .live import LiveAuthorization

logger = logging.getLogger("WebSocket")

AUTH_SUBPROTOCOL = "openhop.auth"
AUTH_TIMEOUT = 10.0  # seconds to send the first message

# Match the default HTTP pool. Only setup holds a slot, never the session.
_connecting = threading.BoundedSemaphore(8)

# Insertion order is deadline order. One worker serves all waiting sockets.
_awaiting = {}
_awaiting_lock = threading.Lock()
_dropping = False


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
        disconnect(ws)


def disconnect(ws):
    # Wake ws4py's reader. Sending a close frame could block the caller.
    sock = getattr(ws, "sock", None)
    if sock is not None:
        ws._aborted = True
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError as exc:
            logger.debug(f"Socket shutdown failed: {exc}")


def packet_source():
    # The HTTP server can stay up after storage failed to start. Without
    # the storage writer there are no packets to push.
    source = cherrypy.config.get("packet_source")
    storage = getattr(source, "storage", None)
    if getattr(storage, "websocket_available", False):
        return source


def wait_for_token(ws):
    global _dropping
    if AUTH_SUBPROTOCOL not in (getattr(ws, "protocols", None) or ()):
        return False
    with _awaiting_lock:
        # ws4py may call opened twice after an in-process HTTP restart.
        if hasattr(ws, "_waiting_for_token"):
            return True
        if not _dropping:
            threading.Thread(target=_drop_overdue, daemon=True, name="ws-auth-timeout").start()
            _dropping = True
        ws._waiting_for_token = True
        _awaiting[ws] = time.monotonic() + AUTH_TIMEOUT
        return True


def refuse(ws, why, code=1008, reason="unauthorized"):
    # Both routes log here, so name the socket.
    logger.warning(f"{type(ws).__name__} rejected: {why}")
    ws.close(code=code, reason=reason)


def start_auth(ws, message, on_ready):
    """Take the first message once. ws4py dispatches all clients on one thread,
    so token lookup, the TCP dial and the packet snapshot run off that thread.
    """
    with _awaiting_lock:
        deadline = _awaiting.get(ws)
        if deadline is None or time.monotonic() >= deadline:
            return  # leave expired sockets to the timeout worker
        del _awaiting[ws]
        ws._waiting_for_token = False
    if not message.is_text or not 0 < len(message.data) <= 8192:
        refuse(ws, "first message is not a token")
        return
    # WebSocket.process clears message.data when received_message returns.
    token = str(message)
    if not _connecting.acquire(blocking=False):
        refuse(ws, "too many logins at once", 1011, "server busy")
        return

    def run():
        try:
            if not ws._connect(token):
                ws._closing = True
                return
        except Exception as e:
            ws._closing = True
            refuse(ws, f"setup failed: {e}", 1011, "connection setup failed")
            return
        finally:
            _connecting.release()
        on_ready()

    try:
        ws._reader = threading.Thread(target=run, daemon=True, name="ws-auth")
        ws._reader.start()
    except RuntimeError as e:
        _connecting.release()
        refuse(ws, str(e), 1011, "server busy")


def cancel_wait(ws):
    if getattr(ws, "_waiting_for_token", False):
        with _awaiting_lock:
            _awaiting.pop(ws, None)
    # ws4py can skip close() if a second shutdown raises.
    if getattr(ws, "_aborted", False) and ws.sock:
        try:
            ws.sock.close()
        except OSError:
            logger.debug("Failed to close a disconnected socket")


def authenticate(ws, token, *, check_client_id=False):
    """Return the upgrade parameters on success, None on failure."""
    if not cherrypy.config.get("jwt_handler"):
        refuse(ws, "no JWT handler configured", 1011, "server configuration error")
        return None

    environ = getattr(ws, "environ", None) or {}
    params = parse_qs(environ.get("QUERY_STRING", ""))
    api_key = token
    if token is None:  # Only legacy clients may use upgrade credentials.
        token = params.get("token", [None])[0]
        api_key = environ.get("HTTP_X_API_KEY") or token

    if token:
        jwt = LiveAuthorization("jwt", token)
        payload = jwt.verify()
        if payload:
            client_id = params.get("client_id", [None])[0]
            bound_id = payload.get("client_id")
            if check_client_id and client_id and bound_id and bound_id != client_id:
                refuse(ws, "client_id mismatch")
                return None
            ws.user = payload.get("sub", "unknown")
            ws._authorization = jwt
            return params

    if api_key:
        key = LiveAuthorization("api_token", api_key)
        info = key.verify()
        if info:
            ws.user = f"api_token:{info.get('name', 'unknown')}"
            ws._authorization = key
            return params
    refuse(ws, "invalid token" if api_key else "missing token")
    return None
