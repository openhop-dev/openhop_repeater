"""
WebSocket handler for real-time packet updates - simple ws4py implementation
"""

import json
import logging
import queue
import threading
import time

import cherrypy
from ws4py.server.cherrypyserver import WebSocketPlugin, WebSocketTool
from ws4py.websocket import WebSocket

from repeater.web.auth import ws as auth

logger = logging.getLogger("WebSocket")

# Suppress noisy ws4py error logs for normal disconnections (ConnectionResetError, etc.)
logging.getLogger("ws4py").setLevel(logging.CRITICAL)

# Global set of connected clients
_connected_clients = set()

# Heartbeat configuration
PING_INTERVAL = 30  # seconds
_heartbeat_thread = None
_heartbeat_running = False
_websocket_plugin = None


class PacketWebSocket(WebSocket):
    _ready = False
    _outbox = None

    def opened(self):
        self.live_feed = auth.wait_for_token(self)
        if not self.live_feed:
            self._connect()

    def _connect(self, token=None):
        if auth.authenticate(self, token, check_client_id=True) is None:
            return
        if self.live_feed:
            # Same bound as Companion SSE. Register before the snapshot so
            # overlapping broadcasts queue behind ready without stalling storage.
            self._outbox = queue.Queue(maxsize=64)
        _connected_clients.add(self)
        if getattr(self, "_closing", False) or getattr(self, "server_terminated", False):
            _connected_clients.discard(self)
            return
        if self.live_feed:
            source = auth.packet_source()
            if source is None:
                _connected_clients.discard(self)
                reason = "packet stream unavailable"
                auth.refuse(self, reason, 1011, reason)
                return
            try:
                data = {"recent_packets": list(source.recent_packets)}
                self.send(json.dumps({"type": "ready", "data": data}))
            except Exception:
                _connected_clients.discard(self)
                auth.disconnect(self)
                raise
        self._ready = True
        logger.info(f"WebSocket connected ({self.user}). Total clients: {len(_connected_clients)}")
        return True

    def closed(self, code, reason=None):
        self._closing = True
        auth.cancel_wait(self)
        self._detach()
        self._authorization = None
        user = getattr(self, "user", "unknown")
        logger.info(
            f"WebSocket disconnected (user: {user}, code: {code}, reason: {reason}). Total clients: {len(_connected_clients)}"
        )

    def received_message(self, message):
        if getattr(self, "_waiting_for_token", False):
            auth.start_auth(self, message, self._drain)
            return
        if not self._ready:
            return
        try:
            data = json.loads(str(message))
        except (ValueError, TypeError):
            return
        if isinstance(data, dict) and data.get("type") == "ping":
            self._publish(json.dumps({"type": "pong"}))

    def _detach(self):
        _connected_clients.discard(self)
        if self._outbox is not None:
            self._publish(None)

    def _publish(self, message):
        if self._outbox is None:
            return self._send_authorized(message)
        try:
            self._outbox.put_nowait(message)
        except queue.Full:
            if message is not None:  # A full queue already wakes the worker on shutdown.
                _connected_clients.discard(self)
                auth.disconnect(self)

    def _drain(self):
        # Reuse the authentication worker after it releases the setup slot.
        while self in _connected_clients and (message := self._outbox.get()) is not None:
            self._send_authorized(message)

    def _send_authorized(self, message):
        try:
            authorization = self._authorization
            allowed = authorization and authorization.valid()
            if self in _connected_clients and not getattr(self, "server_terminated", False):
                if allowed:
                    self.send(message)
                    return
                self.close(code=1008, reason="unauthorized")
        except Exception as e:
            logger.error(f"WebSocket send error: {e}")
            # A timed-out send can leave half a frame on a socket that looks open.
            auth.disconnect(self)
        _connected_clients.discard(self)


def broadcast_packet(packet_data: dict):

    if not _connected_clients:
        return

    message = json.dumps({"type": "packet", "data": packet_data})

    for client in list(_connected_clients):
        client._publish(message)


def _packet_vitals(stats):
    vitals = {
        k: stats[k]
        for k in ("uptime_seconds", "noise_floor_dbm", "utilization_percent")
        if k in stats
    }
    # These count receptions since boot, unlike the dashboard's 24h SQL totals.
    source = auth.packet_source()
    for key in (
        "rx_count",
        "forwarded_count",
        "dropped_count",
        "sent_flood_count",
        "sent_direct_count",
    ):
        value = getattr(source, key, None)
        if type(value) is int and value >= 0:
            vitals[key] = value
    return vitals


def broadcast_stats(stats_data: dict):

    if not _connected_clients:
        return

    messages = {}
    vitals = stats_data.get("system_stats")
    for client in list(_connected_clients):
        live = client.live_feed
        if live and not vitals:
            continue
        if live not in messages:
            data = {"system_stats": _packet_vitals(vitals)} if live else stats_data
            messages[live] = json.dumps({"type": "stats", "data": data})
        client._publish(messages[live])


def has_connected_clients(*, dashboard_only=False) -> bool:
    if dashboard_only:
        return any(not client.live_feed for client in _connected_clients.copy())
    return bool(_connected_clients)


def _heartbeat_loop():
    """Background thread to send periodic pings to all connected clients"""
    global _heartbeat_running

    while _heartbeat_running:
        time.sleep(PING_INTERVAL)

        if not _connected_clients:
            continue

        ping_message = json.dumps({"type": "ping"})

        for client in list(_connected_clients):
            client._publish(ping_message)


def init_websocket():
    """Initialize WebSocket plugin and start heartbeat"""
    global _heartbeat_thread, _heartbeat_running, _websocket_plugin

    # Re-initialize plugin safely across CherryPy stop/start cycles.
    # ws4py's manager thread cannot be started twice, so always tear down
    # any previously subscribed plugin instance before creating a new one.
    if _websocket_plugin is not None:
        try:
            _websocket_plugin.unsubscribe()
        except Exception as e:
            logger.debug(f"WebSocket plugin unsubscribe during init failed: {e}")
        _websocket_plugin = None

    _websocket_plugin = WebSocketPlugin(cherrypy.engine)
    _websocket_plugin.subscribe()
    cherrypy.tools.websocket = WebSocketTool()

    # Start heartbeat thread
    if not _heartbeat_running:
        _heartbeat_running = True
        _heartbeat_thread = threading.Thread(target=_heartbeat_loop, daemon=True)
        _heartbeat_thread.start()
        logger.info(f"WebSocket initialized with {PING_INTERVAL}s heartbeat")
    else:
        logger.info("WebSocket initialized")


def shutdown_websocket():
    """Stop websocket heartbeat and unsubscribe plugin for clean restart."""
    global _heartbeat_running, _heartbeat_thread, _websocket_plugin

    _heartbeat_running = False
    _heartbeat_thread = None
    # A login still verifying its token must not register after shutdown.
    cherrypy.config.pop("packet_source", None)
    for client in _connected_clients.copy():
        client._detach()

    if _websocket_plugin is not None:
        try:
            _websocket_plugin.unsubscribe()
        except Exception as e:
            logger.debug(f"WebSocket plugin unsubscribe failed: {e}")
        _websocket_plugin = None
