"""
Companion Bridge REST API and SSE event stream endpoints.

Mounted as a nested CherryPy object at /api/companion/ via APIEndpoints.
Provides browser-accessible REST endpoints that proxy into the CompanionBridge
async methods, plus a Server-Sent Events stream for real-time push callbacks.
"""

import asyncio
import json
import logging
import queue
import threading
import time
from typing import Callable, Optional

import cherrypy
from openhop_core.companion.base_config import normalize_flood_scope_key
from openhop_core.companion.constants import DEFAULT_OFFLINE_QUEUE_SIZE
from openhop_core.protocol.constants import TXT_TYPE_CLI_COMMAND, TXT_TYPE_CLI_DATA

from repeater.companion.utils import (
    trim_companion_contacts_to_fit,
    validate_companion_node_name,
)

from .auth.middleware import require_auth

logger = logging.getLogger("CompanionAPI")


class CompanionAPIEndpoints:
    """REST + SSE endpoints for a companion bridge.

    CherryPy auto-mounts this at ``/api/companion/`` when assigned as
    ``APIEndpoints.companion``.  All async bridge calls are dispatched
    to the daemon's event loop via ``asyncio.run_coroutine_threadsafe``.
    """

    def __init__(self, daemon_instance=None, event_loop=None, config=None, config_manager=None):
        self.daemon_instance = daemon_instance
        self.event_loop = event_loop
        self.config = config or {}
        self.config_manager = config_manager

        http_cfg = self.config.get("http", {}) if isinstance(self.config, dict) else {}
        self._sse_queue_maxsize = max(32, int(http_cfg.get("sse_queue_maxsize", 64)))
        self._sse_keepalive_sec = max(5, int(http_cfg.get("sse_keepalive_sec", 15)))

        # SSE clients: each gets a thread-safe queue, mapped to its companion's hash
        self._sse_clients: dict[queue.Queue, str] = {}
        self._sse_lock = threading.Lock()

        # Built once per companion, then re-asserted on every stream open (see
        # _ensure_callbacks). Kept stable so re-registering is a no-op.
        self._sse_callbacks: dict[str, list[tuple[str, Callable]]] = {}

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _get_bridge(self, name: Optional[str] = None, companion_hash: Optional[int] = None):
        """Return the companion bridge, or raise 503/404 if unavailable.

        Resolution order (mirrors room-server pattern):
        1. *name* — look up via identity_manager by registered name.
        2. *companion_hash* — direct lookup in ``companion_bridges`` dict.
        3. Neither — return the first (and typically only) bridge.
        """
        if not self.daemon_instance:
            raise cherrypy.HTTPError(503, "Daemon not initialized")
        bridges = getattr(self.daemon_instance, "companion_bridges", {})
        if not bridges:
            raise cherrypy.HTTPError(503, "No companion bridges configured")

        # --- resolve by name via identity_manager (same pattern as room servers) ---
        if name is not None:
            identity_manager = getattr(self.daemon_instance, "identity_manager", None)
            if identity_manager:
                for reg_name, identity, _cfg in identity_manager.get_identities_by_type(
                    "companion"
                ):
                    if reg_name == name:
                        hash_byte = identity.get_public_key()[0]
                        bridge = bridges.get(hash_byte)
                        if bridge:
                            return bridge
            raise cherrypy.HTTPError(404, f"Companion '{name}' not found")

        # --- resolve by hash (fallback) ---
        if companion_hash is not None:
            bridge = bridges.get(companion_hash)
            if not bridge:
                msg = f"Companion 0x{companion_hash:02X} not found"  # noqa: E231
                raise cherrypy.HTTPError(404, msg)
            return bridge

        # --- default: first bridge ---
        return next(iter(bridges.values()))

    def _resolve_bridge_params(self, params) -> dict:
        """Extract optional companion name/hash from request params.

        Returns kwargs suitable for ``_get_bridge(**result)``.
        Follows the room-server convention: ``companion_name`` is the
        primary selector, ``companion_hash`` is the fallback.
        """
        name = params.get("companion_name")
        raw_hash = params.get("companion_hash")
        result: dict = {}
        if name is not None:
            result["name"] = str(name)
        elif raw_hash is not None:
            try:
                result["companion_hash"] = int(str(raw_hash), 0)
            except (ValueError, TypeError):
                raise cherrypy.HTTPError(400, "Invalid companion_hash")
        return result

    def _run_async(self, coro, timeout: float = 30.0):
        """Run an async coroutine on the daemon event loop and return result."""
        if self.event_loop is None:
            raise cherrypy.HTTPError(503, "Event loop not available")
        future = asyncio.run_coroutine_threadsafe(coro, self.event_loop)
        return future.result(timeout=timeout)

    @staticmethod
    def _success(data, **kwargs):
        result = {"success": True, "data": data}
        result.update(kwargs)
        return result

    @staticmethod
    def _packet_hash_field(result) -> dict:
        """The sent packet's hash for a send's answer, once core reports it.

        In the form the packet log keys a packet by, its first 16 hex characters
        (engine.py, _build_packet_record), so it can go straight to packet_by_hash.
        """
        packet_hash = getattr(result, "packet_hash", None)
        return {} if packet_hash is None else {"packet_hash": packet_hash.hex().upper()[:16]}

    @staticmethod
    def _error(msg):
        return {"success": False, "error": str(msg)}

    def _require_post(self):
        if cherrypy.request.method != "POST":
            cherrypy.response.headers["Allow"] = "POST"
            raise cherrypy.HTTPError(405, "Method not allowed. Use POST.")

    def _get_json_body(self) -> dict:
        """Read and parse the JSON request body."""
        try:
            raw = cherrypy.request.body.read()
            return json.loads(raw) if raw else {}
        except (json.JSONDecodeError, ValueError) as exc:
            raise cherrypy.HTTPError(400, f"Invalid JSON body: {exc}")

    def _pub_key_from_hex(self, hex_str: str) -> bytes:
        """Decode a hex public key, raising 400 on error."""
        try:
            key = bytes.fromhex(hex_str)
            if len(key) != 32:
                raise ValueError("Expected 32-byte key")
            return key
        except (ValueError, TypeError) as exc:
            raise cherrypy.HTTPError(400, f"Invalid public key: {exc}")

    def _get_sqlite_handler(self):
        """Return the repeater's sqlite_handler, or raise 503 if unavailable."""
        if not self.daemon_instance:
            raise cherrypy.HTTPError(503, "Daemon not initialized")
        if (
            not hasattr(self.daemon_instance, "repeater_handler")
            or not self.daemon_instance.repeater_handler
        ):
            raise cherrypy.HTTPError(503, "Repeater handler not initialized")
        storage = getattr(self.daemon_instance.repeater_handler, "storage", None)
        if not storage:
            raise cherrypy.HTTPError(503, "Storage not initialized")
        sqlite_handler = getattr(storage, "sqlite_handler", None)
        if not sqlite_handler:
            raise cherrypy.HTTPError(503, "SQLite storage not available")
        return sqlite_handler

    # ------------------------------------------------------------------
    # SSE push-event plumbing
    # ------------------------------------------------------------------

    def _ensure_callbacks(self, **params) -> str:
        """Subscribe this stream's push callbacks on its companion's bridge.

        Re-asserted on every stream open rather than latched after the first.
        Bridge registration is idempotent, so a repeat call costs nothing while
        a subscription that went missing — anything calling
        ``clear_push_callbacks`` — is repaired instead of leaving the stream
        silently dead until the daemon restarts. The callback objects are built
        once per companion and cached so they keep comparing equal across calls,
        which is what makes the re-registration a no-op.

        Returns the companion's hash, which tags its events.
        """
        bridge = self._get_bridge(**params)
        companion_hash = f"0x{bridge.get_public_key()[0]:02X}"

        if companion_hash not in self._sse_callbacks:
            self._sse_callbacks[companion_hash] = [
                (name, self._make_sse_callback(name, companion_hash))
                for name in (
                    "message_received",
                    "channel_message_received",
                    "advert_received",
                    "contact_path_updated",
                    "send_confirmed",
                    "login_result",
                )
            ]

        for name, callback in self._sse_callbacks[companion_hash]:
            register_fn = getattr(bridge, f"on_{name}", None)
            if register_fn:
                register_fn(callback)
        return companion_hash

    def _make_sse_callback(self, event_name: str, companion_hash: str) -> Callable:
        """Return a callback that serialises event data for SSE clients."""

        def _cb(*args, **kwargs):
            payload = self._serialise_event(event_name, args, kwargs)
            payload["companion_hash"] = companion_hash
            self._broadcast_sse(payload)

        return _cb

    @staticmethod
    def _serialise_event(event_name: str, args: tuple, kwargs: dict) -> dict:
        """Convert callback arguments to a JSON-safe dict."""
        data: dict = {"event": event_name, "timestamp": int(time.time())}
        for i, arg in enumerate(args):
            data[f"arg{i}"] = _to_json_safe(arg)
        for k, v in kwargs.items():
            data[k] = _to_json_safe(v)
        return data

    def wake_event_streams(self):
        with self._sse_lock:
            for client in self._sse_clients:
                try:
                    client.put_nowait(None)
                except queue.Full:
                    pass  # Already readable. The loop checks STOPPING before its next wait.

    def _broadcast_sse(self, payload: dict):
        """Put *payload* into the queue of every SSE client of its companion."""
        with self._sse_lock:
            dead = []
            for q, companion_hash in self._sse_clients.items():
                if companion_hash != payload["companion_hash"]:
                    continue
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self._sse_clients.pop(q)

    # ==================================================================
    # REST Endpoints
    # ==================================================================

    # ----- Index / listing -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def index(self, **kwargs):
        """GET /api/companion/ — list configured companions."""
        bridges = getattr(self.daemon_instance, "companion_bridges", {})
        identity_manager = getattr(self.daemon_instance, "identity_manager", None)

        # Build name lookup from identity_manager (same pattern as room servers)
        name_by_hash: dict[int, str] = {}
        if identity_manager:
            for reg_name, identity, _cfg in identity_manager.get_identities_by_type("companion"):
                name_by_hash[identity.get_public_key()[0]] = reg_name

        items = []
        for h, b in bridges.items():
            items.append(
                {
                    "companion_name": name_by_hash.get(h, ""),
                    "companion_hash": f"0x{h:02X}",  # noqa: E231
                    "node_name": b.prefs.node_name,
                    "public_key": b.get_public_key().hex(),
                    "is_running": b.is_running,
                    "contacts_count": b.contacts.get_count(),
                    "channels_count": b.channels.get_count(),
                    "max_contacts": b.contacts.max_contacts,
                    "offline_queue_size": getattr(
                        b.message_queue, "_max_size", DEFAULT_OFFLINE_QUEUE_SIZE
                    ),
                    "ignore_repeater_policy": b.ignore_repeater_policy,
                }
            )
        return self._success(items)

    # ----- Identity -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def self_info(self, **kwargs):
        """GET /api/companion/self_info — node identity and preferences."""
        bridge = self._get_bridge(**self._resolve_bridge_params(kwargs))
        prefs = bridge.get_self_info()
        return self._success(
            {
                "public_key": bridge.get_public_key().hex(),
                "node_name": prefs.node_name,
                "adv_type": prefs.adv_type,
                "tx_power_dbm": prefs.tx_power_dbm,
                "frequency_hz": prefs.frequency_hz,
                "bandwidth_hz": prefs.bandwidth_hz,
                "spreading_factor": prefs.spreading_factor,
                "coding_rate": prefs.coding_rate,
                "latitude": prefs.latitude,
                "longitude": prefs.longitude,
            }
        )

    # ----- Contacts -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def contacts(self, **kwargs):
        """GET /api/companion/contacts — list all contacts."""
        bridge = self._get_bridge(**self._resolve_bridge_params(kwargs))
        since = int(kwargs.get("since", 0))
        contacts = bridge.get_contacts(since=since)
        items = []
        for c in contacts:
            items.append(
                {
                    "public_key": (
                        c.public_key.hex() if isinstance(c.public_key, bytes) else c.public_key
                    ),
                    "name": c.name,
                    "adv_type": c.adv_type,
                    "flags": c.flags,
                    "out_path_len": c.out_path_len,
                    "last_advert_timestamp": c.last_advert_timestamp,
                    "lastmod": c.lastmod,
                    "gps_lat": c.gps_lat,
                    "gps_lon": c.gps_lon,
                }
            )
        return self._success(items)

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def contact(self, **kwargs):
        """GET /api/companion/contact?pub_key=<hex> — get single contact."""
        bridge = self._get_bridge(**self._resolve_bridge_params(kwargs))
        pk_hex = kwargs.get("pub_key")
        if not pk_hex:
            raise cherrypy.HTTPError(400, "pub_key required")
        pub_key = self._pub_key_from_hex(pk_hex)
        c = bridge.get_contact_by_key(pub_key)
        if not c:
            raise cherrypy.HTTPError(404, "Contact not found")
        return self._success(
            {
                "public_key": (
                    c.public_key.hex() if isinstance(c.public_key, bytes) else c.public_key
                ),
                "name": c.name,
                "adv_type": c.adv_type,
                "flags": c.flags,
                "out_path_len": c.out_path_len,
                "out_path": c.out_path.hex() if isinstance(c.out_path, bytes) else "",
                "last_advert_timestamp": c.last_advert_timestamp,
                "lastmod": c.lastmod,
                "gps_lat": c.gps_lat,
                "gps_lon": c.gps_lon,
            }
        )

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def import_repeater_contacts(self, **kwargs):
        """POST /api/companion/import_repeater_contacts  {companion_name, contact_types?, hours?, limit?}

        Import repeater adverts into this companion's contact store (one-time seed).
        Optional: contact_types (list), hours (only adverts seen in last N hours),
        limit (max contacts to import, capped by companion max_contacts).
        Results are sorted by last_seen DESC. After import, contacts are hot-reloaded.
        """
        self._require_post()
        body = self._get_json_body()
        companion_name = body.get("companion_name")
        if not companion_name:
            raise cherrypy.HTTPError(400, "companion_name required")
        contact_types = body.get("contact_types")
        if contact_types is not None:
            if not isinstance(contact_types, list):
                raise cherrypy.HTTPError(400, "contact_types must be a list")
            allowed = {"companion", "repeater", "room_server", "sensor"}
            for t in contact_types:
                if not isinstance(t, str) or t not in allowed:
                    raise cherrypy.HTTPError(
                        400,
                        f"contact_types must contain only: companion, repeater, room_server, sensor (got {t!r})",
                    )
            if not contact_types:
                contact_types = None
        hours = body.get("hours")
        if hours is not None:
            try:
                hours = int(hours)
            except (TypeError, ValueError):
                raise cherrypy.HTTPError(400, "hours must be a positive integer")
            if hours < 1:
                raise cherrypy.HTTPError(400, "hours must be a positive integer")
        limit = body.get("limit")
        if limit is not None:
            try:
                limit = int(limit)
            except (TypeError, ValueError):
                raise cherrypy.HTTPError(400, "limit must be a positive integer")
            if limit < 1:
                raise cherrypy.HTTPError(400, "limit must be a positive integer")
        bridge = self._get_bridge(**self._resolve_bridge_params(body))
        # max_contacts lives on the ContactStore, not the bridge itself; reading it
        # from bridge.contacts avoids silently falling back to the 1000 default for
        # companions configured with a higher limit.
        max_contacts = bridge.contacts.max_contacts
        if limit is not None:
            limit = min(limit, max_contacts)
        companion_hash = getattr(bridge, "_companion_hash", None)
        if not companion_hash:
            raise cherrypy.HTTPError(503, "Companion hash not available")
        sqlite_handler = self._get_sqlite_handler()
        count = sqlite_handler.companion_import_repeater_contacts(
            companion_hash,
            contact_types=contact_types,
            hours=hours,
            limit=limit,
        )
        # The bulk import writes directly to SQLite, bypassing the ContactStore cap
        # that every other path honors. Trim favourite-aware (oldest non-favourites
        # first) so persisted contacts never exceed max_contacts.
        try:
            removed = trim_companion_contacts_to_fit(sqlite_handler, companion_hash, max_contacts)
        except ValueError as exc:
            raise cherrypy.HTTPError(
                409,
                f"Cannot trim imported contacts to fit max_contacts={max_contacts}: {exc}",
            )
        contact_rows = sqlite_handler.companion_load_contacts(companion_hash)
        if contact_rows:
            records = []
            for row in contact_rows:
                d = dict(row)
                d["public_key"] = d.pop("pubkey", d.get("public_key", b""))
                records.append(d)
            bridge.contacts.load_from_dicts(records)
        return self._success({"imported": count, "removed": removed})

    # ----- Channels -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def channels(self, **kwargs):
        """GET /api/companion/channels — list configured channels."""
        try:
            bridge = self._get_bridge(**self._resolve_bridge_params(kwargs))
            items = []
            for idx in range(bridge.channels.max_channels):
                ch = bridge.channels.get(idx)
                if ch:
                    items.append(
                        {
                            "index": idx,
                            "name": ch.name,
                            # Don't expose the PSK secret over REST
                        }
                    )
            return self._success(items)
        except cherrypy.HTTPError:
            raise
        except Exception as exc:
            logger.error(f"channels endpoint error: {exc}", exc_info=True)
            return self._error(str(exc))

    # ----- Statistics -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def stats(self, **kwargs):
        """GET /api/companion/stats?type=packets — local companion stats."""
        bridge = self._get_bridge(**self._resolve_bridge_params(kwargs))
        stats_type_map = {"core": 0, "radio": 1, "packets": 2}
        stype = stats_type_map.get(kwargs.get("type", "packets"), 2)
        return self._success(bridge.get_stats(stype))

    # ----- Messaging -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def messages(self, **kwargs):
        """GET /api/companion/messages?since=<id>&limit=<n> — message history.

        Oldest first, ``id`` ascending; pass the last ``id`` seen as ``since`` to
        read only what is new. A message the companion sent, from any client,
        has its own key as ``sender_key``. 404 when the companion does not keep
        history (``message_history``), the same answer an older repeater gives.
        """
        bridge = self._get_bridge(**self._resolve_bridge_params(kwargs))
        if not getattr(bridge, "message_history", False):
            raise cherrypy.HTTPError(404, "This companion does not keep message history")
        try:
            since = int(kwargs.get("since", 0))
            limit = max(1, min(int(kwargs.get("limit", 100)), 500))
        except (TypeError, ValueError):
            raise cherrypy.HTTPError(400, "since and limit must be integers")
        rows = self._get_sqlite_handler().companion_load_history(
            bridge.get_public_key(), since, limit
        )
        if rows is None:
            raise cherrypy.HTTPError(503, "Message history unavailable")
        for row in rows:
            row["sender_key"] = row["sender_key"].hex()
            row["recipient_key"] = row["recipient_key"].hex()
            row["channel_data_payload"] = row["channel_data_payload"].hex()
            row["is_channel"] = bool(row["is_channel"])
        return self._success(rows)

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def send_text(self, **kwargs):
        """POST /api/companion/send_text  {pub_key, text, txt_type?, attempt?, timestamp?, wait_for_ack?, companion_name?}"""
        self._require_post()
        body = self._get_json_body()
        bridge = self._get_bridge(**self._resolve_bridge_params(body))
        pub_key = self._pub_key_from_hex(body.get("pub_key", ""))
        text = body.get("text", "")
        if not text:
            raise cherrypy.HTTPError(400, "text required")
        txt_type = int(body.get("txt_type", 0))
        # A client retrying a message sends its timestamp and the next attempt,
        # as CMD_SEND_TXT_MSG carries them.
        send_args = {}
        attempt = body.get("attempt")
        if attempt is not None:
            try:
                attempt = int(attempt)
            except (TypeError, ValueError):
                raise cherrypy.HTTPError(400, "attempt must be an integer from 0 to 255")
            if not 0 <= attempt <= 0xFF:
                raise cherrypy.HTTPError(400, "attempt must be an integer from 0 to 255")
            send_args["attempt"] = attempt
        timestamp = body.get("timestamp")
        if timestamp is not None:
            try:
                timestamp = int(timestamp)
            except (TypeError, ValueError):
                raise cherrypy.HTTPError(400, "timestamp must be an integer from 0 to 4294967295")
            if not 0 <= timestamp <= 0xFFFFFFFF:
                raise cherrypy.HTTPError(400, "timestamp must be an integer from 0 to 4294967295")
            # As the frame server (_cmd_send_txt_msg): 0 means none was given, and
            # the CLI types take a fresh one, as firmware stamps those with its RTC
            # (MyMesh.cpp CMD_SEND_TXT_MSG, companion-v1.18.0).
            if timestamp != 0 and txt_type not in (TXT_TYPE_CLI_DATA, TXT_TYPE_CLI_COMMAND):
                send_args["timestamp"] = timestamp
        # With wait_for_ack false, core answers once the packet is handed off, as
        # it does for the frame server: `sent` then means transmitted, and the
        # ACK arrives as send_confirmed on the event stream.
        if not bool(body.get("wait_for_ack", True)):
            send_args["wait_for_ack"] = False
        result = self._run_async(
            bridge.send_text_message(pub_key, text, txt_type=txt_type, **send_args)
        )
        return self._success(
            {
                "sent": result.success,
                "is_flood": result.is_flood,
                "expected_ack": result.expected_ack,
                **self._packet_hash_field(result),
            }
        )

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def send_channel_message(self, **kwargs):
        """POST /api/companion/send_channel_message  {channel_idx, text, timestamp?, flood_scope_key?, companion_name?}"""
        self._require_post()
        body = self._get_json_body()
        bridge = self._get_bridge(**self._resolve_bridge_params(body))
        channel_idx = int(body.get("channel_idx", 0))
        text = body.get("text", "")
        if not text:
            raise cherrypy.HTTPError(400, "text required")
        send_args = {}
        # The message's timestamp, passed as given, as CMD_SEND_CHANNEL_TXT_MSG
        # carries it: a 0 goes through, unlike send_text's, which the frame DM
        # command replaces with a fresh one.
        timestamp = body.get("timestamp")
        if timestamp is not None:
            try:
                timestamp = int(timestamp)
            except (TypeError, ValueError):
                raise cherrypy.HTTPError(400, "timestamp must be an integer from 0 to 4294967295")
            if not 0 <= timestamp <= 0xFFFFFFFF:
                raise cherrypy.HTTPError(400, "timestamp must be an integer from 0 to 4294967295")
            send_args["timestamp"] = timestamp
        # A flood scope for this message only, as the OPENHOP_CHANNEL_TXT_SCOPED
        # frame extension carries one: the companion's own scope is neither read
        # nor changed. Checked here so a bad key is a 400, not a failed send.
        flood_scope_key = body.get("flood_scope_key")
        if flood_scope_key is not None:
            try:
                key = normalize_flood_scope_key(bytes.fromhex(flood_scope_key))
            except (TypeError, ValueError) as exc:
                raise cherrypy.HTTPError(400, f"Invalid flood_scope_key: {exc}")
            send_args["flood_scope_key"] = key
        success = self._run_async(bridge.send_channel_message(channel_idx, text, **send_args))
        return self._success({"sent": bool(success), **self._packet_hash_field(success)})

    # ----- Login -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def login(self, **kwargs):
        """POST /api/companion/login  {pub_key, password?, companion_name?}"""
        self._require_post()
        body = self._get_json_body()
        bridge = self._get_bridge(**self._resolve_bridge_params(body))
        pub_key = self._pub_key_from_hex(body.get("pub_key", ""))
        password = body.get("password", "")
        result = self._run_async(bridge.send_login(pub_key, password), timeout=15.0)
        return self._success(_to_json_safe(result))

    # ----- Status / Telemetry Requests -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def request_status(self, **kwargs):
        """POST /api/companion/request_status  {pub_key, timeout?, companion_name?}"""
        self._require_post()
        body = self._get_json_body()
        bridge = self._get_bridge(**self._resolve_bridge_params(body))
        pub_key = self._pub_key_from_hex(body.get("pub_key", ""))
        timeout = float(body.get("timeout", 15.0))
        result = self._run_async(
            bridge.send_status_request(pub_key, timeout=timeout),
            timeout=timeout + 5.0,
        )
        return self._success(_to_json_safe(result))

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def request_telemetry(self, **kwargs):
        """POST /api/companion/request_telemetry.

        Body: pub_key, want_base?, want_location?, want_environment?,
        timeout?, companion_name?

        On success, telemetry_data includes raw_bytes (LPP hex), sensors (parsed),
        and frame_bytes (hex): companion-style frame 0x8B + 0 + 6B pubkey prefix + LPP.
        """
        self._require_post()
        try:
            body = self._get_json_body()
            bridge = self._get_bridge(**self._resolve_bridge_params(body))
            pub_key = self._pub_key_from_hex(body.get("pub_key", ""))
            timeout = float(body.get("timeout", 20.0))
            result = self._run_async(
                bridge.send_telemetry_request(
                    pub_key,
                    want_base=bool(body.get("want_base", True)),
                    want_location=bool(body.get("want_location", True)),
                    want_environment=bool(body.get("want_environment", True)),
                    timeout=timeout,
                ),
                timeout=timeout + 5.0,
            )
            # Ensure all values are JSON-serialisable (telemetry may contain bytes)
            return self._success(_to_json_safe(result))
        except cherrypy.HTTPError:
            raise
        except Exception as exc:
            logger.error(f"request_telemetry endpoint error: {exc}", exc_info=True)
            return self._error(str(exc))

    # ----- Repeater Commands -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def send_command(self, **kwargs):
        """POST /api/companion/send_command  {pub_key, command, parameters?, companion_name?}"""
        self._require_post()
        body = self._get_json_body()
        bridge = self._get_bridge(**self._resolve_bridge_params(body))
        pub_key = self._pub_key_from_hex(body.get("pub_key", ""))
        command = body.get("command", "")
        if not command:
            raise cherrypy.HTTPError(400, "command required")
        parameters = body.get("parameters")
        result = self._run_async(
            bridge.send_repeater_command(pub_key, command, parameters),
            timeout=20.0,
        )
        return self._success(_to_json_safe(result))

    # ----- Path / Routing -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def reset_path(self, **kwargs):
        """POST /api/companion/reset_path  {pub_key, companion_name?}"""
        self._require_post()
        body = self._get_json_body()
        bridge = self._get_bridge(**self._resolve_bridge_params(body))
        pub_key = self._pub_key_from_hex(body.get("pub_key", ""))
        ok = bridge.reset_path(pub_key)
        return self._success({"reset": ok})

    # ----- Device Configuration -----

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def set_advert_name(self, **kwargs):
        """POST /api/companion/set_advert_name  {advert_name, companion_name?}"""
        self._require_post()
        body = self._get_json_body()
        bridge = self._get_bridge(**self._resolve_bridge_params(body))
        name = body.get("advert_name", body.get("name", ""))
        if not name:
            raise cherrypy.HTTPError(400, "name required")
        try:
            validated_name = validate_companion_node_name(name)
        except ValueError as e:
            raise cherrypy.HTTPError(400, str(e)) from e
        bridge.set_advert_name(validated_name)
        # Optionally sync node_name to config.yaml so it survives restart
        companion_name = body.get("companion_name")
        if companion_name is None and getattr(self.daemon_instance, "identity_manager", None):
            pubkey = bridge.get_public_key()
            for (
                reg_name,
                identity,
                _,
            ) in self.daemon_instance.identity_manager.get_identities_by_type("companion"):
                if identity.get_public_key() == pubkey:
                    companion_name = reg_name
                    break
        if companion_name and self.config_manager:
            companions = (self.config.get("identities") or {}).get("companions") or []
            for entry in companions:
                if entry.get("name") == companion_name:
                    if "settings" not in entry:
                        entry["settings"] = {}
                    entry["settings"]["node_name"] = validated_name
                    try:
                        if not self.config_manager.save_to_file():
                            logger.warning("Failed to save config after set_advert_name")
                    except Exception as e:
                        logger.warning("Error saving config after set_advert_name: %s", e)
                    break
        return self._success({"name": bridge.prefs.node_name})

    @cherrypy.expose
    @cherrypy.tools.json_out()
    @require_auth
    def set_advert_location(self, **kwargs):
        """POST /api/companion/set_advert_location  {latitude, longitude, companion_name?}"""
        self._require_post()
        body = self._get_json_body()
        bridge = self._get_bridge(**self._resolve_bridge_params(body))
        lat = float(body.get("latitude", 0.0))
        lon = float(body.get("longitude", 0.0))
        bridge.set_advert_latlon(lat, lon)
        return self._success({"latitude": lat, "longitude": lon})

    # ==================================================================
    # SSE Event Stream
    # ==================================================================

    @cherrypy.expose
    def events(self, **kwargs):
        """GET /api/companion/events — Server-Sent Events stream for push callbacks.

        Connect with ``EventSource('/api/companion/events?token=JWT')``.
        Auth is handled by the CherryPy tool-level require_auth (supports
        query-param JWT tokens needed by the browser EventSource API).
        ``companion_name`` or ``companion_hash`` picks the companion, as on the
        REST endpoints (default: the first); every event carries its hash.
        """
        companion_hash = self._ensure_callbacks(**self._resolve_bridge_params(kwargs))

        cherrypy.response.headers["Content-Type"] = "text/event-stream"
        cherrypy.response.headers["Cache-Control"] = "no-cache"
        cherrypy.response.headers["Connection"] = "keep-alive"
        cherrypy.response.headers["X-Accel-Buffering"] = "no"

        client_queue: queue.Queue = queue.Queue(maxsize=self._sse_queue_maxsize)
        with self._sse_lock:
            self._sse_clients[client_queue] = companion_hash

        def generate():
            try:
                payload = {"event": "connected", "timestamp": int(time.time())}
                payload["companion_hash"] = companion_hash
                yield f"data: {json.dumps(payload)}\n\n"

                while cherrypy.engine.state is not cherrypy.engine.states.STOPPING:
                    # Overflow removes the queue from both broadcast and shutdown.
                    # Deliver its remaining events, then reconnect without another wait.
                    if client_queue not in self._sse_clients and client_queue.empty():
                        return
                    try:
                        item = client_queue.get(timeout=float(self._sse_keepalive_sec))
                        if item is None:
                            return
                        yield f"data: {json.dumps(item)}\n\n"
                    except queue.Empty:
                        # Keep-alive comment frame keeps EventSource connected
                        # without allocating additional JSON payload objects.
                        yield ": keepalive\n\n"
            except GeneratorExit:
                pass
            except Exception as exc:
                logger.debug(f"SSE stream ended: {exc}")
            finally:
                with self._sse_lock:
                    if client_queue in self._sse_clients:
                        self._sse_clients.pop(client_queue)

        return generate()

    events._cp_config = {"response.stream": True}


# ======================================================================
# Utility: make arbitrary objects JSON-serialisable for SSE events
# ======================================================================


def _to_json_safe(obj):
    """Convert common companion objects to JSON-safe dicts/values."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, bytearray):
        return bytes(obj).hex()
    if isinstance(obj, dict):
        return {k: _to_json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_json_safe(v) for v in obj]
    # Dataclass / namedtuple with __dict__
    if hasattr(obj, "__dict__"):
        return {k: _to_json_safe(v) for k, v in obj.__dict__.items() if not k.startswith("_")}
    return str(obj)
