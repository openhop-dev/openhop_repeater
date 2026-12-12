import asyncio
import logging
import secrets
import time
from collections import deque
from functools import partial
from typing import Dict

from openhop_core.node.handlers.protocol_request import REQ_TYPE_KEEP_ALIVE
from openhop_core.protocol import CryptoUtils, PacketBuilder
from openhop_core.protocol.constants import PAYLOAD_TYPE_TXT_MSG
from openhop_core.protocol.packet_utils import PathUtils

from repeater.utils_packet import resolve_advert_location

from .acl import ACLStoreError

logger = logging.getLogger("RoomServer")

# Hard limit from C++ simple_room_server
MAX_UNSYNCED_POSTS = 32

# Text message type constants
TXT_TYPE_PLAIN = 0x00
TXT_TYPE_CLI_DATA = 0x01
TXT_TYPE_SIGNED_PLAIN = 0x02

# Push timing constants (from C++ simple_room_server)
PUSH_NOTIFY_DELAY_MS = 2000
SYNC_PUSH_INTERVAL_MS = 1200
POST_SYNC_DELAY_SECS = 6
PUSH_ACK_TIMEOUT_FLOOD_MS = 12000
PUSH_TIMEOUT_BASE_MS = 4000
PUSH_ACK_TIMEOUT_FACTOR_MS = 2000

# Safety limits and protections
# Match C++ MAX_POST_TEXT_LEN from examples/simple_room_server/MyMesh.h:
# #define MAX_POST_TEXT_LEN (160-9) -- 160-byte encrypted text budget minus the
# 9-byte prefix (4-byte timestamp + 1-byte flags/attempt + 4-byte author pubkey prefix).
MAX_POST_TEXT_LEN = 151
MAX_POSTS_PER_CLIENT_PER_MINUTE = 10  # Prevent spam
MAX_CLIENTS_PER_ROOM = 50  # From ACL default
MAX_PUSH_FAILURES = 3  # Warn after this many consecutive failures
# Evict after 7 days without contact (seconds). Clients do not send keep-alives
# (firmware's login reply sets the keep-alive interval to 0), so activity only
# moves on a login, a post or an ACKed push. A short timeout here dropped every
# member of a quiet room, who then got nothing until they logged in again.
# Firmware never evicts idle clients; this only bounds the ACL.
INACTIVE_CLIENT_TIMEOUT = 7 * 24 * 3600
MAX_CONSECUTIVE_SYNC_ERRORS = 10  # Circuit breaker threshold
DB_ERROR_RETRY_DELAY = 60  # Wait 1 minute on DB error (seconds)
# A client already at zero push failures has its activity rewritten at most
# this often by its requests and texts (eviction works in hours).
ACTIVITY_WRITE_INTERVAL = 60  # seconds

# Backoff strategy for failed pushes (seconds). After the last step a client
# keeps being retried at that interval rather than dropped, so one that walks
# out of range catches up on its own when it is back.
RETRY_BACKOFF_SCHEDULE = [0, 30, 300, 3600]  # 0s, 30s, 5min, 1hr

# Note: Server/system messages now use the room server's actual public key
# This allows clients to identify which room server sent the message

# Global rate limiter (shared across all rooms)
_global_push_limiter = None
_global_push_lock = asyncio.Lock()
GLOBAL_MIN_GAP_BETWEEN_MESSAGES = 1.1  # 1.1s  minimum gap between transmissions


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate ``text`` to at most ``max_bytes`` of its UTF-8 encoding.

    Cuts at a codepoint boundary so a partial multi-byte sequence is never
    emitted (matches firmware's byte-length text budget, but stays
    UTF-8-safe rather than the firmware's raw ``strncpy``).
    """
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _log_keep_alive_failure(task) -> None:
    if not task.cancelled() and task.exception() is not None:
        logger.warning("KEEP_ALIVE ACK send failed: %s", task.exception())


class GlobalRateLimiter:
    def __init__(self, min_gap_seconds: float = 0.1):
        self.min_gap = min_gap_seconds  # Minimum gap between consecutive messages
        self.lock = asyncio.Lock()  # Only one transmission at a time
        self.last_release_time = 0.0

    async def acquire(self):
        """Acquire the global transmit lock and enforce the inter-message gap.

        The lock is **held on return** and must be released with ``release()``
        (call it in a ``finally``). The previous implementation released the
        lock inside an ``async with`` before returning, so the caller's radio
        transmission ran with no lock held and multiple room loops could push
        concurrently. A monotonic clock is used so a wall-clock jump cannot
        skip or extend the gap.
        """
        await self.lock.acquire()
        try:
            time_since_last = time.monotonic() - self.last_release_time
            if time_since_last < self.min_gap:
                wait_time = self.min_gap - time_since_last
                logger.debug(f"Global rate limiter: waiting {wait_time * 1000:.0f}ms")
                await asyncio.sleep(wait_time)
        except BaseException:
            # Never leak the lock if the gap wait is cancelled.
            self.lock.release()
            raise

    def release(self):
        """Record the transmission time and release the transmit lock."""
        self.last_release_time = time.monotonic()
        if self.lock.locked():
            self.lock.release()


class RoomServer:
    def __init__(
        self,
        room_hash: int,
        room_name: str,
        local_identity,
        sqlite_handler,
        packet_injector,
        acl,
        max_posts: int = 32,
        config_path: str = None,
        config: dict = None,
        config_manager=None,
        send_advert_callback=None,
        *,
        gps_service=None,
        previous_room: "RoomServer | None" = None,
    ):

        self.room_hash = room_hash
        self.room_name = room_name
        self.local_identity = local_identity
        self.db = sqlite_handler
        self.packet_injector = packet_injector
        self.acl = acl

        def lookup_room_config():
            rooms = (config or {}).get("identities", {}).get("room_servers", [])
            return next((room for room in rooms if room.get("name") == room_name), None)

        # Create send_advert callback for this room server
        async def send_room_advert():
            """Send advertisement for this specific room server."""
            if not packet_injector or not local_identity:
                logger.error(
                    f"Room '{room_name}': Cannot send advert - missing injector or identity"
                )
                return False

            try:
                from openhop_core.protocol import PacketBuilder
                from openhop_core.protocol.constants import (
                    ADVERT_FLAG_HAS_NAME,
                    ADVERT_FLAG_IS_ROOM_SERVER,
                )

                room_settings = (lookup_room_config() or {}).get("settings", {})
                node_name = room_settings.get(
                    "node_name", room_settings.get("room_name", room_name)
                )
                latitude, longitude, _ = resolve_advert_location(
                    room_settings.get("advert_loc_policy"),
                    room_settings.get("latitude", 0.0),
                    room_settings.get("longitude", 0.0),
                    gps_service,
                )

                flags = ADVERT_FLAG_IS_ROOM_SERVER | ADVERT_FLAG_HAS_NAME

                packet = PacketBuilder.create_advert(
                    local_identity=local_identity,
                    name=node_name,
                    lat=latitude,
                    lon=longitude,
                    feature1=0,
                    feature2=0,
                    flags=flags,
                    route_type="flood",
                )

                # Send via packet injector
                sent = await packet_injector(packet, wait_for_ack=False)
                if not sent:
                    logger.error(f"Room '{room_name}': Failed to send advert")
                    return False

                logger.info(
                    f"Room '{room_name}': Sent flood advert '{node_name}' at ({latitude:.6f}, {longitude:.6f})"
                )
                return True

            except Exception as e:
                logger.error(f"Room '{room_name}': Failed to send advert: {e}", exc_info=True)
                return False

        # Initialize CLI handler for room server commands
        self.cli = None
        if config_path and config and config_manager:
            from .mesh_cli import MeshCLI

            self.cli = MeshCLI(
                config_path,
                config,
                config_manager,
                identity_type="room_server",
                enable_regions=False,  # Room servers don't support region commands
                send_advert_callback=send_room_advert,
                identity=local_identity,
                storage_handler=sqlite_handler,
                acl=acl,
                room_config_lookup=lookup_room_config,
                gps_service=gps_service,
            )
            logger.info(f"Room '{room_name}': Initialized CLI handler with identity and storage")

        # Enforce hard limit (match C++ MAX_UNSYNCED_POSTS)
        if max_posts > MAX_UNSYNCED_POSTS:
            logger.warning(
                f"Room '{room_name}': max_posts={max_posts} exceeds hard limit "
                f"of {MAX_UNSYNCED_POSTS}, capping to {MAX_UNSYNCED_POSTS}"
            )
            max_posts = MAX_UNSYNCED_POSTS
        self.max_posts = max_posts
        self._last_post_timestamp = None

        # Last post_timestamp handed out; loaded from the database on first use.
        self._last_post_timestamp = None

        # Round-robin state
        self.next_client_idx = 0
        self.next_push_time = 0

        # Status counters (firmware _num_posted / _num_post_pushes): uint16 on
        # the wire, kept across `clear stats` as firmware keeps them.
        self.num_posted = 0
        self.num_post_pushes = 0

        # Cleanup tracking
        self.last_cleanup_time = time.time()
        self.cleanup_interval = 600  # Cleanup every 10 minutes

        # Safety and monitoring
        self.client_post_times = {}  # Track last N post times per client for rate limiting
        self.consecutive_sync_errors = 0  # Circuit breaker counter
        self.last_eviction_check = time.time()
        self.eviction_check_interval = 300  # Check every 5 minutes

        # Initialize global rate limiter (singleton)
        global _global_push_limiter
        if _global_push_limiter is None:
            _global_push_limiter = GlobalRateLimiter(GLOBAL_MIN_GAP_BETWEEN_MESSAGES)
        self.global_limiter = _global_push_limiter

        # client pubkey hex -> when reset_push_failures last wrote it
        self._activity_written: dict = {}
        # client pubkey hex -> its KEEP_ALIVE ACK waiting to send
        self._keep_alive_acks: dict = {}
        self._keep_alive_updates: dict = {}

        # Background task handle
        self._sync_task = None
        self._running = False
        self._sync_queue = deque()
        self._sync_worker = None
        self._sync_shutdown = None
        self._sync_drained = asyncio.Event()
        # A replacement may receive packets before its predecessor finishes
        # stopping. Both use the same room hash in SQLite.
        self._previous_sync = previous_room._sync_drained if previous_room is not None else None

        logger.info(
            f"RoomServer initialized: name='{room_name}', "
            f"hash=0x{room_hash:02X}, max_posts={max_posts}"
        )

    async def start(self):
        if self._sync_shutdown is not None:
            await asyncio.shield(self._sync_shutdown)
            self._sync_shutdown = None
            self._sync_drained = asyncio.Event()
        if self._running:
            logger.warning(f"Room '{self.room_name}' sync loop already running")
            return

        self._running = True
        self._sync_task = asyncio.create_task(self._sync_loop())
        logger.info(f"Room '{self.room_name}' sync loop started")

    async def stop(self):
        self._running = False
        if self._sync_shutdown is None:
            self._sync_shutdown = asyncio.create_task(self._drain_sync())
        shutdown = self._sync_shutdown
        acks = list(self._keep_alive_acks.values())
        for task in acks:
            task.cancel()
        self._keep_alive_acks.clear()
        if self._sync_task:
            self._sync_task.cancel()
            try:
                await self._sync_task
            except asyncio.CancelledError:
                pass
        if acks:
            await asyncio.gather(*acks, return_exceptions=True)
        await asyncio.shield(shutdown)
        logger.info(f"Room '{self.room_name}' sync loop stopped")

    def _submit_sync(self, operation, /, *args, **kwargs):
        """Submit immediately so synchronous packet hooks share the same FIFO."""
        if self._sync_shutdown is not None:
            raise RuntimeError("Room sync worker has stopped")
        loop = asyncio.get_running_loop()
        result = loop.create_future()
        self._sync_queue.append((partial(operation, *args, **kwargs), result))
        if self._sync_worker is None:
            self._sync_worker = loop.create_task(self._run_sync_queue())
        return result

    async def _run_sync_queue(self):
        try:
            if self._previous_sync is not None:
                await self._previous_sync.wait()
                self._previous_sync = None
            while self._sync_queue:
                operation, result = self._sync_queue.popleft()
                if result.cancelled():
                    continue
                try:
                    value = await asyncio.to_thread(operation)
                except Exception as e:
                    if not result.cancelled():
                        result.set_exception(e)
                else:
                    if not result.cancelled():
                        result.set_result(value)
        finally:
            self._sync_worker = None

    async def _drain_sync(self):
        if self._sync_worker is not None:
            await self._sync_worker
        if self._previous_sync is not None:
            await self._previous_sync.wait()
            self._previous_sync = None
        self._sync_drained.set()

    async def add_post(
        self,
        client_pubkey: bytes,
        message_text: str,
        sender_timestamp: int,
        txt_type: int = TXT_TYPE_PLAIN,
        allow_server_author: bool = False,
    ) -> bool:

        try:
            # SAFETY: Validate message length (byte length, matching firmware's
            # MAX_POST_TEXT_LEN text budget), cutting at a UTF-8 codepoint boundary.
            encoded_len = len(message_text.encode("utf-8"))
            if encoded_len > MAX_POST_TEXT_LEN:
                logger.warning(
                    f"Room '{self.room_name}': Message from {client_pubkey[:4].hex()} "
                    f"exceeds max length ({encoded_len} > {MAX_POST_TEXT_LEN} bytes), truncating"
                )
                message_text = _truncate_utf8(message_text, MAX_POST_TEXT_LEN)

            # SAFETY: Rate limit per client
            client_key = client_pubkey.hex()
            now = time.time()

            if client_key not in self.client_post_times:
                self.client_post_times[client_key] = []

            # Remove timestamps older than 1 minute
            self.client_post_times[client_key] = [
                t for t in self.client_post_times[client_key] if now - t < 60
            ]

            # Check rate limit
            if len(self.client_post_times[client_key]) >= MAX_POSTS_PER_CLIENT_PER_MINUTE:
                logger.warning(
                    f"Room '{self.room_name}': Client {client_pubkey[:4].hex()} "
                    f"exceeded rate limit ({MAX_POSTS_PER_CLIENT_PER_MINUTE} posts/min), dropping message"
                )
                return False

            room_hash = f"0x{self.room_hash:02X}"
            if self._last_post_timestamp is None:
                latest = self.db.get_latest_room_post_timestamp(room_hash)
                self._last_post_timestamp = int(latest) if latest is not None else -1

            post_timestamp = max(int(now), self._last_post_timestamp + 1)
            self._last_post_timestamp = post_timestamp

            # Store to database
            msg_id = self.db.insert_room_message(
                room_hash=room_hash,
                author_pubkey=client_pubkey.hex(),
                message_text=message_text,
                post_timestamp=post_timestamp,
                sender_timestamp=sender_timestamp,
                txt_type=txt_type,
            )

            if msg_id:
                # Only a stored post counts against the limit, so a sender
                # retrying through a storage fault is not then refused.
                self.client_post_times[client_key].append(now)
                logger.info(
                    f"Room '{self.room_name}': New post #{msg_id} from "
                    f"{client_pubkey[:4].hex()}: {message_text[:50]}"
                )

                # Log authenticated clients count for debugging distribution
                all_clients = self.acl.get_all_clients()
                logger.info(
                    f"Room '{self.room_name}': Message stored, will distribute to "
                    f"{len(all_clients)} authenticated client(s)"
                )

                # Refresh the author's activity timestamp (they're clearly active
                # if posting). The sync_since watermark is deliberately NOT
                # advanced here: it moves only when a push is ACKed, and self-echo
                # is already prevented by the author exclusion in the
                # unsynced-message query. Advancing it on post would skip other
                # authors' older, still-unsynced messages for this client.
                await self._submit_sync(
                    self.db.upsert_client_sync,
                    room_hash=room_hash,
                    client_pubkey=client_pubkey.hex(),
                    last_activity=time.time(),
                    push_failures=0,
                )

                # Trigger push notification
                self.next_push_time = time.time() + (PUSH_NOTIFY_DELAY_MS / 1000.0)
                self.num_posted += 1

                return True
            else:
                logger.error("Failed to store message to database")
                return False

        except Exception as e:
            logger.error(f"Error adding post: {e}", exc_info=True)
            return False

    @staticmethod
    def _backoff_remaining(sync_state: Dict) -> float:
        """Seconds left before a client with failed pushes may be retried (0 if none)."""
        failures = sync_state.get("push_failures", 0)
        if failures <= 0:
            return 0.0
        backoff_idx = min(failures, len(RETRY_BACKOFF_SCHEDULE) - 1)
        backoff_delay = RETRY_BACKOFF_SCHEDULE[backoff_idx]
        time_since_failure = time.time() - sync_state.get("updated_at", 0)
        return max(0.0, backoff_delay - time_since_failure)

    async def push_post_to_client(self, client_info, post: Dict, *, selected_since=None) -> bool:

        try:
            # SAFETY: Check client failure backoff
            client_pubkey = client_info.id.get_public_key()
            sync_state = await self._submit_sync(
                self.db.get_client_sync,
                room_hash=f"0x{self.room_hash:02X}",
                client_pubkey=client_pubkey.hex(),
            )

            if sync_state:
                failures = sync_state.get("push_failures", 0)
                if failures > 0:
                    wait_time = self._backoff_remaining(sync_state)
                    if wait_time > 0:
                        logger.debug(
                            f"Room '{self.room_name}': Client 0x{client_info.id.get_public_key()[0]:02X} "
                            f"in backoff (failure {failures}), waiting {wait_time:.0f}s"
                        )
                        return False  # Skip this client for now

            # Build message payload.
            # Timestamp is the post's own stored timestamp, not the delivery
            # time (MyMesh.cpp:56 serializes the stored post's timestamp).
            timestamp = int(post["post_timestamp"])
            # Low 2 bits carry a random attempt nonce so retries of the same
            # post get a different packet hash/ACK (MyMesh.cpp:59-60).
            flags = (TXT_TYPE_SIGNED_PLAIN << 2) | (secrets.randbits(8) & 0x03)

            # Author prefix (first 4 bytes of pubkey)
            author_pubkey = bytes.fromhex(post["author_pubkey"])
            author_prefix = author_pubkey[:4]

            # Plaintext: timestamp(4) + flags(1) + author_prefix(4) + text
            # SAFETY: Clamp at push time too, in case a legacy stored post
            # (from before this limit was enforced on write) exceeds
            # MAX_POST_TEXT_LEN bytes -- truncate at a UTF-8 codepoint boundary.
            message_text = post["message_text"]
            # The body is a C string on the wire: pushPostToClient sizes it with
            # `strlen(post.text)` for both the payload and the expected ACK. A
            # post stored with an interior NUL (the web API accepts one) would
            # otherwise be transmitted and hashed whole, while the receiver
            # stops at that NUL -- so its ACK would never match ours and the
            # push would retry until it hit the failure backoff.
            nul = message_text.find("\x00")
            if nul >= 0:
                message_text = message_text[:nul]
            if len(message_text.encode("utf-8")) > MAX_POST_TEXT_LEN:
                message_text = _truncate_utf8(message_text, MAX_POST_TEXT_LEN)
            message_bytes = message_text.encode("utf-8")
            plaintext = (
                timestamp.to_bytes(4, "little") + bytes([flags]) + author_prefix + message_bytes
            )
            # Calculate expected ACK (MeshCore signed text):
            # sha256(timestamp + flags + author_prefix + text + recipient_pubkey)[:4]
            ack_hash = CryptoUtils.sha256(plaintext + client_info.id.get_public_key())[:4]
            expected_ack_crc = int.from_bytes(ack_hash, "little")

            # Determine routing based on stored out_path
            route_type = "flood" if client_info.out_path_len < 0 else "direct"

            # Create datagram
            packet = PacketBuilder.create_datagram(
                ptype=PAYLOAD_TYPE_TXT_MSG,
                dest=client_info.id,
                local_identity=self.local_identity,
                secret=client_info.shared_secret,
                plaintext=plaintext,
                route_type=route_type,
            )

            # Add stored path for direct routing. out_path_len is the encoded
            # wire byte (bits 0-5 = hash count, bits 6-7 = hash size - 1);
            # out_path already holds exactly the path bytes.
            if route_type == "direct" and len(client_info.out_path) > 0:
                if PathUtils.is_valid_path_len(client_info.out_path_len):
                    path_byte_len = PathUtils.get_path_byte_len(client_info.out_path_len)
                    packet.path = bytearray(client_info.out_path[:path_byte_len])
                    packet.path_len = client_info.out_path_len
                else:
                    # Legacy fallback: treat stored path as 1-byte-hop path and clamp to
                    # valid encoded range (0-63 hops).
                    legacy_hops = min(len(client_info.out_path), 63)
                    packet.path = bytearray(client_info.out_path[:legacy_hops])
                    packet.path_len = legacy_hops

            # Calculate ACK timeout from the HOP count, not the encoded byte
            # (0x80 = empty 3-byte-hash path would otherwise give a ~4min wait)
            if route_type == "flood":
                ack_timeout = PUSH_ACK_TIMEOUT_FLOOD_MS / 1000.0
            else:
                if PathUtils.is_valid_path_len(client_info.out_path_len):
                    path_len = PathUtils.get_path_hash_count(client_info.out_path_len)
                else:
                    path_len = min(len(client_info.out_path), 63)
                ack_timeout = (
                    PUSH_TIMEOUT_BASE_MS + PUSH_ACK_TIMEOUT_FACTOR_MS * (path_len + 1)
                ) / 1000.0

            current_sync_since = (
                sync_state.get("sync_since", 0)
                if sync_state
                else getattr(client_info, "sync_since", 0)
            )
            if selected_since is not None and current_sync_since != selected_since:
                return False

            # SAFETY: Global transmission lock - only ONE message on the radio at
            # a time, enforced across the entire send. LoRa is serial (0.5-9s
            # airtime per message), and every room has its own sync loop sharing
            # this limiter, so the lock must be held from before we start the ACK
            # timeout clock through the blocking send. Released in `finally` so
            # backoff/exception paths above (which returned before acquiring) do
            # not, and the send path always does, free it exactly once.
            await self.global_limiter.acquire()
            try:
                written = await self._submit_sync(
                    self._record_pending_push,
                    client_pubkey,
                    current_sync_since,
                    expected_ack_crc,
                    post["post_timestamp"],
                    ack_timeout,
                )
                if not written:
                    return False
                # Send and wait for the client's delivery ACK. The injector must
                # be told the crypto ACK CRC we computed above — its default
                # (packet.get_crc()) is a packet-hash CRC no client ever sends.
                # This blocks for the entire transmission duration (0.5-9 seconds)
                self.num_post_pushes += 1
                success = await self.packet_injector(
                    packet,
                    wait_for_ack=True,
                    expected_crc=expected_ack_crc,
                    ack_timeout_s=ack_timeout,
                )
            finally:
                # SAFETY: Release the transmission lock on every path (ACK,
                # timeout, or exception during the send).
                self.global_limiter.release()

            if success:
                applied = await self._handle_ack_received(
                    client_pubkey, post["post_timestamp"], expected_ack_crc
                )
            else:
                applied = await self._handle_ack_timeout(client_pubkey, expected_ack_crc)
            if applied is False:
                logger.debug(
                    f"Room '{self.room_name}': Push to "
                    f"0x{client_info.id.get_public_key()[0]:02X} superseded by KEEP_ALIVE"
                )
                return success

            if success:
                logger.info(
                    f"Room '{self.room_name}': Pushed post to "
                    f"0x{client_info.id.get_public_key()[0]:02X} via {route_type.upper()}, ACK received"
                )
            else:
                logger.warning(
                    f"Room '{self.room_name}': Push to "
                    f"0x{client_info.id.get_public_key()[0]:02X} via {route_type.upper()} timed out"
                )
                if route_type == "direct":
                    # The stored path may be stale (a hop moved or went down).
                    # Forget it so the retry floods; the client's PATH reply to
                    # a flooded message gives us a fresh route.
                    client_info.out_path_len = -1
                    client_info.out_path = bytearray()

            return success

        except Exception as e:
            logger.error(f"Error pushing post to client: {e}", exc_info=True)
            return False

    def _record_pending_push(self, client_pubkey, sync_since, crc, post_timestamp, ack_timeout):
        room_hash = f"0x{self.room_hash:02X}"
        key = client_pubkey.hex()
        # A KEEP_ALIVE can move the cursor in either direction while the
        # push waits for the radio limiter. Recheck before saving the ACK.
        fresh = self.db.get_client_sync(room_hash=room_hash, client_pubkey=key)
        if fresh and fresh.get("sync_since", sync_since) != sync_since:
            return False
        written = self.db.upsert_client_sync(
            room_hash=room_hash,
            client_pubkey=key,
            sync_since=sync_since,
            pending_ack_crc=crc,
            push_post_timestamp=post_timestamp,
            ack_timeout_time=time.time() + ack_timeout,
        )
        if written is False:
            logger.warning(
                f"Room '{self.room_name}': push to 0x{client_pubkey[0]:02X} not sent: "
                "its pending ACK could not be stored"
            )
        return written is not False

    def _push_still_pending(self, client_pubkey: bytes, expected_ack_crc: int) -> bool:
        try:
            state = self.db.get_client_sync(
                room_hash=f"0x{self.room_hash:02X}", client_pubkey=client_pubkey.hex()
            )
        except Exception as e:
            logger.error(f"Error reading sync state: {e}")
            return True
        return not state or state.get("pending_ack_crc", 0) == expected_ack_crc

    def reset_push_failures(self, client_pubkey: bytes):
        if self._sync_shutdown is None:
            return self._submit_sync(self._reset_push_failures, client_pubkey.hex(), time.time())
        return None

    def _reset_push_failures(self, key: str, now: float) -> None:
        """An accepted request or text from the client lets pushes resume
        (firmware onPeerDataRecv: ``push_failures = 0``).

        Runs on every accepted message, so a client known to be at zero
        failures is written again only when its activity is stale.
        """
        written = self._activity_written.get(key)
        if written is not None and now - written < ACTIVITY_WRITE_INTERVAL:
            return
        try:
            written = self.db.upsert_client_sync(
                room_hash=f"0x{self.room_hash:02X}",
                client_pubkey=key,
                push_failures=0,
                last_activity=now,
            )
        except Exception as e:
            logger.error(f"Error resetting push failures: {e}")
            return
        if written is False:
            # Not stored: the next accepted message must try again.
            return
        self._activity_written[key] = now

    def reset_login_sync(self, client_pubkey: bytes, sync_since: int | None):
        if self._sync_shutdown is None:
            return self._submit_sync(
                self._reset_login_sync, client_pubkey.hex(), sync_since, time.time()
            )
        return None

    def _reset_login_sync(self, key: str, sync_since: int | None, now: float) -> None:
        cursor = (
            {"sync_since": self._stored_post_timestamp(sync_since)}
            if sync_since
            else {"sync_since": 0}
            if sync_since == 0
            else {}
        )
        try:
            self.db.upsert_client_sync(
                room_hash=f"0x{self.room_hash:02X}",
                client_pubkey=key,
                pending_ack_crc=0,
                push_post_timestamp=0,
                ack_timeout_time=0,
                push_failures=0,
                last_activity=now,
                **cursor,
            )
        except Exception as e:
            logger.warning(f"Failed to reset room sync guard state after login: {e}")

    def _forget_activity(self, client_pubkey_hex: str) -> None:
        """The stored failures or activity changed: the next reset must write."""
        self._activity_written.pop(client_pubkey_hex, None)

    def _stored_post_timestamp(self, wire_timestamp: int) -> float:
        """Keep later legacy posts in the same second eligible for delivery."""
        try:
            stored = self.db.get_first_room_post_timestamp_in_second(
                f"0x{self.room_hash:02X}", wire_timestamp
            )
        except Exception:
            stored = None
        return float(wire_timestamp) if stored is None else stored

    def handle_keep_alive(self, client_info, timestamp: int, req_data: bytes):
        """Direct KEEP_ALIVE from a logged-in client (simple_room_server).

        Body: optional LE32 timestamp of the last post the client received. A
        non-zero value forces ``sync_since``; any pending ACK is dropped. With a
        known path, answer with an ACK of sha256(timestamp, type, since,
        client key) plus the client's unsynced count, sent direct.
        """
        if self._sync_shutdown is not None:
            return None
        client_pubkey = client_info.id.get_public_key()
        since_bytes = bytes(req_data[:4]) if len(req_data) >= 4 else bytes(4)
        out_path_len = getattr(client_info, "out_path_len", -1)
        out_path = bytes(getattr(client_info, "out_path", b"") or b"")
        key = client_pubkey.hex()
        update = self._submit_sync(
            self._apply_keep_alive,
            client_pubkey,
            int.from_bytes(since_bytes, "little"),
            out_path_len is not None and out_path_len >= 0,
        )
        self._keep_alive_updates[key] = update
        update.add_done_callback(
            partial(
                self._finish_keep_alive,
                client_pubkey,
                timestamp,
                since_bytes,
                out_path,
                out_path_len,
            )
        )
        return update

    def _apply_keep_alive(self, client_pubkey, force_since, has_path):
        updates = {"pending_ack_crc": 0}
        if force_since > 0:
            since = self._stored_post_timestamp(force_since)
            # A legacy fractional cursor already past the first post in the
            # reported second stays: those posts were acknowledged.
            try:
                state = self.db.get_client_sync(
                    room_hash=f"0x{self.room_hash:02X}", client_pubkey=client_pubkey.hex()
                )
            except Exception:
                state = None
            current = (state or {}).get("sync_since") or 0
            if int(current) == force_since and current > since:
                since = current
            updates["sync_since"] = since
        try:
            applied = self.db.upsert_client_sync(
                room_hash=f"0x{self.room_hash:02X}",
                client_pubkey=client_pubkey.hex(),
                **updates,
            )
        except Exception as e:
            logger.error(f"Error applying KEEP_ALIVE: {e}")
            applied = False
        if applied is False:
            # Not applied, so not acknowledged: the client sends it again.
            return None
        if not has_path:
            return None  # firmware answers a KEEP_ALIVE only along a known path
        return min(self._get_unsynced_count(client_pubkey), 0xFF)

    def _finish_keep_alive(
        self, client_pubkey, timestamp, since_bytes, out_path, out_path_len, update
    ):
        key = client_pubkey.hex()
        if self._keep_alive_updates.get(key) is update:
            self._keep_alive_updates.pop(key)
        if update.cancelled():
            return
        try:
            unsynced = update.result()
        except Exception as e:
            logger.error(f"Error applying KEEP_ALIVE: {e}")
            return
        if unsynced is None or self._sync_shutdown is not None:
            return
        hashed = (
            int(timestamp & 0xFFFFFFFF).to_bytes(4, "little")
            + bytes([REQ_TYPE_KEEP_ALIVE])
            + since_bytes
        )
        ack_hash = CryptoUtils.sha256(hashed + client_pubkey)[:4]
        if PathUtils.is_valid_path_len(out_path_len):
            path = out_path[: PathUtils.get_path_byte_len(out_path_len)]
            encoded = out_path_len
        else:
            path = out_path[: min(len(out_path), 63)]
            encoded = len(path)
        packet = PacketBuilder.create_ack_from_bytes(
            ack_hash + bytes([unsynced]), path=path or None, path_len_encoded=encoded
        )
        if not path:
            packet.path_len = encoded

        async def _send():
            from openhop_core.node.handlers.protocol_request import (
                SERVER_RESPONSE_DELAY_MS,
            )

            await asyncio.sleep(SERVER_RESPONSE_DELAY_MS / 1000.0)
            # A newer request already waiting on SQLite may replace this ACK.
            while latest := self._keep_alive_updates.get(key):
                await asyncio.wait((latest,))
            await self.packet_injector(packet, wait_for_ack=False)

        task = asyncio.create_task(_send())
        task.add_done_callback(_log_keep_alive_failure)
        # One ACK waits per client: a newer KEEP_ALIVE replaces a queued one,
        # whose unsynced count is stale, so waiting ACKs stay bounded.
        previous = self._keep_alive_acks.get(key)
        if previous is not None and not previous.done():
            previous.cancel()
        self._keep_alive_acks[key] = task
        task.add_done_callback(
            lambda t, k=key: (
                self._keep_alive_acks.pop(k, None) if self._keep_alive_acks.get(k) is t else None
            )
        )

    async def _handle_ack_received(
        self, client_pubkey: bytes, post_timestamp: float, expected_ack_crc: int | None = None
    ):
        try:
            return await self._submit_sync(
                self._record_ack_received, client_pubkey, post_timestamp, expected_ack_crc
            )
        except Exception as e:
            logger.error(f"Error handling ACK received: {e}")

    def _record_ack_received(self, client_pubkey, post_timestamp, expected_ack_crc):
        # Keep the check and write in one turn: a KEEP_ALIVE clears pending_ack.
        if expected_ack_crc is not None and not self._push_still_pending(
            client_pubkey, expected_ack_crc
        ):
            return False
        self.db.upsert_client_sync(
            room_hash=f"0x{self.room_hash:02X}",
            client_pubkey=client_pubkey.hex(),
            sync_since=post_timestamp,
            pending_ack_crc=0,
            push_failures=0,
            last_activity=time.time(),
        )
        return True

    async def _handle_ack_timeout(self, client_pubkey: bytes, expected_ack_crc: int | None = None):
        try:
            return await self._submit_sync(
                self._record_ack_timeout, client_pubkey, expected_ack_crc
            )
        except Exception as e:
            logger.error(f"Error handling ACK timeout: {e}")

    def _record_ack_timeout(self, client_pubkey, expected_ack_crc=None):
        if expected_ack_crc is not None and not self._push_still_pending(
            client_pubkey, expected_ack_crc
        ):
            return False
        try:
            # Get current sync state
            sync_state = self.db.get_client_sync(
                room_hash=f"0x{self.room_hash:02X}", client_pubkey=client_pubkey.hex()
            )

            if sync_state:
                # Increment failure counter, clear pending_ack
                self._forget_activity(client_pubkey.hex())
                failures = sync_state.get("push_failures", 0) + 1
                self.db.upsert_client_sync(
                    room_hash=f"0x{self.room_hash:02X}",
                    client_pubkey=client_pubkey.hex(),
                    push_failures=failures,
                    pending_ack_crc=0,
                )

                if failures >= MAX_PUSH_FAILURES:
                    logger.warning(
                        f"Room '{self.room_name}': Client 0x{client_pubkey[0]:02X} "
                        f"has {failures} consecutive failures"
                    )
        except Exception as e:
            logger.error(f"Error handling ACK timeout: {e}")
        return True

    async def get_unsynced_count(self, client_pubkey: bytes) -> int:
        return await self._submit_sync(self._get_unsynced_count, client_pubkey)

    def _get_unsynced_count(self, client_pubkey: bytes) -> int:
        try:
            # Get client's sync state
            sync_state = self.db.get_client_sync(
                room_hash=f"0x{self.room_hash:02X}", client_pubkey=client_pubkey.hex()
            )

            sync_since = sync_state["sync_since"] if sync_state else 0

            return self.db.get_unsynced_count(
                room_hash=f"0x{self.room_hash:02X}",
                client_pubkey=client_pubkey.hex(),
                sync_since=sync_since,
            )
        except Exception as e:
            logger.error(f"Error getting unsynced count: {e}")
            return 0

    def _mark_evicted_clients(self):
        now = time.time()
        room_hash = f"0x{self.room_hash:02X}"
        evicted = []
        for state in self.db.get_all_room_clients(room_hash):
            last_activity = state.get("last_activity", 0)
            if last_activity == 0:
                continue
            if now - last_activity > INACTIVE_CLIENT_TIMEOUT:
                reason = f"inactive for {(now - last_activity) / 60:.0f} minutes"
            else:
                continue
            key = state["client_pubkey"]
            self._forget_activity(key)
            self.db.upsert_client_sync(room_hash=room_hash, client_pubkey=key, last_activity=0)
            evicted.append((bytes.fromhex(key), reason))
        return evicted

    async def _evict_failed_clients(self):
        try:
            # A login can update the ACL while the worker checks the sync rows.
            before = {
                c.id.get_public_key(): (c, getattr(c, "last_timestamp", None))
                for c in self.acl.get_all_clients()
            }
            for pubkey, reason in await self._submit_sync(self._mark_evicted_clients):
                client = self.acl.get_client(pubkey)
                if client is not None:
                    if client.is_admin() or before.get(pubkey) != (
                        client,
                        getattr(client, "last_timestamp", None),
                    ):
                        continue
                try:
                    self.acl.remove_client(pubkey)
                except ACLStoreError:
                    pass  # Already logged by the ACL.
                logger.info(f"Room '{self.room_name}': Evicted client 0x{pubkey[0]:02X} ({reason})")
        except Exception as e:
            logger.error(f"Error evicting failed clients: {e}", exc_info=True)

    def _select_unsynced_posts(self, client_pubkey, initial_since):
        room_hash = f"0x{self.room_hash:02X}"
        key = client_pubkey.hex()
        state = self.db.get_client_sync(room_hash=room_hash, client_pubkey=key)
        if state:
            if (
                state.get("pending_ack_crc", 0)
                or state.get("last_activity", 0) == 0
                or self._backoff_remaining(state) > 0
            ):
                return [], initial_since
            sync_since = state.get("sync_since", 0)
        else:
            sync_since = initial_since
            logger.info(
                f"Room '{self.room_name}': Initializing client "
                f"0x{client_pubkey[0]:02X} with sync_since={sync_since}"
            )
            self.db.upsert_client_sync(
                room_hash=room_hash,
                client_pubkey=key,
                sync_since=sync_since,
                last_activity=time.time(),
            )
        return (
            self.db.get_unsynced_messages(
                room_hash=room_hash,
                client_pubkey=key,
                sync_since=sync_since,
                limit=1,
            ),
            sync_since,
        )

    async def _sync_loop(self):

        # SAFETY: Stagger room startup to prevent thundering herd
        startup_delay = secrets.randbelow(5001) / 1000.0  # 0-5 second random delay
        await asyncio.sleep(startup_delay)

        logger.info(f"Room '{self.room_name}' sync loop starting (delayed {startup_delay:.1f}s)")

        while self._running:
            try:
                await asyncio.sleep(SYNC_PUSH_INTERVAL_MS / 1000.0)

                # SAFETY: Circuit breaker - stop if too many consecutive errors
                if self.consecutive_sync_errors >= MAX_CONSECUTIVE_SYNC_ERRORS:
                    logger.error(
                        f"Room '{self.room_name}': Circuit breaker tripped! "
                        f"{self.consecutive_sync_errors} consecutive errors. Pausing for {DB_ERROR_RETRY_DELAY}s"
                    )
                    await asyncio.sleep(DB_ERROR_RETRY_DELAY)
                    self.consecutive_sync_errors = 0  # Reset after pause
                    continue

                # SAFETY: Periodic eviction check (every 5 minutes)
                if time.time() - self.last_eviction_check > self.eviction_check_interval:
                    await self._evict_failed_clients()
                    self.last_eviction_check = time.time()

                # Periodic cleanup check (every 10 minutes)
                if time.time() - self.last_cleanup_time > self.cleanup_interval:
                    await self._cleanup_old_messages()
                    self.last_cleanup_time = time.time()

                # Check if it's time to push
                if time.time() < self.next_push_time:
                    continue

                # Get all clients for this room
                all_clients = self.acl.get_all_clients()
                if not all_clients:
                    # Only log once when transitioning from clients to no clients
                    # to avoid log spam when room is idle
                    self.next_push_time = time.time() + 1.0  # Check again in 1 second
                    continue

                # SAFETY: Limit number of clients
                if len(all_clients) > MAX_CLIENTS_PER_ROOM:
                    logger.warning(
                        f"Room '{self.room_name}': Too many clients ({len(all_clients)} > {MAX_CLIENTS_PER_ROOM})"
                    )
                    all_clients = all_clients[:MAX_CLIENTS_PER_ROOM]

                # Check for ACK timeouts first
                await self._check_ack_timeouts()

                # Track how many clients we've checked in this iteration
                clients_checked = 0
                max_checks = len(all_clients)

                # Round-robin: find next active client
                while clients_checked < max_checks:
                    # Get next client
                    if self.next_client_idx >= len(all_clients):
                        self.next_client_idx = 0

                    client = all_clients[self.next_client_idx]
                    self.next_client_idx = (self.next_client_idx + 1) % len(all_clients)
                    clients_checked += 1

                    # An entry loaded from the stored ACL, or added by setperm,
                    # has not logged in since: firmware skips clients with no
                    # activity, so a restart does not push to every admin.
                    if not getattr(client, "last_activity", 0):
                        logger.debug(
                            f"Skipping client 0x{client.id.get_public_key()[0]:02X} "
                            f"(no activity since load)"
                        )
                        continue

                    unsynced, sync_since = await self._submit_sync(
                        self._select_unsynced_posts,
                        client.id.get_public_key(),
                        getattr(client, "sync_since", 0),
                    )

                    if unsynced:
                        post = unsynced[0]
                        logger.debug(
                            f"Room '{self.room_name}': Client 0x{client.id.get_public_key()[0]:02X} "
                            f"has unsynced message #{post['id']}, post_timestamp={post['post_timestamp']:.1f}"
                        )
                        # Burst timestamps can run ahead of the actual creation time.
                        created_at = post.get("created_at", post["post_timestamp"])
                        now = time.time()
                        if now >= created_at + POST_SYNC_DELAY_SECS:
                            # Push this post
                            await self.push_post_to_client(client, post, selected_since=sync_since)
                            self.next_push_time = time.time() + (SYNC_PUSH_INTERVAL_MS / 1000.0)
                            break  # Exit the while loop
                        else:
                            # Not ready yet, check sooner
                            self.next_push_time = time.time() + (SYNC_PUSH_INTERVAL_MS / 8000.0)
                            break  # Exit the while loop
                    else:
                        # No unsynced posts for this client, try next client
                        continue

                # If we checked all clients and none were active/ready
                if clients_checked >= max_checks:
                    # All clients skipped or no messages - wait longer before next check
                    self.next_push_time = time.time() + 5.0  # Wait 5 seconds

                # SAFETY: Reset error counter on successful iteration
                self.consecutive_sync_errors = 0

            except asyncio.CancelledError:
                break
            except Exception as e:
                # SAFETY: Track consecutive errors for circuit breaker
                self.consecutive_sync_errors += 1
                logger.error(
                    f"Room '{self.room_name}': Sync loop error #{self.consecutive_sync_errors}: {e}",
                    exc_info=True,
                )

                # SAFETY: Back off on errors
                backoff = min(self.consecutive_sync_errors, 10)  # Cap at 10 seconds
                await asyncio.sleep(backoff)

        logger.info(f"Room '{self.room_name}' sync loop stopped")

    async def _check_ack_timeouts(self):
        try:
            await self._submit_sync(self._expire_pending_acks)
        except Exception as e:
            logger.error(f"Error checking ACK timeouts: {e}")

    def _expire_pending_acks(self):
        now = time.time()
        for state in self.db.get_all_room_clients(f"0x{self.room_hash:02X}"):
            if state["pending_ack_crc"] != 0 and now >= state.get("ack_timeout_time", 0):
                self._record_ack_timeout(bytes.fromhex(state["client_pubkey"]))

    async def _cleanup_old_messages(self):
        try:
            deleted = self.db.cleanup_old_messages(
                room_hash=f"0x{self.room_hash:02X}", keep_count=self.max_posts
            )
            if deleted > 0:
                logger.info(f"Room '{self.room_name}': Cleaned up {deleted} old messages")
        except Exception as e:
            logger.error(f"Error cleaning up old messages: {e}")
