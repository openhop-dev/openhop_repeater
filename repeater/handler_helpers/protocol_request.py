"""
Protocol request (REQ) handling helper for openHop Repeater.

Provides repeater-specific callbacks for status and telemetry requests.
"""

import asyncio
import functools
import logging
import struct
import time

from openhop_core.node.handlers.protocol_request import (
    REQ_TYPE_GET_ACCESS_LIST,
    REQ_TYPE_GET_NEIGHBOURS,
    REQ_TYPE_GET_OWNER_INFO,
    REQ_TYPE_GET_STATUS,
    REQ_TYPE_GET_TELEMETRY_DATA,
    REQ_TYPE_KEEP_ALIVE,
    REQ_TYPE_SUBSCRIBE,
    REQ_TYPE_UNSUBSCRIBE,
    ProtocolRequestHandler,
)
from openhop_core.protocol import PathUtils
from openhop_core.protocol.cayenne_lpp import (
    TELEM_CHANNEL_SELF,
    encode_barometric_pressure,
    encode_current,
    encode_direction,
    encode_luminosity,
    encode_percentage,
    encode_power,
    encode_relative_humidity,
    encode_temperature,
    encode_voltage,
)
from openhop_core.protocol.constants import (
    CIPHER_BLOCK_SIZE,
    CIPHER_MAC_SIZE,
    MAX_PACKET_PAYLOAD,
    TELEM_PERM_ENVIRONMENT,
)

from repeater import telemetry_subscriptions

from repeater.sensors.voltage import battery_voltage_mv

logger = logging.getLogger("ProtocolRequestHelper")

# MeshCore simple_repeater and simple_room_server use SERVER_RESPONSE_DELAY = 300 ms.
SERVER_RESPONSE_DELAY_MS = 300

_ACCESS_LIST_ENTRY_SIZE = 7
_RESPONSE_TAG_SIZE = 4
# Two address bytes and the MAC sit outside the block-aligned plaintext.
_DATAGRAM_CIPHER_BLOCKS = (MAX_PACKET_PAYLOAD - 2 - CIPHER_MAC_SIZE) // CIPHER_BLOCK_SIZE
_ACCESS_LIST_MAX_DATA = _DATAGRAM_CIPHER_BLOCKS * CIPHER_BLOCK_SIZE - _RESPONSE_TAG_SIZE

# Counters that ``clear stats`` resets for one identity (firmware clearStats:
# radio, Dispatcher and duplicate-table counters; air time and uptime stay).
_CLEARABLE_COUNTERS = (
    "n_packets_recv",
    "n_packets_sent",
    "n_sent_flood",
    "n_sent_direct",
    "n_recv_flood",
    "n_recv_direct",
    "n_direct_dups",
    "n_flood_dups",
    "n_recv_errors",
)


def _sat_u16(value) -> int:
    """Saturate to a C ``uint16_t`` (firmware clamps its duplicate counters)."""
    return min(max(int(value or 0), 0), 0xFFFF)


def _sat_i16(value) -> int:
    """Saturate to a C ``int16_t`` (RSSI, noise floor, SNR x4)."""
    return min(max(int(value or 0), -0x8000), 0x7FFF)


def _wrap_u32(value) -> int:
    """Wrap to a C ``uint32_t``, as firmware's counters do."""
    return int(value or 0) & 0xFFFFFFFF


class ProtocolRequestHelper:
    """Provides repeater-specific protocol request handlers."""

    def __init__(
        self,
        identity_manager,
        packet_injector=None,
        acl_dict=None,
        radio=None,
        engine=None,
        neighbor_tracker=None,
        config=None,
        sensor_manager=None,
        room_server_lookup=None,
    ):

        self.identity_manager = identity_manager
        self.packet_injector = packet_injector
        self.acl_dict = acl_dict or {}
        self.radio = radio
        self.engine = engine
        self.neighbor_tracker = neighbor_tracker
        self.config = config or {}
        self.sensor_manager = sensor_manager
        # fn(hash_byte) -> RoomServer or None, for a room's post counters,
        # KEEP_ALIVE and push-failure reset.
        self.room_server_lookup = room_server_lookup
        # fn() -> the RegionEntry mesh.default_region names, or None: the
        # scope a telemetry subscription takes when its request had none.
        self.default_region_fn = None

        # Dictionary of core handlers keyed by dest_hash
        self.handlers = {}
        # Sticky ERR_EVENT_* flags per identity (firmware Dispatcher::_err_flags).
        self._err_flags = {}
        # Counter values at the last ``clear stats``, per identity.
        self._status_baselines = {}

    def note_error_event(self, hash_byte: int, flag: int) -> None:
        """Set a sticky ``err_events`` flag for one identity's status reply."""
        self._err_flags[hash_byte] = self._err_flags.get(hash_byte, 0) | (flag & 0xFFFF)

    def error_flags(self, hash_byte: int) -> int:
        return self._err_flags.get(hash_byte, 0)

    def clear_stats(self, hash_byte: int) -> bool:
        """``clear stats``: restart this identity's status counters and error flags.

        The engine's counters also feed the dashboard, so they are not zeroed:
        the status reply reports them relative to this snapshot instead.
        """
        values = self._status_counters()
        self._status_baselines[hash_byte] = {k: values[k] for k in _CLEARABLE_COUNTERS}
        self._err_flags.pop(hash_byte, None)
        return True

    def _room_server(self, hash_byte: int):
        lookup = self.room_server_lookup
        if lookup is None:
            return None
        try:
            return lookup(hash_byte)
        except Exception:
            return None

    def register_identity(self, name: str, identity, identity_type: str = "repeater"):

        hash_byte = identity.get_public_key()[0]

        # Get ACL for this identity
        identity_acl = self.acl_dict.get(hash_byte)
        if not identity_acl:
            logger.warning(f"Cannot register identity '{name}': no ACL for hash 0x{hash_byte:02X}")
            return

        # Create ACL contacts wrapper
        acl_contacts = self._create_acl_contacts_wrapper(identity_acl)

        is_room = identity_type == "room_server"
        status = functools.partial(self._handle_get_status, hash_byte=hash_byte, room=is_room)
        if is_room:
            # simple_room_server handleRequest: status (room layout), telemetry,
            # admin-only access list, and a direct KEEP_ALIVE answered by ACK.
            request_handlers = {
                REQ_TYPE_GET_STATUS: status,
                REQ_TYPE_GET_TELEMETRY_DATA: self._handle_get_telemetry,
                REQ_TYPE_GET_ACCESS_LIST: self._make_handle_get_access_list(
                    identity_acl, admins_only=True
                ),
                REQ_TYPE_KEEP_ALIVE: functools.partial(
                    self._handle_room_keep_alive, hash_byte=hash_byte
                ),
            }
        else:
            request_handlers = {
                REQ_TYPE_GET_STATUS: status,
                REQ_TYPE_GET_TELEMETRY_DATA: self._handle_get_telemetry,
                REQ_TYPE_GET_ACCESS_LIST: self._make_handle_get_access_list(identity_acl),
                REQ_TYPE_GET_NEIGHBOURS: self._handle_get_neighbours,
                REQ_TYPE_GET_OWNER_INFO: self._handle_get_owner_info,
                # MeshCore 1.19: telemetry pushes, on repeaters only.
                REQ_TYPE_SUBSCRIBE: self._handle_subscribe,
                REQ_TYPE_UNSUBSCRIBE: self._handle_unsubscribe,
            }

        # Create core handler
        handler = ProtocolRequestHandler(
            local_identity=identity,
            contacts=acl_contacts,
            get_client_fn=lambda src_hash: self._get_client_from_acl(identity_acl, src_hash),
            get_clients_fn=lambda src_hash: self._get_clients_from_acl(identity_acl, src_hash),
            request_handlers=request_handlers,
            log_fn=logger.info,
            replay_mode="room" if is_room else "repeater",
            on_request_accepted=(
                functools.partial(self._on_room_request_accepted, hash_byte) if is_room else None
            ),
        )

        self.handlers[hash_byte] = {
            "handler": handler,
            "identity": identity,
            "name": name,
            "type": identity_type,
        }

        logger.info(f"Registered protocol request handler for '{name}': hash=0x{hash_byte:02X}")

    def unregister_identity(self, identity) -> bool:
        """Stop answering requests for ``identity`` (deleted, or given a new key)."""
        pubkey = identity.get_public_key()
        entry = self.handlers.get(pubkey[0])
        if entry is not None and entry["identity"].get_public_key() == pubkey:
            del self.handlers[pubkey[0]]
            return True
        return False

    def _create_acl_contacts_wrapper(self, acl):
        """Create contacts wrapper from ACL."""

        class ACLContactsWrapper:
            def __init__(self, identity_acl):
                self._acl = identity_acl

            @property
            def contacts(self):
                return self._acl.get_all_clients()

        return ACLContactsWrapper(acl)

    def _get_client_from_acl(self, acl, src_hash: int):
        """Get client from ACL by source hash."""
        clients = self._get_clients_from_acl(acl, src_hash)
        return clients[0] if clients else None

    def _get_clients_from_acl(self, acl, src_hash: int):
        """Get all ACL clients whose public-key first byte matches source hash."""
        matches = []
        for client_info in acl.get_all_clients():
            if client_info.id.get_public_key()[0] == src_hash:
                matches.append(client_info)
        return matches

    async def process_request_packet(self, packet):

        try:
            if len(packet.payload) < 2:
                return False

            dest_hash = packet.payload[0]

            handler_info = self.handlers.get(dest_hash)
            if not handler_info:
                return False

            # Let the core handler decrypt and build a response. It returns a
            # HandlerResult: authenticated is False when the one-byte dest hash
            # collided with ours but the REQ did not decrypt for a local client —
            # do not consume it, so the engine can still forward/re-flood it.
            result = await handler_info["handler"](packet)
            if not result.authenticated:
                logger.debug(
                    f"REQ dest 0x{dest_hash:02X} did not decrypt for a local identity "
                    f"(hash collision), allowing forward"
                )
                return False

            # Send response after delay
            if result.response and self.packet_injector:
                await asyncio.sleep(SERVER_RESPONSE_DELAY_MS / 1000.0)
                await self.packet_injector(result.response, wait_for_ack=False)

            packet.mark_do_not_retransmit()
            return True

        except Exception as e:
            logger.error(f"Error processing protocol request: {e}", exc_info=True)
            return False

    def _status_counters(self) -> dict:
        """The node's current status figures, before any ``clear stats`` baseline."""
        # Battery Readings: uses first configured sensor that reports bus/pack voltage.
        readings = self._get_sensor_readings()
        batt = battery_voltage_mv(readings)

        total_up_time_secs = int(getattr(self.engine, "uptime_seconds", 0))

        # Radio: noise floor, last RSSI, last SNR (firmware stores SNR × 4)
        if self.radio:
            # The engine's sampler keeps the noise floor; asking a KISS modem
            # here blocks the loop for up to its command timeout.
            cached = getattr(self.engine, "get_cached_noise_floor", None)
            if callable(cached):
                noise_floor = int(cached() or 0)
            else:
                noise_floor = int(getattr(self.radio, "get_noise_floor", lambda: 0)() or 0)
            get_rssi = getattr(self.radio, "get_last_rssi", None)
            rssi = get_rssi() if callable(get_rssi) else getattr(self.radio, "last_rssi", None)
            try:
                last_rssi = int(rssi or 0)
            except (TypeError, ValueError, OverflowError):
                last_rssi = 0
            if last_rssi <= -200:
                last_rssi = 0
            if callable(getattr(self.radio, "get_last_snr", None)):
                last_snr = int((self.radio.get_last_snr() or 0) * 4)
            else:
                last_snr = int((getattr(self.radio, "last_snr", 0) or 0) * 4)
        else:
            noise_floor = 0
            last_rssi = 0
            last_snr = 0

        # Packet counts: prefer engine (rx_count, forwarded_count); fall back to radio if present
        if self.engine:
            n_packets_recv = getattr(self.engine, "rx_count", 0)
            n_packets_sent = getattr(self.engine, "forwarded_count", 0)
        elif self.radio:
            n_packets_recv = getattr(self.radio, "packets_received", 0) or 0
            n_packets_sent = getattr(self.radio, "packets_sent", 0) or 0
        else:
            n_packets_recv = 0
            n_packets_sent = 0

        # Airtime (AirtimeManager uses total_airtime_ms for TX; total_rx_airtime_ms if we track RX)
        total_air_time_secs = 0
        total_rx_air_time_secs = 0
        if self.engine:
            # The whole node's airtime, not the default radio's channel: this is
            # the MeshCore wire field other nodes read, and a bridge that
            # reported one of its two radios would be under-stating itself.
            stats = None
            node_stats = getattr(self.engine, "airtime_stats", None)
            if callable(node_stats):
                try:
                    stats = node_stats()
                except Exception:
                    stats = None
            if stats:
                total_air_time_secs = int(stats.get("total_airtime_ms", 0) or 0) // 1000
                total_rx_air_time_secs = int(stats.get("total_rx_airtime_ms", 0) or 0) // 1000
            else:
                am = getattr(self.engine, "airtime_mgr", None) or getattr(
                    self.engine, "airtime_manager", None
                )
                if am is not None:
                    total_air_time_secs = int(getattr(am, "total_airtime_ms", 0) or 0) // 1000
                    total_rx_air_time_secs = int(getattr(am, "total_rx_airtime_ms", 0) or 0) // 1000

        # Routing stats (flood/direct and dups - from engine when available)
        n_sent_flood = getattr(self.engine, "sent_flood_count", 0) if self.engine else 0
        n_sent_direct = getattr(self.engine, "sent_direct_count", 0) if self.engine else 0
        n_recv_flood = getattr(self.engine, "recv_flood_count", 0) if self.engine else 0
        n_recv_direct = getattr(self.engine, "recv_direct_count", 0) if self.engine else 0
        n_direct_dups = getattr(self.engine, "direct_dup_count", 0) if self.engine else 0
        n_flood_dups = getattr(self.engine, "flood_dup_count", 0) if self.engine else 0
        # Via the engine, so this reports the whole node: on a bridge, reading
        # self.radio answers for the default endpoint only and a deaf backhaul
        # never reaches the client asking for status.
        n_recv_errors = 0
        node_crc_errors = getattr(self.engine, "get_crc_error_count", None) if self.engine else None
        if callable(node_crc_errors):
            n_recv_errors = int(node_crc_errors() or 0)
        elif self.radio:
            n_recv_errors = int(getattr(self.radio, "crc_error_count", 0) or 0)

        return {
            "batt": batt,
            "curr_tx_queue_len": self._tx_queue_len(),
            "noise_floor": noise_floor,
            "last_rssi": last_rssi,
            "last_snr": last_snr,
            "n_packets_recv": n_packets_recv,
            "n_packets_sent": n_packets_sent,
            "total_air_time_secs": total_air_time_secs,
            "total_up_time_secs": total_up_time_secs,
            "n_sent_flood": n_sent_flood,
            "n_sent_direct": n_sent_direct,
            "n_recv_flood": n_recv_flood,
            "n_recv_direct": n_recv_direct,
            "n_direct_dups": n_direct_dups,
            "n_flood_dups": n_flood_dups,
            "total_rx_air_time_secs": total_rx_air_time_secs,
            "n_recv_errors": n_recv_errors,
        }

    def _tx_queue_len(self) -> int:
        """Packets waiting to transmit (firmware ``_mgr->getOutboundTotal()``)."""
        pending = getattr(self.engine, "pending_tx_count", 0) if self.engine else 0
        try:
            return int(pending() if callable(pending) else pending)
        except (TypeError, ValueError):
            return 0

    def _handle_get_status(
        self,
        client,
        timestamp: int,
        req_data: bytes,
        *,
        hash_byte=None,
        room: bool = False,
    ):
        """Build the firmware status struct for this identity.

        A repeater answers a 56-byte RepeaterStats (simple_repeater/MyMesh.h); a
        room server a 52-byte ServerStats (simple_room_server/MyMesh.h), whose
        last four bytes are uint16 n_posted and n_post_push.
        """
        v = self._status_counters()
        baseline = self._status_baselines.get(hash_byte, {})
        for key, base in baseline.items():
            # A counter that went backwards (engine restart) restarts from zero.
            v[key] = v[key] - base if v[key] >= base else v[key]

        # Every value is fitted to its C field first: struct.pack raises on an
        # out-of-range int, which would drop the whole reply. Firmware saturates
        # the uint16 duplicate counters at 0xFFFF; its uint32 counters wrap.
        common = (
            _sat_u16(v["batt"]),  # battery in mV
            _sat_u16(v["curr_tx_queue_len"]),
            _sat_i16(v["noise_floor"]),
            _sat_i16(v["last_rssi"]),
            _wrap_u32(v["n_packets_recv"]),
            _wrap_u32(v["n_packets_sent"]),
            _wrap_u32(v["total_air_time_secs"]),
            _wrap_u32(v["total_up_time_secs"]),
            _wrap_u32(v["n_sent_flood"]),
            _wrap_u32(v["n_sent_direct"]),
            _wrap_u32(v["n_recv_flood"]),
            _wrap_u32(v["n_recv_direct"]),
            self.error_flags(hash_byte) & 0xFFFF,
            _sat_i16(v["last_snr"]),
            _sat_u16(v["n_direct_dups"]),
            _sat_u16(v["n_flood_dups"]),
        )
        if room:
            room_server = self._room_server(hash_byte)
            n_posted = getattr(room_server, "num_posted", 0) if room_server else 0
            n_post_push = getattr(room_server, "num_post_pushes", 0) if room_server else 0
            # uint16 counters that wrap, as firmware's do.
            stats = struct.pack(
                "<HHhhIIIIIIIIHhHHHH",
                *common,
                int(n_posted) & 0xFFFF,
                int(n_post_push) & 0xFFFF,
            )
        else:
            stats = struct.pack(
                "<HHhhIIIIIIIIHhHHII",
                *common,
                _wrap_u32(v["total_rx_air_time_secs"]),
                _wrap_u32(v["n_recv_errors"]),
            )

        logger.debug(
            "GET_STATUS: uptime=%ds, noise=%ddBm, rssi=%ddBm, snr=%.1fdB, rx=%s, tx=%s",
            v["total_up_time_secs"],
            v["noise_floor"],
            v["last_rssi"],
            v["last_snr"] / 4.0,
            v["n_packets_recv"],
            v["n_packets_sent"],
        )

        return stats

    def _on_room_request_accepted(self, hash_byte: int, client, timestamp: int) -> None:
        """simple_room_server: an accepted REQ resets the client's push failures."""
        room_server = self._room_server(hash_byte)
        if room_server is not None:
            room_server.reset_push_failures(client.id.get_public_key())

    def _handle_room_keep_alive(
        self, client, timestamp: int, req_data: bytes, packet=None, *, hash_byte=None
    ):
        """simple_room_server KEEP_ALIVE: answered by ACK, never by a RESPONSE.

        Only a direct-routed KEEP_ALIVE counts; a flood one reaches handleRequest,
        which has no case for it and so sends nothing.
        """
        if packet is None or not packet.is_route_direct():
            return None
        room_server = self._room_server(hash_byte)
        if room_server is None:
            return None
        room_server.handle_keep_alive(client, timestamp, req_data)
        return None

    def _handle_subscribe(self, client, timestamp: int, req_data: bytes, packet=None):
        return telemetry_subscriptions.handle_subscribe(
            client, req_data, packet, default_region_fn=self.default_region_fn
        )

    def _handle_unsubscribe(self, client, timestamp: int, req_data: bytes):
        return telemetry_subscriptions.handle_unsubscribe(client, req_data)

    def subscription_targets(self):
        """``(identity, acl)`` of each identity that takes telemetry subscriptions."""
        for hash_byte, entry in list(self.handlers.items()):
            if entry.get("type") != "repeater":
                continue
            acl = self.acl_dict.get(hash_byte)
            if acl is not None:
                yield entry["identity"], acl

    def _handle_get_telemetry(self, client, timestamp: int, req_data: bytes):
        """Return CayenneLPP telemetry: base voltage + configured sensors.

        Matches C++ simple_repeater/simple_room_server handleRequest
        REQ_TYPE_GET_TELEMETRY_DATA. req_data[0] is the inverse permission mask
        (firmware payload[1]); guests are restricted to base telemetry. The base
        voltage entry on TELEM_CHANNEL_SELF is always emitted. Environment
        sensors are appended only when the mask grants environment access.

        The firmware's MCU-temperature append is intentionally not mirrored: only
        configured sensors are reported.
        """
        # Inverse mask -> permission mask (firmware: perm_mask = ~payload[1]).
        inverse_mask = req_data[0] if len(req_data) >= 1 else 0
        perm_mask = (~inverse_mask) & 0xFF

        # Guests get base telemetry only (firmware: PERM_ACL_GUEST -> perm_mask 0)
        # unless the operator opts in with repeater.telemetry.guest_environment,
        # which publishes the local sensor block (weather, supply voltage) to any
        # client holding the guest password. Off by default: the firmware grant
        # is a privacy boundary, not an oversight.
        if hasattr(client, "is_guest") and client.is_guest():
            if self._guest_environment_allowed():
                # Narrow, never widen: a guest may only claim the environment
                # grant, whatever inverse mask it sent.
                perm_mask &= TELEM_PERM_ENVIRONMENT
            else:
                perm_mask = 0x00
        return self.build_telemetry(perm_mask)

    def build_telemetry(self, perm_mask: int = 0xFF) -> bytes:
        """CayenneLPP telemetry for ``perm_mask``: base voltage, then sensors if allowed.

        The subscription push reads it with every permission, as firmware's
        ``querySensors(0xFF, ...)``.
        """
        readings = self._get_sensor_readings()

        # Base voltage entry: configured UPS/battery voltage when available,
        # else 0.0 V (voltage-only floor, mirroring the companion self-telemetry).
        lpp = bytearray(encode_voltage(TELEM_CHANNEL_SELF, self._battery_voltage(readings)))

        # Each sensor reading owns TELEM_CHANNEL_STRIDE channels (see the map on
        # _encode_sensor_reading) so a quantity group keeps a stable channel even
        # when an earlier group is empty. Only quantities with a real CayenneLPP
        # type are emitted; a reading that emits nothing consumes no channels.
        if perm_mask & TELEM_PERM_ENVIRONMENT:
            channel = TELEM_CHANNEL_SELF + 1
            for reading in readings:
                if channel + self.TELEM_CHANNEL_STRIDE - 1 > 0xFF:
                    logger.warning(
                        "Telemetry channel space exhausted at channel %d; dropping remaining readings",
                        channel,
                    )
                    break
                entry, channel = self._encode_sensor_reading(channel, reading)
                if entry:
                    lpp.extend(entry)

        logger.debug(
            "GET_TELEMETRY: perm_mask=0x%02X, %d LPP bytes",
            perm_mask,
            len(lpp),
        )
        return bytes(lpp)

    def _get_sensor_readings(self):
        """Return the latest cached sensor readings (empty list if unavailable)."""
        if not self.sensor_manager:
            return []
        try:
            summary = self.sensor_manager.get_summary()
            return summary.get("readings", []) or []
        except Exception as exc:
            logger.debug("Could not read sensor summary: %s", exc)
            return []

    @staticmethod
    def _battery_voltage(readings) -> float:
        """Use the same battery/bus selection as companion status, in volts."""
        return battery_voltage_mv(readings) / 1000.0

    @staticmethod
    def _encode_power_reading(channel: int, reading) -> bytes:
        """Encode a voltage/current/power reading as CayenneLPP, or b"" if none.

        TODO: a multi-rail sensor (e.g. INA3221) would need one channel per
        rail here, not one channel for the whole reading.
        """
        if not reading.get("ok"):
            return b""
        data = reading.get("data") or {}
        out = bytearray()
        voltage = data.get("bus_voltage_v")
        if voltage is not None:
            try:
                out.extend(encode_voltage(channel, float(voltage)))
            except (TypeError, ValueError):
                pass
        current = data.get("current_ma")
        if current is not None:
            try:
                out.extend(encode_current(channel, float(current) / 1000.0))
            except (TypeError, ValueError):
                pass
        power = data.get("power_mw")
        if power is not None:
            try:
                power_mw = float(power)
                watts = int(power_mw / 1000.0)
                if power_mw >= 0.0 and watts <= 0xFFFF:
                    out.extend(encode_power(channel, watts))
            except (TypeError, ValueError, OverflowError):
                pass
        return bytes(out)

    @staticmethod
    def _encode_environment_reading(channel: int, reading) -> bytes:
        """Encode a temperature/humidity/pressure reading as CayenneLPP, or b"" if none.

        Follows the firmware SHT/BME query order: temperature, relative
        humidity, then barometric pressure, all on the same channel.
        """
        if not reading.get("ok"):
            return b""
        data = reading.get("data") or {}
        out = bytearray()
        temperature = data.get("temperature_c")
        if temperature is not None:
            try:
                out.extend(encode_temperature(channel, float(temperature)))
            except (TypeError, ValueError):
                pass
        humidity = data.get("humidity_pct")
        if humidity is not None:
            try:
                out.extend(encode_relative_humidity(channel, float(humidity)))
            except (TypeError, ValueError):
                pass
        pressure = data.get("pressure_hpa")
        if pressure is not None:
            try:
                out.extend(encode_barometric_pressure(channel, float(pressure)))
            except (TypeError, ValueError):
                pass
        return bytes(out)

    def _guest_environment_allowed(self) -> bool:
        """True when repeater.telemetry.guest_environment is enabled."""
        config = self.config if isinstance(self.config, dict) else {}
        section = config.get("repeater", {})
        telemetry = section.get("telemetry", {}) if isinstance(section, dict) else {}
        return (
            bool(telemetry.get("guest_environment", False))
            if isinstance(telemetry, dict)
            else False
        )

    # ---- telemetry channel map -------------------------------------------
    # Each sensor reading owns TELEM_CHANNEL_STRIDE channels so a quantity group
    # keeps a stable channel even when an earlier group is empty. The order is
    # part of the wire contract; clients decode by (channel, type):
    #
    #   +0  power        voltage, current, power (one rail)
    #   +1  environment  temperature, humidity, barometric pressure
    #   +2  wind         direction (deg)
    #   +3  supply       supply/array voltage, battery %
    #   +4  illuminance  only when the sensor reports real lux
    #
    # Wind SPEED, rain rate, rain totals and UV index have no CayenneLPP type,
    # and carrying them in a generic numeric field makes clients render them as
    # "Analog Input", which reads as a wrong measurement rather than a missing
    # one - they stay in the reading dict for the web UI/MQTT and off the air.
    TELEM_CHANNEL_STRIDE = 5
    TELEM_GROUP_POWER = 0
    TELEM_GROUP_ENVIRONMENT = 1
    TELEM_GROUP_WIND = 2
    TELEM_GROUP_SUPPLY = 3
    TELEM_GROUP_SOLAR = 4

    @classmethod
    def _encode_sensor_reading(cls, channel: int, reading):
        """Encode one reading across the channel map; returns (bytes, next channel)."""
        out = bytearray()
        out.extend(cls._encode_power_reading(channel + cls.TELEM_GROUP_POWER, reading))
        out.extend(cls._encode_environment_reading(channel + cls.TELEM_GROUP_ENVIRONMENT, reading))
        out.extend(cls._encode_wind_group(channel + cls.TELEM_GROUP_WIND, reading))
        out.extend(cls._encode_solar_group(channel + cls.TELEM_GROUP_SOLAR, reading))
        out.extend(cls._encode_supply_group(channel + cls.TELEM_GROUP_SUPPLY, reading))
        if not out:
            # A reading with no telemetry (e.g. host hardware stats) must not
            # consume channels: later readings would shift for every client.
            return b"", channel
        return bytes(out), channel + cls.TELEM_CHANNEL_STRIDE

    @staticmethod
    def _encode_supply_group(channel: int, reading) -> bytes:
        """Supply group: supply/array voltage and battery percent.

        Kept off the power channel because that channel already carries a
        voltage: two LPP_VOLTAGE entries on one channel is a decoder hazard,
        whereas the same type on two channels is unambiguous.
        """
        if not reading.get("ok"):
            return b""
        data = reading.get("data") or {}
        out = bytearray()
        supply = data.get("supply_voltage_v")
        if supply is not None:
            try:
                out.extend(encode_voltage(channel, float(supply)))
            except (TypeError, ValueError):
                pass
        battery = data.get("battery_percent")
        if battery is not None:
            try:
                out.extend(encode_percentage(channel, float(battery)))
            except (TypeError, ValueError):
                pass
        return bytes(out)

    @staticmethod
    def _encode_wind_group(channel: int, reading) -> bytes:
        """Wind group: bearing only (speed has no LPP type)."""
        if not reading.get("ok"):
            return b""
        direction = (reading.get("data") or {}).get("wind_dir_deg")
        if direction is None:
            return b""
        try:
            return encode_direction(channel, float(direction))
        except (TypeError, ValueError):
            return b""

    @staticmethod
    def _encode_solar_group(channel: int, reading) -> bytes:
        """Solar group: illuminance in lux.

        Only a sensor that actually measures illuminance is encoded. Irradiance
        (W/m2, what most weather stations report) is a different quantity:
        sending it in the lux field is off by ~100x and mislabels the reading,
        so it stays in the reading dict for the web UI/MQTT instead.
        """
        if not reading.get("ok"):
            return b""
        lux = (reading.get("data") or {}).get("illuminance_lux")
        if lux is None:
            return b""
        try:
            return encode_luminosity(channel, float(lux))
        except (TypeError, ValueError):
            return b""

    def _make_handle_get_access_list(self, identity_acl, admins_only: bool = False):
        """Create a closure for GET_ACCESS_LIST bound to a specific identity ACL."""

        def _handler(client, timestamp: int, req_data: bytes, *, packet=None):
            return self._handle_get_access_list(
                client, timestamp, req_data, identity_acl, admins_only=admins_only, packet=packet
            )

        return _handler

    def _handle_get_access_list(
        self,
        client,
        timestamp: int,
        req_data: bytes,
        identity_acl,
        admins_only: bool = False,
        *,
        packet=None,
    ):
        """Return ACL entries: [pub_key_prefix(6) + permissions(1)] per client.

        Admin-only. Matches C++ simple_repeater handleRequest REQ_TYPE_GET_ACCESS_LIST.
        """
        if not hasattr(client, "is_admin") or not client.is_admin():
            logger.debug("GET_ACCESS_LIST rejected: client is not admin")
            return None

        # req_data[0] and req_data[1] are reserved bytes; must both be 0
        if len(req_data) >= 2 and (req_data[0] != 0 or req_data[1] != 0):
            logger.debug("GET_ACCESS_LIST: reserved bytes non-zero, ignoring")
            return None

        max_data = _ACCESS_LIST_MAX_DATA
        if packet is not None and packet.is_route_flood():
            path_len = (
                PathUtils.get_path_byte_len(packet.path_len)
                if PathUtils.is_valid_path_len(packet.path_len)
                else 0
            )
            # Match create_path_return's combined path and extra-data limit.
            max_data = (
                MAX_PACKET_PAYLOAD - 2 - CIPHER_BLOCK_SIZE - 5 - path_len - _RESPONSE_TAG_SIZE
            )

        result = bytearray()
        for ci in identity_acl.get_all_clients():
            if len(result) + _ACCESS_LIST_ENTRY_SIZE > max_data:
                break
            if admins_only and not ci.is_admin():
                continue  # simple_room_server lists admins only
            if ci.permissions == 0:
                # Skip deleted entries. Firmware does the same check verbatim,
                # so plain guests (role 0, no extra bits) are deliberately
                # absent from the access list on both implementations.
                continue
            pubkey = ci.id.get_public_key()
            result.extend(pubkey[:6])  # 6-byte pub_key prefix
            result.append(ci.permissions & 0xFF)

        logger.debug(
            "GET_ACCESS_LIST: returning %d entries", len(result) // _ACCESS_LIST_ENTRY_SIZE
        )
        return bytes(result)

    def _handle_get_neighbours(self, client, timestamp: int, req_data: bytes):
        """Return paginated, sorted neighbour list.

        Matches C++ simple_repeater handleRequest REQ_TYPE_GET_NEIGHBOURS.
        Request: version(1) + count(1) + offset(2 LE) + order_by(1) + pubkey_prefix_len(1) + random(4)
        Response: total_count(2 LE) + results_count(2 LE) + entries
        Each entry: pubkey_prefix(N) + heard_seconds_ago(4 LE) + snr(1 signed)
        """
        if len(req_data) < 7:
            logger.debug("GET_NEIGHBOURS: req_data too short (%d bytes)", len(req_data))
            return None

        request_version = req_data[0]
        if request_version != 0:
            logger.debug("GET_NEIGHBOURS: unsupported version %d", request_version)
            return None

        count = req_data[1]
        offset = struct.unpack_from("<H", req_data, 2)[0]
        order_by = req_data[4]
        pubkey_prefix_len = min(req_data[5], 32)

        # Fetch neighbours from storage
        storage = getattr(self.neighbor_tracker, "storage", None) if self.neighbor_tracker else None
        if not storage or not hasattr(storage, "get_neighbors"):
            logger.debug("GET_NEIGHBOURS: no storage available")
            # Return empty result
            return struct.pack("<HH", 0, 0)

        raw_neighbors = storage.get_neighbors()
        now = time.time()

        # Build sortable list from zero-hop repeaters only: (pubkey_hex, heard_seconds_ago, snr)
        entries = []
        for pubkey_hex, info in raw_neighbors.items():
            is_repeater = bool(info.get("is_repeater", False))
            zero_hop = bool(info.get("zero_hop", False))
            if not (is_repeater and zero_hop):
                continue

            last_seen = info.get("last_seen", 0) or 0
            heard_ago = max(0, int(now - last_seen))
            snr_raw = info.get("snr", 0) or 0
            # Store SNR as int8 (firmware stores snr * 4 as int8)
            snr_int = max(-128, min(127, int(snr_raw * 4)))
            entries.append((pubkey_hex, heard_ago, snr_int))

        # Sort (matches C++ order_by values)
        if order_by == 0:
            entries.sort(key=lambda e: e[1])  # newest first (smallest heard_ago)
        elif order_by == 1:
            entries.sort(key=lambda e: e[1], reverse=True)  # oldest first
        elif order_by == 2:
            entries.sort(key=lambda e: e[2], reverse=True)  # strongest SNR first
        elif order_by == 3:
            entries.sort(key=lambda e: e[2])  # weakest SNR first

        total_count = len(entries)

        # Paginate
        entry_size = pubkey_prefix_len + 4 + 1
        max_results_bytes = 130  # firmware buffer limit
        results = bytearray()
        results_count = 0

        for i in range(count):
            idx = i + offset
            if idx >= total_count:
                break
            if len(results) + entry_size > max_results_bytes:
                break

            pubkey_hex, heard_ago, snr_int = entries[idx]
            try:
                pubkey_bytes = bytes.fromhex(pubkey_hex)
            except (ValueError, TypeError):
                continue
            results.extend(pubkey_bytes[:pubkey_prefix_len])
            results.extend(struct.pack("<I", heard_ago))
            results.append(snr_int & 0xFF)
            results_count += 1

        header = struct.pack("<HH", total_count, results_count)

        logger.debug(
            "GET_NEIGHBOURS: total=%d, returned=%d, offset=%d, order=%d, requested=%d",
            total_count,
            results_count,
            offset,
            order_by,
            count,
        )
        return header + bytes(results)

    def _handle_get_owner_info(self, client, timestamp: int, req_data: bytes):
        """Return firmware version, node name, and owner info.

        Matches C++ simple_repeater: sprintf("%s\\n%s\\n%s", FIRMWARE_VERSION, node_name, owner_info)
        """
        repeater_cfg = self.config.get("repeater", {})
        node_name = repeater_cfg.get("node_name", "openhop-repeater")
        owner_info = repeater_cfg.get("owner_info", "")

        # Version: use package version if available, fallback to "pyMC"
        try:
            from importlib.metadata import version as pkg_version

            fw_version = pkg_version("openhop-repeater")
        except Exception:
            fw_version = "pyMC"

        result = f"{fw_version}\n{node_name}\n{owner_info}".encode("utf-8")
        logger.debug("GET_OWNER_INFO: %s", result.decode("utf-8", errors="replace"))
        return result
