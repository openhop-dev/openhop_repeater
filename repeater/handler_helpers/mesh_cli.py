import concurrent.futures
import copy
import logging
import math
import os
import re
import struct
from pathlib import Path
from typing import Any, Callable, Dict, Optional

import openhop_core

from repeater import __version__ as repeater_version
from repeater import timesync
from repeater.config import AGC_RESET_INTERVAL_MAX_SEC, agc_reset_interval_error
from repeater.config_manager import _CONFIG_WRITE_LOCK, ConfigManager
from repeater.passwords import password_matches, is_password_hash, validate_password
from repeater.radio_pending import pending_radio_configuration
from repeater.utils_packet import resolve_advert_location

# _save_setting: saved, but the live ACL still checks the old password.
_NOT_ACTIVE = object()

logger = logging.getLogger(__name__)


# Reply text after the optional "XX|" prefix (firmware: 160 bytes + NUL).
CLI_REPLY_TEXT_MAX = 160


def _cut_utf8_text(text: str, max_bytes: int) -> str:
    """``text`` cut to ``max_bytes`` of UTF-8 without splitting a character."""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


# Firmware keeps passwords in 16-byte NUL-terminated buffers, so it compares
# the first 15 bytes of each.
_PASSWORD_BYTES = 15
_ADVERT_LOC_POLICIES = ("none", "share", "prefs")
# firmware strtof/atof: the longest leading number; the rest is ignored.
_LEADING_NUMBER = re.compile(r"\s*[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")


def _pw15(value) -> bytes:
    if is_password_hash(value):
        return value
    return str(value or "").encode("utf-8")[:_PASSWORD_BYTES]


def _leading_float(text: str) -> Optional[float]:
    """Firmware ``looksLikeANumber`` + ``strtof``: None unless a number leads."""
    match = _LEADING_NUMBER.match(text or "")
    if match is None:
        return None
    try:
        return float(match.group(0))
    except ValueError:
        return None


def _f32(value: float) -> float:
    return struct.unpack("<f", struct.pack("<f", value))[0]


def _duty_cycle_text(af: float) -> str:
    """firmware ``%d.%d%%`` of ``100 / (af + 1)``, in single precision."""
    dc = _f32(100.0 / _f32(af + 1.0))
    whole = int(dc)
    frac = int(_f32((dc - whole) * 10.0) + 0.5)
    return f"{whole}.{frac}%"


# The limiter's fallback when no duty_cycle section is configured.
_DEFAULT_MAX_AIRTIME_PER_MINUTE = 3600


def _max_airtime_from_af(af: float) -> int:
    """The TX budget the limiter reads: MeshCore's fraction is 1 / (1 + af)."""
    return int(round(60000.0 / (1.0 + af)))


def _radio_budget_note(config: Dict[str, Any]) -> str:
    """A ``set af``/``set dutycycle`` reply suffix naming the radios that keep
    their own budget: the CLI sets the node-wide limit, and a per-radio limit
    (a band's legal maximum) is left for the operator to change."""
    radios = config.get("radios")
    overridden = [
        str(entry.get("id") or entry.get("radio_id") or "?")
        for entry in (radios if isinstance(radios, list) else [])
        if isinstance(entry, dict)
        and isinstance(entry.get("duty_cycle"), dict)
        and "max_airtime_per_minute" in entry["duty_cycle"]
    ]
    return f" (own budget kept: {', '.join(overridden)})" if overridden else ""


def _af_from_max_airtime(config: Dict[str, Any]) -> float:
    """The operator-facing airtime factor for the effective TX budget."""
    duty_cycle = config.get("duty_cycle")
    max_airtime = duty_cycle.get("max_airtime_per_minute") if isinstance(duty_cycle, dict) else None
    if (
        not isinstance(max_airtime, (int, float))
        or isinstance(max_airtime, bool)
        or not math.isfinite(max_airtime)
        or max_airtime <= 0
    ):
        max_airtime = _DEFAULT_MAX_AIRTIME_PER_MINUTE
    return 60000.0 / max_airtime - 1.0


def _format_af(af: float) -> str:
    return f"{af:.2f}".rstrip("0").rstrip(".")


def _redact_password(command: str, text: str = None) -> str:
    """``text`` (default ``command``) with credentials hidden when ``command``
    sets or reads a password, so CLI logs never carry one in clear."""
    shown = command if text is None else text
    return "<redacted>" if "password" in (command or "").lower() else shown


class MeshCLI:
    def __init__(
        self,
        config_path: str,
        config: Dict[str, Any],
        config_manager,  # ConfigManager instance for save & live updates
        identity_type: str = "repeater",
        enable_regions: bool = True,
        send_advert_callback: Optional[Callable] = None,
        identity=None,
        storage_handler=None,
        acl=None,
        *,
        room_config_lookup: Optional[Callable[[], Optional[Dict[str, Any]]]] = None,
        gps_service=None,
    ):

        self.config_path = Path(config_path)
        self.config = config
        self.config_manager = config_manager
        self.identity_type = identity_type
        self.room_config_lookup = room_config_lookup
        self.gps_service = gps_service
        self.enable_regions = enable_regions
        self.send_advert_callback = send_advert_callback
        self.identity = identity
        self.storage_handler = storage_handler
        # This identity's ACL, for setperm and get acl.
        self.acl = acl
        # fn() -> bool restarting this identity's status counters; set by TextHelper.
        self.clear_stats_callback: Optional[Callable] = None

        # Store event loop reference for thread-safe scheduling
        import asyncio

        try:
            self._event_loop = asyncio.get_running_loop()
        except RuntimeError:
            self._event_loop = None

        # Get repeater config shortcut
        self.repeater_config = config.get("repeater", {})
        self.mesh_config = config.setdefault("mesh", {})

    def _get_room_config(self) -> Optional[Dict[str, Any]]:
        return self.room_config_lookup() if self.room_config_lookup else None

    def _has_pending_radio_configuration(self) -> bool:
        mgr_path = getattr(self.config_manager, "config_path", None)
        path = mgr_path if isinstance(mgr_path, (str, os.PathLike)) else self.config_path
        return bool(path) and pending_radio_configuration(path) is not None

    def _save_config_and_apply(self, sections=None) -> bool:
        """Persist the config, then live-apply the changed sections.

        ``ConfigManager.save_to_file`` returns a bare bool; the tuple form is
        tolerated for older manager doubles. Live update only runs after a
        successful save so a failed write never half-applies a change. Pass
        no sections to stage a change: saved to disk, applied on restart
        (radio parameters, matching firmware's reboot-to-apply).
        """
        if sections and isinstance(self.config_manager, ConfigManager):
            result = self.config_manager.save_to_file(sections=sections)
        else:
            result = self.config_manager.save_to_file()
        saved = result[0] if isinstance(result, tuple) else bool(result)
        if not saved:
            return False
        if sections:
            self.config_manager.live_update_daemon(sections)
        return True

    def _save_radio_fields(self, updates: Dict[str, Any]) -> str:
        """Persist default radio fields without mutating shared config on conflict or failure."""
        with _CONFIG_WRITE_LOCK:
            if self._has_pending_radio_configuration():
                return "Error: Apply or restore pending radio configuration first"
            had_radio = "radio" in self.config
            previous_radio = copy.deepcopy(self.config.get("radio")) if had_radio else None
            radio_config = self.config.get("radio")
            if not isinstance(radio_config, dict):
                radio_config = {}
                self.config["radio"] = radio_config
            radio_config.update(updates)
            saved = False
            try:
                saved = self._save_config_and_apply()
            finally:
                if not saved:
                    if had_radio:
                        if isinstance(previous_radio, dict) and isinstance(
                            self.config.get("radio"), dict
                        ):
                            self.config["radio"].clear()
                            self.config["radio"].update(previous_radio)
                        else:
                            self.config["radio"] = previous_radio
                    else:
                        self.config.pop("radio", None)
            if not saved:
                return "Error: Failed to save config"
            return "OK - restart repeater to apply"

    # CLI key -> (get_fem_state key, KissModemWrapper capability check)
    _FEM_KEYS = {
        "radio.fem.rxgain": ("rx_gain", "supports_fem_rx_gain"),
        "radio.fem.txgain": ("tx_gain", "supports_fem_tx_gain"),
    }

    def _kiss_radio(self, capability: str):
        """The default radio when it reports ``capability``, else None.

        AGC/FEM commands are applied to the modem first and persisted only once it
        confirms, so "OK" never describes a setting the radio is not running.
        """
        getter = getattr(self.config_manager, "default_physical_radio", None)
        radio = getter() if callable(getter) else None
        check = getattr(radio, capability, None)
        if not callable(check):
            return None
        try:
            return radio if check() else None
        except Exception as e:
            logger.warning(f"Radio capability check {capability} failed: {e}")
            return None

    def _get_security_config(self) -> Dict[str, Any]:
        """Return the repeater login security section (the one LoginHelper reads)."""
        security = self.repeater_config.get("security")
        return security if isinstance(security, dict) else {}

    def _get_node_name(self) -> str:
        """Return the configured node name, preferring the newer key when present."""
        return self.repeater_config.get("node_name") or self.repeater_config.get("name", "Unknown")

    def _set_node_name(self, value: str) -> None:
        """Persist node name to both legacy and current config keys for compatibility."""
        self.repeater_config["node_name"] = value
        self.repeater_config["name"] = value

    def _get_local_pubkey_hex(self) -> Optional[str]:
        """Return local node public key (hex) when available."""
        try:
            if self.identity and hasattr(self.identity, "get_public_key"):
                pubkey = self.identity.get_public_key()
                if isinstance(pubkey, (bytes, bytearray)):
                    return bytes(pubkey).hex().lower()
                if isinstance(pubkey, str):
                    normalized = pubkey.strip().lower()
                    if normalized.startswith("0x"):
                        normalized = normalized[2:]
                    if normalized:
                        return normalized
        except Exception as exc:
            logger.debug("Unable to read local identity pubkey: %s", exc)

        key = self.repeater_config.get("identity_key")
        if isinstance(key, (bytes, bytearray)):
            return bytes(key).hex().lower()
        if isinstance(key, str):
            normalized = key.strip().lower()
            if normalized.startswith("0x"):
                normalized = normalized[2:]
            if normalized and all(ch in "0123456789abcdef" for ch in normalized):
                return normalized

        return None

    def _is_local_pubkey(self, pubkey_hex: str) -> bool:
        """Return True when a discovery result pubkey matches the local node."""
        candidate = (pubkey_hex or "").strip().lower()
        if not candidate:
            return False
        if candidate.startswith("0x"):
            candidate = candidate[2:]

        local_pubkey = self._get_local_pubkey_hex()
        if not local_pubkey:
            return False

        # Prefix-only discovery may return fewer bytes than full identity pubkey.
        return local_pubkey.startswith(candidate) or candidate.startswith(local_pubkey)

    def _auto_add_discovery_result(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """Persist discovered neighbors automatically, excluding this node itself."""
        enriched = dict(result)
        pub_key = str(enriched.get("pub_key") or "").strip().lower()
        if not pub_key:
            return enriched

        if self._is_local_pubkey(pub_key):
            enriched["is_self"] = True
            enriched["known_neighbor"] = True
            return enriched

        if not self.storage_handler:
            return enriched

        from repeater.handler_helpers.discovery import persist_discovery_result

        if persist_discovery_result(self.storage_handler, enriched):
            enriched["known_neighbor"] = True
            enriched["auto_added"] = True

        return enriched

    def handle_command(
        self, sender_pubkey: bytes, command: str, is_admin: bool, local: bool = False
    ) -> str:
        """Run one CLI command and return the reply.

        ``local`` marks the operator's own console (the web CLI), our stand-in
        for firmware's serial port, where ``sender_timestamp`` is 0. Commands
        firmware accepts only on serial, such as ``get acl``, need it.
        """

        # Check admin permission first
        if not is_admin:
            return "Error: Admin permission required"

        logger.debug(f"handle_command received: '{_redact_password(command)}' (len={len(command)})")

        # Extract optional sequence prefix (XX|)
        prefix = ""
        if len(command) > 4 and command[2] == "|":
            prefix = command[:3]
            command = command[3:]
            logger.debug(
                f"Extracted prefix: '{prefix}', remaining command: '{_redact_password(command)}'"
            )

        # Strip leading/trailing whitespace
        command = command.strip()
        logger.debug(f"After strip: '{_redact_password(command)}'")

        # Route to appropriate handler
        reply = self._route_command(command, local=local)
        if not local:
            # Firmware's reply buffer holds 160 bytes of text after the prefix.
            reply = _cut_utf8_text(reply, CLI_REPLY_TEXT_MAX)

        # Add prefix back to reply if present
        if prefix:
            return prefix + reply
        return reply

    def _route_command(self, command: str, local: bool = False) -> str:

        # Help
        if command == "help" or command.startswith("help "):
            return self._cmd_help(command)

        # System commands
        elif command == "reboot":
            return self._cmd_reboot()
        elif command == "advert":
            return self._cmd_advert()
        elif command == "timesync":
            return timesync.format_status(self.config)
        elif command == "timesync.heard":
            return timesync.heard.format()
        elif command.startswith("clock"):
            return self._cmd_clock(command)
        elif command.startswith("time "):
            return self._cmd_time(command)
        elif command == "http start":
            return self._cmd_http_start()
        elif command == "http stop":
            return self._cmd_http_stop()
        elif command == "start ota":
            return "Error: OTA not supported in Python repeater"
        elif command.startswith("password "):
            return self._cmd_password(command)
        elif command == "clear stats":
            return self._cmd_clear_stats()
        elif command == "ver":
            return self._cmd_version()

        # ACL commands. Firmware handles these before the common CLI, and
        # "get acl" must be matched before the generic "get " below.
        elif command.startswith("setperm "):
            return self._cmd_setperm(command)
        elif command == "get acl":
            if not local:
                return "Error: Use 'get acl' via serial console only"
            return self._cmd_get_acl()

        # Get commands
        elif command.startswith("get "):
            return self._cmd_get(command[4:])

        # Set commands
        elif command.startswith("set "):
            return self._cmd_set(command[4:])

        # Region commands (repeaters only)
        elif command.startswith("region"):
            if self.enable_regions:
                return self._cmd_region(command)
            else:
                return "Error: Region commands not available for room servers"

        # Neighbor commands
        elif command == "neighbors":
            return self._cmd_neighbors()
        elif command == "neighbor.remove" or command.startswith("neighbor.remove "):
            return self._cmd_neighbor_remove(command)
        elif command.startswith("discover.scopes"):
            return self._cmd_discover_scopes(command)
        elif command.startswith("discover.neighbors"):
            return self._cmd_discover_neighbors(command)

        # Temporary radio params
        elif command.startswith("tempradio "):
            return self._cmd_tempradio(command)

        # Sensor commands
        elif command.startswith("sensor "):
            return "Error: Sensor commands not implemented in Python repeater"

        # GPS commands
        elif command.startswith("gps"):
            return "Error: GPS commands not implemented in Python repeater"

        # Logging commands
        elif command.startswith("log "):
            return self._cmd_log(command)

        # Statistics commands
        elif command.startswith("stats-"):
            return "Error: Stats commands not fully implemented yet"

        else:
            return "Unknown command"

    # ==================== Help Command ====================

    def _cmd_help(self, command: str) -> str:
        """Show available commands or detailed help for a specific command."""
        parts = command.split(None, 1)
        if len(parts) == 2:
            return self._help_detail(parts[1])

        lines = [
            "=== openHop CLI Commands ===",
            "",
            "System:",
            "  reboot              Restart the repeater service",
            "  advert              Send self advertisement",
            "  clock               Show current UTC time",
            "  clock sync          Sync clock (no-op, uses system time)",
            "  http start          Start the HTTP server",
            "  http stop           Stop the HTTP server",
            "  ver                 Show version info",
            "  password <pw>       Change admin password",
            "  clear stats         Clear statistics",
            "",
            "Get:",
            "  get name            Node name",
            "  get radio           Radio params (freq,bw,sf,cr)",
            "  get freq            Frequency (MHz)",
            "  get tx              TX power",
            "  get af              Airtime factor",
            "  get repeat          Repeat mode (on/off)",
            "  get lat / get lon   GPS coordinates",
            "  get role            Identity role",
            "  get owner.info      Owner info text",
            "  get guest.password  Guest password",
            "  get ro.password     Read-only password",
            "  get advert.loc      Advert location policy",
            "  get dutycycle       Duty cycle from the airtime budget",
            "  get allow.read.only Read-only access setting",
            "  get advert.interval Advert interval (minutes)",
            "  get flood.advert.interval  Flood advert interval (hours)",
            "  get flood.max       Max flood hops",
            "  get path.hash.mode  Flood advert path hash mode (0-2)",
            "  get loop.detect     Flood loop detection mode",
            "  get rxdelay         RX delay base",
            "  get txdelay         TX delay factor",
            "  get direct.txdelay  Direct TX delay factor",
            "  get multi.acks      Multi-ack count",
            "  get int.thresh      Interference threshold",
            "  get agc.reset.interval  AGC reset interval (default radio)",
            "  get radio.fem.rxgain  External FEM RX gain (default radio)",
            "  get radio.fem.txgain  External FEM TX gain (default radio)",
            "  get radio.rxgain    Radio chip boosted RX gain (default radio)",
            "",
            "Set:  (use 'help set' for details)",
            "  set <param> <value>",
            "",
            "Other:",
            "  neighbors           List neighbors",
            "  neighbor.remove <key>  Remove neighbors by pubkey (prefix)",
            "  neighbor.remove all    Remove all neighbors",
            "  discover.neighbors  Send zero-hop neighbor discovery",
            "  discover.scopes     Discover neighbor scopes, publish to MQTT",
            "  tempradio <freq> <bw> <sf> <cr> <timeout_mins>",
            "  setperm <pubkey> <perm>  Set ACL permissions",
            "  log start|stop|erase    Logging control",
        ]
        if self.enable_regions:
            lines.append("  region ...          Region commands")
        lines += ["", "Type 'help <command>' for details on a specific command."]
        return "\n".join(lines)

    def _help_detail(self, topic: str) -> str:
        """Return detailed help for a specific command topic."""
        topic = topic.strip()
        details = {
            "set": (
                "Set commands \u2014 set <param> <value>:\n"
                "  set name <name>        Set node name\n"
                "  set radio <f> <bw> <sf> <cr>  Set radio (restart required)\n"
                "  set freq <mhz>         Set frequency (restart required)\n"
                "  set tx <power>         Set TX power\n"
                "  set af <factor>        Airtime factor (0-99)\n"
                "  set dutycycle <pct>    Duty cycle 1-100 (sets TX budget)\n"
                "  set repeat on|off      Enable/disable repeating\n"
                "  set lat <deg>          Latitude\n"
                "  set lon <deg>          Longitude\n"
                "  set guest.password <pw> Guest password\n"
                "  set ro.password [pw]   Read-only password (blank clears)\n"
                "  set advert.loc none|share|prefs  Advert location policy\n"
                "  set owner.info <text>  Owner info text\n"
                "  set allow.read.only on|off  Read-only access\n"
                "  set advert.interval <min>   60-240 minutes\n"
                "  set flood.advert.interval <hr>  3-168 hours\n"
                "  set flood.max <hops>   Max flood hops (max 64; 0 = unlimited, unlike firmware)\n"
                "  set path.hash.mode <0-2>  Path hash mode (0=1B,1=2B,2=3B)\n"
                "  set loop.detect <off|minimal|moderate|strict>  Flood loop detection\n"
                "  set rxdelay <val>      RX delay base (0-20)\n"
                "  set txdelay <val>      TX delay factor (0-2)\n"
                "  set direct.txdelay <val>  Direct TX delay (0-2)\n"
                "  set multi.acks <n>     Multi-ack count\n"
                "  set int.thresh <dbm>   Interference threshold\n"
                "  set agc.reset.interval <n>  AGC reset secs (0=off; default radio)\n"
                "    KISS: 0-1020, rounded down to 4 s; OpenHop modem: 0-3600, 1 s steps\n"
                "  set radio.fem.rxgain on|off  External FEM RX gain (default radio)\n"
                "  set radio.fem.txgain on|off  External FEM TX gain (default radio)\n"
                "  set radio.rxgain on|off  Radio chip boosted RX gain (default radio)"
            ),
            "get": "Get commands \u2014 type 'help' to see all 'get' parameters.",
            "reboot": "Restart the repeater service via systemd.",
            "advert": "Trigger a self-advertisement flood packet.",
            "clock": "'clock' shows UTC time. 'clock sync' is a no-op (system time used).",
            "http": "http start|stop - Control the HTTP server.",
            "http start": "Start the HTTP server.",
            "http stop": "Stop the HTTP server.",
            "ver": "Show repeater version and identity type.",
            "password": "password <new_password> \u2014 Change the admin password.",  # nosec B105 # CLI help text
            "tempradio": (
                "tempradio <freq_mhz> <bw_khz> <sf> <cr> <timeout_mins>\n"
                "  Apply temporary radio parameters that revert after timeout.\n"
                "  freq: 300-2500 MHz, bw: 7-500 kHz, sf: 5-12, cr: 5-8"
            ),
            "neighbors": "List known neighbor nodes from the routing table.",
            "discover.neighbors": "Send a neighbor discovery request.",
            "discover.scopes": (
                "discover.scopes\n"
                "  Refresh the zero-hop neighbor table, query each neighbor for its\n"
                "  region scopes, then publish the table to the MQTT neighbors topic.\n"
                "  Requires a broker configured with neighbors: true."
            ),
            "setperm": (
                "setperm <pubkey_hex> <perm> \u2014 Set a node's ACL entry, kept across restarts.\n"
                "  perm: 1 read-only, 2 read-write, 3 admin (full 64-hex key)\n"
                "  perm 0 removes the entry (a key prefix is enough)\n"
                "  A key with an entry logs in with a blank password."
            ),
            "get acl": (
                "get acl \u2014 List ACL entries as '<perm-hex> <pubkey>'.\n"
                "  Local console only, as firmware's serial port."
            ),
            "log": "log start|stop|erase \u2014 Control logging.",
        }
        return details.get(topic, f"No detailed help for '{topic}'. Type 'help' for command list.")

    # ==================== System Commands ====================

    def _cmd_reboot(self) -> str:
        """Reboot the repeater process."""
        from repeater.service_utils import restart_service

        logger.warning("Reboot command received via mesh CLI")
        success, message = restart_service()

        if success:
            return f"OK - {message}"
        else:
            return f"Error: {message}"

    def _cmd_advert(self) -> str:
        """Send self advertisement."""
        if not self.send_advert_callback:
            logger.warning("Advert command received but no callback configured")
            return "Error: Advert functionality not configured"

        try:
            import asyncio

            async def delayed_advert():
                """Delay advert to let CLI response send first (matches C++ 1500ms delay)."""
                await asyncio.sleep(1.5)
                await self.send_advert_callback()

            if self._event_loop and self._event_loop.is_running():
                asyncio.run_coroutine_threadsafe(delayed_advert(), self._event_loop)
            else:
                return "Error: Event loop not available"

            logger.info("Advert scheduled for sending (1.5s delay)")
            return "OK - Advert sent"
        except Exception as e:
            logger.error(f"Failed to schedule advert: {e}", exc_info=True)
            return f"Error: {e}"

    def _cmd_clock(self, command: str) -> str:
        """Handle clock commands."""
        if command == "clock":
            # Display current time
            import datetime

            dt = datetime.datetime.utcnow()
            return f"{dt.hour:02d}:{dt.minute:02d} - {dt.day}/{dt.month}/{dt.year} UTC"
        elif command == "clock sync":
            # Clock sync happens automatically via sender_timestamp in protocol
            return "OK - clock sync not needed (system time used)"
        else:
            return "Unknown clock command"

    def _cmd_time(self, command: str) -> str:
        """Set time - not supported in Python (use system time)."""
        return "Error: Time setting not supported (system time is used)"

    def _cmd_http_start(self) -> str:
        """Start HTTP server."""
        from repeater.service_utils import start_http_server

        daemon_instance = getattr(self.config_manager, "daemon", None)
        success, message = start_http_server(daemon_instance)
        if success:
            return f"OK - {message}"
        return f"Error: {message}"

    def _cmd_http_stop(self) -> str:
        """Stop HTTP server."""
        from repeater.service_utils import stop_http_server

        daemon_instance = getattr(self.config_manager, "daemon", None)
        success, message = stop_http_server(daemon_instance)
        if success:
            return f"OK - {message}"
        return f"Error: {message}"

    def _cmd_password(self, command: str) -> str:
        """Change this identity's admin password."""
        new_password = command[9:].strip()
        if not new_password:
            return "Error: Password cannot be empty"

        def check(security):
            password = _pw15(new_password)
            if password_matches(password, _pw15(security.get("guest_password"))) or (
                password_matches(password, _pw15(security.get("ro_password")))
            ):
                return "Error, must differ from guest and ro passwords"
            return None

        try:
            saved = self._save_login_password("admin_password", new_password, check)
            if not saved:
                logger.error("Failed to save password: config save failed")
            reply = (
                "Password updated" if self._hashing_enabled() else f"password now: {new_password}"
            )
            return self._password_reply(saved, reply)
        except Exception as e:
            logger.error(f"Failed to save password: {e}")
            return "Error: Failed to save password"

    def _password_home(self, create: bool = False):
        """Return this identity's password settings and live config sections."""
        if self.identity_type == "room_server":
            room = self._get_room_config()
            if room is None:
                return None, None
            if create:
                return room.setdefault("settings", {}), None
            return room.get("settings") or {}, None
        if create:
            return self.repeater_config.setdefault("security", {}), ["repeater"]
        return self._get_security_config(), ["repeater"]

    def _save_login_password(self, key, value, check):
        error = self._validate_login_password(value, key)
        if error:
            return error
        if self.identity_type == "room_server":

            def refresh():
                room = self._get_room_config()
                return self.config_manager.refresh_room_security(room["name"])

            return self._save_setting(
                lambda: self._password_home(create=True)[0],
                key,
                value,
                None,
                refresh_acl=refresh,
                check=check,
            )
        return self._save_setting(
            self._repeater_security,
            key,
            value,
            ["repeater"],
            refresh_acl=getattr(self.config_manager, "refresh_repeater_security", None),
            check=check,
        )

    def _repeater_security(self) -> Dict[str, Any]:
        """``repeater.security``, looked up afresh: an import can replace it."""
        return self.config.setdefault("repeater", {}).setdefault("security", {})

    def _save_setting(
        self,
        settings,
        key: str,
        value,
        sections,
        *,
        refresh_acl: Optional[Callable[[], Optional[bool]]] = None,
        check: Optional[Callable[[Dict[str, Any]], Optional[str]]] = None,
    ):
        """Set ``settings[key]`` and save; on a failed save put the old value back.

        The config is saved from the live dict, so a change left behind after
        an error would be written by the next unrelated save. Returns False
        when not saved. If ``refresh_acl`` fails it returns _NOT_ACTIVE, else
        True. ``settings`` may be a callable that finds the dict,
        and ``check(settings)`` may return an error reply; both run under the
        lock, so they see the dict that is saved, not one an import replaced.
        """
        # Held from the change to the rollback: another writer (the web API)
        # saving in between would write a value this command then takes back,
        # and a rollback could undo that writer's own change. The ACL is
        # refreshed under the same hold, so its answer is about this value.
        active = True
        with _CONFIG_WRITE_LOCK:
            if callable(settings):
                settings = settings()
            if settings is None:
                return False
            if check is not None:
                error = check(settings)
                if error:
                    return error
            repeater_security = (self.config.get("repeater") or {}).get("security")
            if settings is repeater_security and isinstance(self.config_manager, ConfigManager):
                # Login passwords commit from a private candidate: authentication
                # never sees a value the file does not hold, and the manager
                # stamps the credential epoch and keeps a pending radio save.
                security = copy.deepcopy(settings)
                security[key] = value
                result = self.config_manager.update_and_save(
                    {"repeater": {"security": security}}, live_update=False
                )
                saved = result.get("saved") is True
            else:
                had_previous = key in settings
                previous = settings.get(key)
                settings[key] = value
                saved = False
                try:
                    # Named sections keep a pending radio configuration on disk.
                    if sections and isinstance(self.config_manager, ConfigManager):
                        result = self.config_manager.save_to_file(sections=sections)
                    else:
                        result = self.config_manager.save_to_file()
                    saved = result[0] if isinstance(result, tuple) else bool(result)
                finally:
                    if not saved:
                        if had_previous:
                            settings[key] = previous
                        else:
                            settings.pop(key, None)
            if saved and callable(refresh_acl):
                active = refresh_acl() is not False
        if not saved:
            return False
        # Outside the hold: a live update can wait on modem I/O, and other
        # config writers must not queue behind it.
        if sections:
            self.config_manager.live_update_daemon(sections)
        return True if active else _NOT_ACTIVE

    @staticmethod
    def _password_reply(saved, ok_reply: str) -> str:
        if isinstance(saved, str):
            return saved
        if not saved:
            return "Error: Failed to save config"
        if saved is _NOT_ACTIVE:
            return "Error: saved, but not active until restart"
        return ok_reply

    def _hashing_enabled(self):
        return self.config.get("repeater", {}).get("security", {}).get("hash_passwords") is True

    def _validate_login_password(self, value, key):
        from repeater.credential_store import PasswordStorageError
        from repeater.password_diagnostics import set_storage_error

        path = (
            (
                "identities.room_servers.settings"
                if self.identity_type == "room_server"
                else "repeater.security"
            )
            + "."
            + key
        )
        try:
            validate_password(value, path)
        except ValueError:
            set_storage_error(self.config, PasswordStorageError("invalid_password", path))
            return "Error: password must fit within 15 UTF-8 bytes and contain no NUL; previous settings remain active"
        return None

    def _password_readback(self, value):
        if self._hashing_enabled() or is_password_hash(value):
            return "(set)" if value else "(unset)"
        return value or ""

    def _set_ro_password(self, value: str) -> str:
        """``set ro.password [pw]``: the read-only password; blank clears it.

        A new value must fit the firmware's 15-byte wire limit.
        """
        error = self._validate_login_password(value, "ro_password")
        if error:
            return error
        _, sections = self._password_home()
        value = _pw15(value).decode("utf-8", errors="ignore")

        def check(settings):
            password = _pw15(value)
            if password and (
                password_matches(password, _pw15(settings.get("admin_password")))
                or password_matches(password, _pw15(settings.get("guest_password")))
            ):
                return "Error, must differ from admin and guest passwords"
            return None

        # A room's own ro_password has no live login to refresh.
        saved = self._save_setting(
            lambda: self._password_home(create=True)[0],
            "ro_password",
            value,
            sections,
            refresh_acl=(
                getattr(self.config_manager, "refresh_repeater_security", None)
                if sections
                else None
            ),
            check=check,
        )
        return self._password_reply(saved, "OK")

    def _cmd_clear_stats(self) -> str:
        """Restart the status counters and error flags (firmware CommonCLI)."""
        callback = self.clear_stats_callback
        if callback is None:
            return "Error: stats unavailable"
        try:
            callback()
        except Exception as e:
            logger.error(f"Failed to clear stats: {e}")
            return "Error: Failed to clear stats"
        return "(OK - stats reset)"

    def _cmd_version(self) -> str:
        """Report the installed openHop repeater and core versions.

        Nothing sets ``config["version"]``, so reading it answered the stale
        fallback "v13" in every real deployment.
        """
        role = "room_server" if self.identity_type == "room_server" else "repeater"
        # A core without __version__ must not stop this module importing.
        core_version = getattr(openhop_core, "__version__", "unknown")
        return f"openHop_{role} v{repeater_version} (core v{core_version})"

    # ==================== Get Commands ====================

    def _cmd_get(self, param: str) -> str:
        """Handle get commands."""
        param = param.strip()
        logger.debug(f"_cmd_get called with param: '{param}' (len={len(param)})")

        if param == "timesync":
            return "> on" if timesync.is_enabled(self.config) else "> off"

        elif param == "timesync.interval":
            return f"> {timesync.interval_minutes(self.config)}"

        elif param == "af":
            return f"> {_format_af(_af_from_max_airtime(self.config))}"

        elif param == "dutycycle":
            return f"> {_duty_cycle_text(_af_from_max_airtime(self.config))}"

        elif param == "advert.loc":
            settings = self.repeater_config
            if self.identity_type == "room_server":
                settings = (self._get_room_config() or {}).get("settings", {})
            policy = str(settings.get("advert_loc_policy") or "").lower()
            if not policy:
                _, _, source = resolve_advert_location(
                    policy,
                    settings.get("latitude", 0.0),
                    settings.get("longitude", 0.0),
                    self.gps_service,
                    use_gps_when_unset=self.identity_type == "repeater",
                )
                policy = "share" if source == "gps" else "prefs"
            if policy not in _ADVERT_LOC_POLICIES:
                return "Error, invalid policy"
            return f"> {policy}"

        elif param == "ro.password":
            settings, _ = self._password_home()
            return f"> {self._password_readback((settings or {}).get('ro_password'))}"

        elif param == "name":
            return f"> {self._get_node_name()}"

        elif param == "repeat":
            mode = self.repeater_config.get("mode", "forward")
            return f"> {'on' if mode == 'forward' else 'off'}"

        elif param == "lat":
            lat = self.repeater_config.get("latitude", 0.0)
            return f"> {lat}"

        elif param == "lon":
            lon = self.repeater_config.get("longitude", 0.0)
            return f"> {lon}"

        elif param == "radio":
            radio = self.config.get("radio", {})
            freq_hz = radio.get("frequency", 915000000)
            bw_hz = radio.get("bandwidth", 125000)
            sf = radio.get("spreading_factor", 7)
            cr = radio.get("coding_rate", 5)
            # Convert Hz to MHz for freq, Hz to kHz for bandwidth (match C++ ftoa output)
            freq_mhz = freq_hz / 1_000_000.0
            bw_khz = bw_hz / 1_000.0
            return f"> {freq_mhz},{bw_khz},{sf},{cr}"

        elif param == "freq":
            freq_hz = self.config.get("radio", {}).get("frequency", 915000000)
            freq_mhz = freq_hz / 1_000_000.0
            return f"> {freq_mhz}"

        elif param == "tx":
            power = self.config.get("radio", {}).get("tx_power", 20)
            return f"> {power}"

        elif param == "public.key":
            if not self.identity:
                return "Error: Identity not available"
            try:
                pubkey = self.identity.get_public_key()
                pubkey_hex = pubkey.hex()
                return f"> {pubkey_hex}"
            except Exception as e:
                logger.error(f"Failed to get public key: {e}")
                return f"Error: {e}"

        elif param == "role":
            role = "room_server" if self.identity_type == "room_server" else "repeater"
            return f"> {role}"

        elif param == "guest.password":
            settings, _ = self._password_home()
            guest_pw = (settings or {}).get("guest_password") or ""
            return f"> {self._password_readback(guest_pw)}"

        elif param == "owner.info":
            owner_info = self.repeater_config.get("owner_info", "")
            return f"> {owner_info}"

        elif param == "allow.read.only":
            allow = self._get_security_config().get("allow_read_only", False)
            return f"> {'on' if allow else 'off'}"

        elif param == "advert.interval":
            interval = self.repeater_config.get("advert_interval_minutes", 120)
            return f"> {interval}"

        elif param == "flood.advert.interval":
            # The engine's flood-advert timer consumes send_advert_interval_hours.
            interval = self.repeater_config.get("send_advert_interval_hours", 10)
            return f"> {interval}"

        elif param == "flood.max":
            max_flood = self.repeater_config.get("max_flood_hops", 64)
            return f"> {max_flood}"

        elif param == "path.hash.mode":
            path_hash_mode = self.mesh_config.get("path_hash_mode", 0)
            return f"> {path_hash_mode}"

        elif param == "loop.detect":
            loop_detect = self.mesh_config.get("loop_detect", "off")
            return f"> {loop_detect}"

        elif param == "rxdelay":
            # The flood RX delay base lives in the delays section (the value
            # the dispatcher and web API use), not the repeater section.
            delay = self.config.get("delays", {}).get("rx_delay_base", 0.0)
            return f"> {delay}"

        elif param == "txdelay":
            # The TX delay factor lives in the delays section (the value the
            # engine consumes), not the repeater section.
            delay = self.config.get("delays", {}).get("tx_delay_factor", 1.0)
            return f"> {delay}"

        elif param == "direct.txdelay":
            # The direct TX delay factor lives in the delays section (the
            # value the engine consumes), not the repeater section.
            delay = self.config.get("delays", {}).get("direct_tx_delay_factor", 0.5)
            return f"> {delay}"

        elif param == "multi.acks":
            acks = self.repeater_config.get("multi_acks", 0)
            return f"> {acks}"

        elif param == "int.thresh":
            thresh = self.repeater_config.get("interference_threshold", -120)
            return f"> {thresh}"

        elif param == "agc.reset.interval":
            radio = self._kiss_radio("supports_agc_reset_control")
            if radio is None:
                return "Error: unsupported"
            interval = radio.get_agc_reset_interval()
            if interval is None:
                return "Error: no response from radio"
            return f"> {interval}"

        elif param in self._FEM_KEYS:
            state_key, supports = self._FEM_KEYS[param]
            radio = self._kiss_radio(supports)
            if radio is None:
                return "Error: unsupported"
            state = radio.get_fem_state()
            if state is None:
                return "Error: no response from radio"
            if state.get(state_key) is None:
                return "Error: unsupported"
            return f"> {'on' if state[state_key] else 'off'}"

        elif param == "radio.rxgain":
            radio = self._kiss_radio("supports_rx_boosted_gain")
            if radio is None:
                return "Error: unsupported"
            boosted = radio.get_rx_boosted_gain()
            if boosted is None:
                return "Error: no response from radio"
            return f"> {'on' if boosted else 'off'}"

        else:
            return f"??: {param}"

    # ==================== Set Commands ====================

    def _cmd_set(self, param: str) -> str:
        """Handle set commands."""
        if param.strip() == "ro.password":
            return self._set_ro_password("")  # no value clears it
        parts = param.split(None, 1)
        if len(parts) < 2:
            return "Error: Missing value"

        key, value = parts[0], parts[1]

        try:
            if key == "timesync":
                if value not in ("on", "off"):
                    return "Error: use on|off"
                self.config.setdefault("timesync", {})["enabled"] = value == "on"
                if not self._save_config_and_apply(["timesync"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "timesync.interval":
                low, high = timesync.MIN_INTERVAL_MINUTES, timesync.MAX_INTERVAL_MINUTES
                if not value.isdigit() or not low <= int(value) <= high:
                    return f"Error: use {low}-{high} minutes"
                self.config.setdefault("timesync", {})["interval_minutes"] = int(value)
                if not self._save_config_and_apply(["timesync"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "af":
                af = _leading_float(value)
                if af is None or not math.isfinite(af) or af < 0 or af > 99:
                    return "ERROR: af must be 0-99"
                if not self._save_setting(
                    self.config.setdefault("duty_cycle", {}),
                    "max_airtime_per_minute",
                    _max_airtime_from_af(af),
                    ["duty_cycle"],
                ):
                    return "Error: Failed to save config"
                return "OK" + _radio_budget_note(self.config)

            elif key == "dutycycle":
                dc = _leading_float(value)
                if dc is None or not math.isfinite(dc) or dc < 1 or dc > 100:
                    return "ERROR: dutycycle must be 1-100"
                af = _f32(_f32(100.0 / dc) - 1.0)
                if not self._save_setting(
                    self.config.setdefault("duty_cycle", {}),
                    "max_airtime_per_minute",
                    _max_airtime_from_af(af),
                    ["duty_cycle"],
                ):
                    return "Error: Failed to save config"
                return f"OK - {_duty_cycle_text(af)}" + _radio_budget_note(self.config)

            elif key == "advert.loc":
                policy = next((p for p in _ADVERT_LOC_POLICIES if value.startswith(p)), None)
                if policy is None:
                    return "Error, invalid policy"
                if self.identity_type == "room_server":
                    room_config = self._get_room_config()
                    if room_config is None:
                        return "Error: Failed to save config"
                    settings = room_config.setdefault("settings", {})
                    sections = None
                else:
                    settings = self.repeater_config
                    sections = ["repeater"]
                # The config is saved from the live dict, so it changes
                # first; a failed save puts it back, or the next advert
                # could share a position the error said was not set.
                had_previous = "advert_loc_policy" in settings
                previous = settings.get("advert_loc_policy")
                settings["advert_loc_policy"] = policy
                if not self._save_config_and_apply(sections):
                    if had_previous:
                        settings["advert_loc_policy"] = previous
                    else:
                        settings.pop("advert_loc_policy", None)
                    return "Error: Failed to save config"
                return "OK"

            elif key == "ro.password":
                return self._set_ro_password(value)

            elif key == "name":
                self._set_node_name(value)
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "repeat":
                self.repeater_config["mode"] = "forward" if value.lower() == "on" else "monitor"
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return f"OK - repeat is now {'ON' if self.repeater_config['mode'] == 'forward' else 'OFF'}"

            elif key == "lat":
                self.repeater_config["latitude"] = float(value)
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "lon":
                self.repeater_config["longitude"] = float(value)
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "radio":
                # Format: freq(MHz) bw(kHz) sf cr — the config stores Hz.
                radio_parts = value.split()
                if len(radio_parts) != 4:
                    return "Error: Expected freq bw sf cr"

                freq_mhz = float(radio_parts[0])
                bw_khz = float(radio_parts[1])
                sf = int(radio_parts[2])
                cr = int(radio_parts[3])
                if not (
                    150.0 <= freq_mhz <= 2500.0
                    and 7.0 <= bw_khz <= 500.0
                    and 5 <= sf <= 12
                    and 5 <= cr <= 8
                ):
                    return "Error, invalid radio params"

                return self._save_radio_fields(
                    {
                        "frequency": int(round(freq_mhz * 1_000_000)),
                        "bandwidth": int(round(bw_khz * 1_000)),
                        "spreading_factor": sf,
                        "coding_rate": cr,
                    }
                )

            elif key == "freq":
                # CLI input is MHz (firmware parity); the config stores Hz.
                freq_mhz = float(value)
                return self._save_radio_fields({"frequency": int(round(freq_mhz * 1_000_000))})

            elif key == "tx":
                return self._save_radio_fields({"tx_power": int(value)})

            elif key == "guest.password":

                def check(security):
                    password = _pw15(value)
                    if password and (
                        password_matches(password, _pw15(security.get("admin_password")))
                        or password_matches(password, _pw15(security.get("ro_password")))
                    ):
                        return "Error, must differ from admin and ro passwords"
                    return None

                saved = self._save_login_password("guest_password", value, check)
                return self._password_reply(saved, "OK")

            elif key == "owner.info":
                self.repeater_config["owner_info"] = value.replace("|", "\n")
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "allow.read.only":
                # LoginHelper reads repeater.security.allow_read_only.
                self.repeater_config.setdefault("security", {})["allow_read_only"] = (
                    value.lower() == "on"
                )
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "advert.interval":
                mins = int(value)
                if mins > 0 and (mins < 60 or mins > 240):
                    return "Error: interval range is 60-240 minutes"
                self.repeater_config["advert_interval_minutes"] = mins
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "flood.advert.interval":
                hours = int(value)
                if (hours > 0 and hours < 3) or hours > 168:
                    return "Error: interval range is 3-168 hours"
                # The engine's flood-advert timer consumes send_advert_interval_hours.
                self.repeater_config["send_advert_interval_hours"] = hours
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "flood.max":
                max_val = int(value)
                if max_val > 64:
                    return "Error: max 64"
                self.repeater_config["max_flood_hops"] = max_val
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "path.hash.mode":
                mode = int(value)
                if mode not in (0, 1, 2):
                    return "Error: path.hash.mode must be 0, 1, or 2"
                self.mesh_config["path_hash_mode"] = mode
                if not self._save_config_and_apply(["mesh"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "loop.detect":
                mode = str(value).strip().lower()
                if mode not in ("off", "minimal", "moderate", "strict"):
                    return "Error: loop.detect must be off, minimal, moderate, or strict"
                self.mesh_config["loop_detect"] = mode
                if not self._save_config_and_apply(["mesh"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "rxdelay":
                delay = float(value)
                if delay < 0 or delay > 20.0:
                    return "Error, must be 0-20"
                self.config.setdefault("delays", {})["rx_delay_base"] = delay
                if not self._save_config_and_apply(["repeater", "delays"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "txdelay":
                delay = float(value)
                if delay < 0 or delay > 2.0:
                    return "Error, must be 0-2"
                self.config.setdefault("delays", {})["tx_delay_factor"] = delay
                if not self._save_config_and_apply(["repeater", "delays"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "direct.txdelay":
                delay = float(value)
                if delay < 0 or delay > 2.0:
                    return "Error, must be 0-2"
                self.config.setdefault("delays", {})["direct_tx_delay_factor"] = delay
                if not self._save_config_and_apply(["repeater", "delays"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "multi.acks":
                self.repeater_config["multi_acks"] = int(value)
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "int.thresh":
                self.repeater_config["interference_threshold"] = int(value)
                if not self._save_config_and_apply(["repeater"]):
                    return "Error: Failed to save config"
                return "OK"

            elif key == "agc.reset.interval":
                interval = int(value)
                if interval < 0 or interval > AGC_RESET_INTERVAL_MAX_SEC:
                    return f"Error: must be 0-{AGC_RESET_INTERVAL_MAX_SEC}"
                radio = self._kiss_radio("supports_agc_reset_control")
                if radio is None:
                    return "Error: unsupported"
                error = agc_reset_interval_error(radio, interval)
                if error:
                    return f"Error: {error}"
                with _CONFIG_WRITE_LOCK:
                    if self._has_pending_radio_configuration():
                        return "Error: Apply or restore pending radio configuration first"
                    try:
                        effective = radio.set_agc_reset_interval(interval)
                    except ValueError:
                        return "Error: radio did not apply setting"
                    if effective is None:
                        return "Error: radio did not apply setting"
                    if not self.config_manager.persist_default_kiss_settings(
                        {"agc_reset_interval_seconds": effective}
                    ):
                        return "Error: applied to radio but failed to save config"
                if effective != interval:
                    return f"OK - interval now {effective}"
                return "OK"

            elif key in self._FEM_KEYS:
                if value not in ("on", "off"):
                    return "Error: must be on or off"
                state_key, supports = self._FEM_KEYS[key]
                radio = self._kiss_radio(supports)
                if radio is None:
                    return "Error: unsupported"
                enabled = value == "on"
                setter = radio.set_fem_rx_gain if state_key == "rx_gain" else radio.set_fem_tx_gain
                with _CONFIG_WRITE_LOCK:
                    if self._has_pending_radio_configuration():
                        return "Error: Apply or restore pending radio configuration first"
                    if not setter(enabled):
                        return "Error: radio did not apply setting"
                    if not self.config_manager.persist_default_kiss_settings(
                        {f"fem_{state_key}": enabled}
                    ):
                        return "Error: applied to radio but failed to save config"
                return "OK"

            elif key == "radio.rxgain":
                # The radio chip's boosted RX gain; radio.fem.rxgain is the external LNA.
                if value not in ("on", "off"):
                    return "Error: must be on or off"
                radio = self._kiss_radio("supports_rx_boosted_gain")
                if radio is None:
                    return "Error: unsupported"
                enabled = value == "on"
                with _CONFIG_WRITE_LOCK:
                    if self._has_pending_radio_configuration():
                        return "Error: Apply or restore pending radio configuration first"
                    if radio.set_rx_boosted_gain(enabled) != enabled:
                        return "Error: radio did not apply setting"
                    if not self.config_manager.persist_default_kiss_settings(
                        {"rx_boosted_gain": enabled}
                    ):
                        return "Error: applied to radio but failed to save config"
                return "OK"

            else:
                return f"unknown config: {key}"

        except ValueError as e:
            return f"Error: invalid value - {e}"
        except Exception as e:
            logger.error(f"Set command error: {e}")
            return f"Error: {e}"

    # ==================== ACL Commands ====================

    @staticmethod
    def _atoi(text: str) -> int:
        """C ``atoi``: leading whitespace, optional sign, digits; anything else is 0."""
        match = re.match(r"[ \t\n\v\f\r]*([+-]?[0-9]+)", text)
        return int(match.group(1)) if match else 0

    def _cmd_setperm(self, command: str) -> str:
        """``setperm {pubkey-hex} {permissions}``, as firmware's repeater and room server.

        The permissions go through ``atoi`` into a byte, so a non-numeric value
        is 0, the guest role, which deletes the entry. A guest role takes a key
        prefix; any other role needs the full 64-hex key.
        """
        args = command[len("setperm ") :]
        sep = args.find(" ")
        if sep < 0:
            return "Err - bad params"
        pubkey_hex = args[:sep]
        # Firmware reads at most a full key's worth of hex, and the whole
        # string must then be that length and even.
        hex_len = min(len(pubkey_hex), 64)
        if len(pubkey_hex) != (hex_len // 2) * 2:
            return "Err - bad pubkey"
        try:
            pubkey = bytes.fromhex(pubkey_hex)
        except ValueError:
            return "Err - bad pubkey"
        permissions = self._atoi(args[sep + 1 :]) & 0xFF

        if self.acl is None:
            logger.error("setperm: no ACL is attached to this CLI")
            return "Err - invalid params"
        from .acl import ACLStoreError

        try:
            applied = self.acl.apply_permissions(pubkey, permissions)
        except ACLStoreError:
            # Firmware saves lazily and cannot report this; we write before
            # replying, so a grant that would vanish on restart is not "OK".
            return "Err - failed to save"
        return "OK" if applied else "Err - invalid params"

    def _cmd_get_acl(self) -> str:
        """``get acl``: the header, then ``"%02X <pubkey>"`` for each entry with permissions."""
        lines = ["ACL:"]
        if self.acl is not None:
            lines.extend(self.acl.format_acl_lines())
        return "\n".join(lines)

    # ==================== Region Commands ====================

    def _cmd_region(self, command: str) -> str:
        """Handle region commands with MeshCore-compatible response shapes."""
        parts = command.split()

        if len(parts) == 1:
            return self._region_export_tree()

        subcommand = parts[1]

        if subcommand == "load":
            return "Err - region load not supported"
        if subcommand == "def":
            return "Err - region def not supported"
        if subcommand == "save":
            return self._region_save()
        if subcommand == "allowf" and len(parts) >= 3:
            return self._region_set_flood(parts[2], allow=True)
        if subcommand == "denyf" and len(parts) >= 3:
            return self._region_set_flood(parts[2], allow=False)
        if subcommand == "get" and len(parts) >= 3:
            return self._region_get(parts[2])
        if subcommand == "home":
            if len(parts) >= 3:
                return self._region_home_set(parts[2])
            return self._region_home_get()
        if subcommand == "default":
            if len(parts) >= 3:
                return self._region_default_set(parts[2])
            return self._region_default_get()
        if subcommand == "put" and len(parts) >= 3:
            parent = parts[3] if len(parts) >= 4 else "*"
            return self._region_put(parts[2], parent)
        if subcommand == "remove" and len(parts) >= 3:
            return self._region_remove(parts[2])
        if subcommand == "list" and len(parts) >= 3:
            return self._region_list(parts[2])

        return "Err - ??"

    def _region_storage_available(self) -> bool:
        return bool(
            self.storage_handler
            and hasattr(self.storage_handler, "get_transport_keys")
            and callable(getattr(self.storage_handler, "get_transport_keys"))
        )

    def _region_load_records(self) -> list[dict]:
        if not self._region_storage_available():
            return []
        records = self.storage_handler.get_transport_keys()
        return records if isinstance(records, list) else []

    @staticmethod
    def _region_display_name(raw_name: str) -> str:
        name = str(raw_name or "").strip()
        if name.startswith("#"):
            return name[1:]
        return name

    def _region_find_prefix(self, query: str) -> Optional[dict]:
        q = str(query or "").strip()
        if not q:
            return None
        if q == "*":
            return {
                "id": 0,
                "name": "*",
                "display_name": "*",
                "flood_policy": "allow" if self._region_unscoped_allow() else "deny",
                "parent_id": None,
            }

        q_lower = q.lower()
        for rec in self._region_load_records():
            display = self._region_display_name(rec.get("name", ""))
            if display.lower().startswith(q_lower):
                return {**rec, "display_name": display}
        return None

    def _region_find_exact(self, query: str) -> Optional[dict]:
        q = str(query or "").strip()
        if not q:
            return None
        if q == "*":
            return {
                "id": 0,
                "name": "*",
                "display_name": "*",
                "flood_policy": "allow" if self._region_unscoped_allow() else "deny",
                "parent_id": None,
            }

        q_lower = q.lower()
        for rec in self._region_load_records():
            display = self._region_display_name(rec.get("name", ""))
            if display.lower() == q_lower:
                return {**rec, "display_name": display}
        return None

    def _region_unscoped_allow(self) -> bool:
        return bool(
            self.mesh_config.get(
                "unscoped_flood_allow",
                self.mesh_config.get("global_flood_allow", True),
            )
        )

    def _region_set_unscoped_allow(self, allow: bool) -> bool:
        self.mesh_config["unscoped_flood_allow"] = bool(allow)
        self.mesh_config["global_flood_allow"] = bool(allow)
        save_result = self.config_manager.save_to_file()
        saved = save_result[0] if isinstance(save_result, tuple) else bool(save_result)
        self.config_manager.live_update_daemon(["mesh"])
        return bool(saved)

    def _region_get_default_name(self) -> Optional[str]:
        default_name = self.mesh_config.get("default_region")
        text = str(default_name).strip() if default_name is not None else ""
        return text or None

    def _region_set_default_name(self, value: Optional[str]) -> bool:
        self.mesh_config["default_region"] = value
        save_result = self.config_manager.save_to_file()
        saved = save_result[0] if isinstance(save_result, tuple) else bool(save_result)
        self.config_manager.live_update_daemon(["mesh"])
        return bool(saved)

    def _region_export_tree(self) -> str:
        records = self._region_load_records()
        children_by_parent: Dict[int, list[dict]] = {}
        for rec in records:
            parent_id = rec.get("parent_id")
            parent_key = int(parent_id) if isinstance(parent_id, int) and parent_id > 0 else 0
            children_by_parent.setdefault(parent_key, []).append(rec)

        for parent_list in children_by_parent.values():
            parent_list.sort(key=lambda r: str(r.get("name", "")).lower())

        home_name = str(self.repeater_config.get("region_home") or "").strip().lower()

        lines: list[str] = []

        def append_line(indent: int, display_name: str, flood_policy: str):
            home_mark = "^" if home_name and display_name.lower() == home_name else ""
            flood_mark = " F" if flood_policy == "allow" else ""
            lines.append(f"{' ' * indent}{display_name}{home_mark}{flood_mark}")

        append_line(0, "*", "allow" if self._region_unscoped_allow() else "deny")

        def walk(parent_id: int, indent: int):
            for rec in children_by_parent.get(parent_id, []):
                display_name = self._region_display_name(rec.get("name", ""))
                append_line(indent, display_name, str(rec.get("flood_policy", "deny")))
                walk(int(rec.get("id", 0)), indent + 1)

        walk(0, 1)
        return "\n".join(lines)

    def _region_save(self) -> str:
        save_result = self.config_manager.save_to_file()
        saved = save_result[0] if isinstance(save_result, tuple) else bool(save_result)
        return "OK" if saved else "Err - save failed"

    def _region_set_flood(self, name_prefix: str, allow: bool) -> str:
        region = self._region_find_prefix(name_prefix)
        if not region:
            return "Err - unknown region"

        if region.get("id") == 0:
            return "OK" if self._region_set_unscoped_allow(allow) else "Err - save failed"

        update_fn = getattr(self.storage_handler, "update_transport_key", None)
        if not callable(update_fn):
            return "Error: Region commands not supported by storage backend"

        ok = update_fn(int(region["id"]), flood_policy="allow" if allow else "deny")
        return "OK" if ok else "Err - unknown region"

    def _region_get(self, name_prefix: str) -> str:
        region = self._region_find_prefix(name_prefix)
        if not region:
            return "Err - unknown region"

        display_name = str(
            region.get("display_name") or self._region_display_name(region.get("name", ""))
        )
        flood_suffix = "F" if region.get("flood_policy") == "allow" else ""

        parent_name = None
        parent_id = region.get("parent_id")
        if isinstance(parent_id, int) and parent_id > 0:
            for rec in self._region_load_records():
                if int(rec.get("id", -1)) == parent_id:
                    parent_name = self._region_display_name(rec.get("name", ""))
                    break

        if parent_name:
            return f" {display_name} ({parent_name}) {flood_suffix}".rstrip()
        return f" {display_name} {flood_suffix}".rstrip()

    def _region_home_get(self) -> str:
        home = str(self.repeater_config.get("region_home") or "").strip()
        return f" home is {home or '*'}"

    def _region_home_set(self, name_prefix: str) -> str:
        region = self._region_find_prefix(name_prefix)
        if not region:
            return "Err - unknown region"

        display_name = str(region.get("display_name") or "*")
        self.repeater_config["region_home"] = display_name
        save_result = self.config_manager.save_to_file()
        saved = save_result[0] if isinstance(save_result, tuple) else bool(save_result)
        return f" home is now {display_name}" if saved else "Err - save failed"

    def _region_default_get(self) -> str:
        default_region = self._region_get_default_name()
        if default_region is None:
            return " default scope is <null>"
        return f" default scope is {default_region}"

    def _region_default_set(self, value: str) -> str:
        text = str(value or "").strip()
        if text == "<null>":
            saved = self._region_set_default_name(None)
            return " default scope is now <null>" if saved else "Err - save failed"

        region = self._region_find_prefix(text)
        if region:
            display_name = str(region.get("display_name") or text)
            if region.get("id") not in (None, 0):
                update_fn = getattr(self.storage_handler, "update_transport_key", None)
                if callable(update_fn):
                    update_fn(int(region["id"]), flood_policy="allow")
            saved = self._region_set_default_name(display_name)
            return f" default scope is now {display_name}" if saved else "Err - save failed"

        put_result = self._region_put(text, "*")
        if not put_result.startswith("OK"):
            return "Err - region table full"

        saved = self._region_set_default_name(text)
        return f" default scope is now {text}" if saved else "Err - save failed"

    def _region_put(self, name: str, parent_name: str) -> str:
        region_name = str(name or "").strip()
        if not region_name:
            return "Err - unable to put"

        parent = self._region_find_prefix(parent_name)
        if not parent:
            return "Err - unknown parent"

        parent_id = int(parent.get("id", 0))
        parent_storage_id = None if parent_id == 0 else parent_id

        existing = self._region_find_exact(region_name)
        if existing and existing.get("id") != 0:
            update_fn = getattr(self.storage_handler, "update_transport_key", None)
            if not callable(update_fn):
                return "Err - unable to put"
            ok = update_fn(
                int(existing["id"]),
                flood_policy="allow",
                parent_id=parent_storage_id,
            )
            return "OK - (flood allowed)" if ok else "Err - unable to put"

        create_fn = getattr(self.storage_handler, "create_transport_key", None)
        if not callable(create_fn):
            return "Err - unable to put"

        key_id = create_fn(
            region_name,
            "allow",
            None,
            parent_storage_id,
            None,
        )
        return "OK - (flood allowed)" if key_id else "Err - unable to put"

    def _region_remove(self, name: str) -> str:
        region = self._region_find_exact(name)
        if not region or region.get("id") == 0:
            return "Err - not found"

        region_id = int(region["id"])
        for rec in self._region_load_records():
            if int(rec.get("parent_id") or 0) == region_id:
                return "Err - not empty"

        delete_fn = getattr(self.storage_handler, "delete_transport_key", None)
        if not callable(delete_fn):
            return "Err - not found"

        ok = delete_fn(region_id)
        if not ok:
            return "Err - not found"

        removed_name = str(region.get("display_name") or "")
        if (
            str(self.repeater_config.get("region_home") or "").strip().lower()
            == removed_name.lower()
        ):
            self.repeater_config["region_home"] = ""
        default_name = self._region_get_default_name()
        if str(default_name or "").strip().lower() == removed_name.lower():
            self.mesh_config["default_region"] = None
        return "OK"

    def _region_list(self, filter_name: str) -> str:
        mode = str(filter_name or "").strip().lower()
        if mode not in ("allowed", "denied"):
            return "Err - use 'allowed' or 'denied'"

        names: list[str] = []
        unscoped_allowed = self._region_unscoped_allow()
        if (mode == "allowed" and unscoped_allowed) or (mode == "denied" and not unscoped_allowed):
            names.append("*")

        records = sorted(
            self._region_load_records(),
            key=lambda r: self._region_display_name(r.get("name", "")).lower(),
        )
        for rec in records:
            flood_policy = str(rec.get("flood_policy", "deny")).lower()
            allowed = flood_policy == "allow"
            if (mode == "allowed" and allowed) or (mode == "denied" and not allowed):
                names.append(self._region_display_name(rec.get("name", "")))

        return ",".join(names) if names else "-none-"

    # ==================== Neighbor Commands ====================

    @staticmethod
    def _zero_hop_repeaters(neighbors: dict) -> dict:
        """The nodes MeshCore keeps as neighbours: repeaters heard zero-hop."""
        return {
            pubkey: info
            for pubkey, info in neighbors.items()
            if info.get("is_repeater", False) and info.get("zero_hop", False)
        }

    def _cmd_neighbors(self) -> str:
        """List neighbors."""
        if not self.storage_handler:
            return "Error: Storage not available"

        try:
            neighbors = self.storage_handler.get_neighbors()

            if not neighbors:
                return "No neighbors discovered yet"

            # Match MeshCore behavior: show only zero-hop repeaters.
            filtered_neighbors = self._zero_hop_repeaters(neighbors)

            if not filtered_neighbors:
                return "No zero hop repeaters discovered yet"

            # Format output similar to C++ version
            # Format: "<pubkey_prefix> heard Xs ago"
            import time

            current_time = int(time.time())

            lines = []
            for pubkey, info in filtered_neighbors.items():
                last_seen = info.get("last_seen", 0)
                seconds_ago = int(current_time - last_seen)

                # Get first 4 bytes of pubkey as hex (match C++ format)
                pubkey_short = pubkey[:8] if len(pubkey) >= 8 else pubkey
                snr = info.get("snr", 0) or 0

                # Format: <4byte_hex>:<seconds_ago>:<snr> (matches C++ format)
                lines.append(f"{pubkey_short}:{seconds_ago}:{int(snr)}")

            return "\n".join(lines)

        except Exception as e:
            logger.error(f"Failed to list neighbors: {e}", exc_info=True)
            return f"Error: {e}"

    def _cmd_neighbor_remove(self, command: str) -> str:
        """Remove neighbors whose public key starts with the given hex, or all.

        Firmware (CommonCLI.cpp ``neighbor.remove``) takes a hex pubkey prefix of
        whole bytes, at most 32, and answers "ERR: bad pubkey" for an odd-length
        or longer key. It also clears every neighbour when the key is empty,
        which a stray trailing space can trigger; here clearing them all takes
        an explicit ``neighbor.remove all`` and an empty key gets a hint.
        """
        # handle_command has already stripped the line, so a trailing space
        # never reaches here: "neighbor.remove " arrives as "neighbor.remove".
        pubkey_hex = command[len("neighbor.remove") :].strip()

        if pubkey_hex == "":
            return "ERR: Missing pubkey. Do you mean `neighbor.remove all`?"

        if not self.storage_handler:
            return "Error: Storage not available"

        delete_fn = getattr(self.storage_handler, "delete_neighbors", None)
        if not callable(delete_fn):
            return "Error: neighbor.remove not supported by storage backend"

        if pubkey_hex != "all" and (
            len(pubkey_hex) % 2 != 0
            or len(pubkey_hex) > 64
            or any(ch not in "0123456789abcdefABCDEF" for ch in pubkey_hex)
        ):
            return "ERR: bad pubkey"

        try:
            # Only what `neighbors` lists (firmware removes from its neighbour
            # table), not every advert: companions, rooms and multi-hop nodes
            # stay, whatever the key matches.
            delete_fn(None if pubkey_hex == "all" else pubkey_hex)
            return "OK"
        except Exception as e:
            logger.error(f"neighbor.remove failed: {e}", exc_info=True)
            return f"Error: {e}"

    def _cmd_discover_neighbors(self, command: str) -> str:
        """Send a discovery request for nearby repeaters."""
        sub = command[18:]
        if sub.strip():
            return "Err - discover.neighbors has no options"

        daemon_instance = getattr(self.config_manager, "daemon", None)
        discovery_helper = getattr(daemon_instance, "discovery_helper", None)
        if not discovery_helper:
            return "Error: Discovery helper not available"

        import asyncio

        loop = self._event_loop
        if loop is None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None

        if loop is None or not loop.is_running():
            return "Error: Event loop not available"

        try:
            discovery_helper.cleanup_sessions()
            session = discovery_helper.create_session(
                timeout=5,
                filter_mask=(1 << 2),
                since=0,
                prefix_only=False,
                result_enricher=self._auto_add_discovery_result,
            )
            loop.call_soon_threadsafe(discovery_helper.start_session_task, session["session_id"])
            return "OK - Discover sent"
        except Exception as e:
            logger.error(f"discover.neighbors failed: {e}", exc_info=True)
            return f"Error: {e}"

    def _cmd_discover_scopes(self, command: str) -> str:
        """Refresh the neighbour table, query each neighbour's scopes, publish once.

        Manual trigger for the periodic MQTT neighbors cycle (firmware
        ``discover.scopes``). The cycle takes minutes -- a node-discovery window
        plus one serialized scope query per neighbour -- so this schedules it and
        returns immediately rather than holding the CLI reply open.
        """
        sub = command[15:]
        if sub.strip():
            return "Err - discover.scopes has no options"

        daemon_instance = getattr(self.config_manager, "daemon", None)
        publisher = getattr(daemon_instance, "neighbors_publisher", None)
        if not publisher:
            return "Error: Neighbors publisher not available"

        if not publisher.enabled():
            return "Err - neighbors publishing is disabled (no broker opted in)"

        import asyncio

        loop = self._event_loop
        if loop is None:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                loop = None

        if loop is None or not loop.is_running():
            return "Error: Event loop not available"

        try:
            # trigger_cycle owns the "already running" check and tracks the task
            # so shutdown can cancel it. Doing it here instead would race: this
            # runs on the CLI thread, the cycle starts on the event loop.
            started = concurrent.futures.Future()

            def _start():
                try:
                    started.set_result(publisher.trigger_cycle())
                except Exception as exc:  # pragma: no cover - defensive
                    started.set_exception(exc)

            loop.call_soon_threadsafe(_start)
            if started.result(timeout=5):
                return "OK - neighbor scope discovery started"
            return "Err - neighbors cycle already active"
        except Exception as e:
            logger.error(f"discover.scopes failed: {e}", exc_info=True)
            return f"Error: {e}"

    # ==================== Temporary Radio Commands ====================

    def _cmd_tempradio(self, command: str) -> str:
        """Apply temporary radio parameters."""
        # Format: tempradio {freq} {bw} {sf} {cr} {timeout_mins}
        parts = command[10:].split()

        if len(parts) < 5:
            return "Error: Expected freq bw sf cr timeout_mins"

        try:
            freq = float(parts[0])
            bw = float(parts[1])
            sf = int(parts[2])
            cr = int(parts[3])
            timeout_mins = int(parts[4])

            # Validate
            if not (300.0 <= freq <= 2500.0):
                return "Error: invalid frequency"
            if not (7.0 <= bw <= 500.0):
                return "Error: invalid bandwidth"
            if not (5 <= sf <= 12):
                return "Error: invalid spreading factor"
            if not (5 <= cr <= 8):
                return "Error: invalid coding rate"
            if timeout_mins <= 0:
                return "Error: invalid timeout"

            # TODO: Apply temporary radio parameters
            logger.info(f"tempradio: {freq}MHz {bw}kHz SF{sf} CR4/{cr} for {timeout_mins}min")
            return "Error: Not yet implemented"

        except ValueError:
            return "Error, invalid params"

    # ==================== Logging Commands ====================

    def _cmd_log(self, command: str) -> str:
        """Handle log commands."""
        if command == "log start":
            # TODO: Enable logging
            return "Error: Not yet implemented"
        elif command == "log stop":
            # TODO: Disable logging
            return "Error: Not yet implemented"
        elif command == "log erase":
            # TODO: Clear log file
            return "Error: Not yet implemented"
        elif command == "log":
            return "Error: Use journalctl to view logs"
        else:
            return "Unknown log command"
