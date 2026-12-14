import copy
import errno
import logging
import os
import stat
import tempfile
import threading
from typing import Any, Dict, List, Optional

import yaml

from repeater.authentication import CREDENTIAL_EPOCH_KEY, new_credential_epoch
from repeater.config import clear_other_enable_pin, normalize_radio_entry_enable_pins
from repeater.logging_utils import normalize_log_level
from repeater.mcp.config import ConfigError as MCPConfigError, parse_settings as parse_mcp_settings
from repeater.modem_config import normalize_modem_config_in_place
from repeater.radio_pending import (
    RADIO_CONFIG_KEYS,
    pending_radio_configuration,
    protect_pending_radio_configuration,
    read_pending_saved_config,
)

logger = logging.getLogger("ConfigManager")

# Serialize staging, persistence and publication across managers in this process.
_CONFIG_WRITE_LOCK = threading.RLock()


def _security_section(config) -> Optional[dict]:
    repeater = config.get("repeater") if isinstance(config, dict) else None
    security = repeater.get("security") if isinstance(repeater, dict) else None
    return security if isinstance(security, dict) else None


class ConfigManager:
    """Manages configuration persistence and live updates to the daemon."""

    def __init__(self, config_path: str, config: dict, daemon_instance=None):
        """
        Initialize ConfigManager.

        Args:
            config_path: Path to the YAML config file
            config: Reference to the config dictionary
            daemon_instance: Optional reference to the daemon for live updates
        """
        self.config_path = config_path
        self.config = config
        self.daemon = daemon_instance

    def _get_live_radio_snapshot(self) -> Dict[str, Any]:
        radio_cfg = self.config.get("radio", {}) or {}
        snapshot = {
            "frequency": int(radio_cfg.get("frequency", 0) or 0),
            "bandwidth": int(radio_cfg.get("bandwidth", 0) or 0),
            "spreading_factor": int(radio_cfg.get("spreading_factor", 0) or 0),
            "coding_rate": int(radio_cfg.get("coding_rate", 0) or 0),
            "tx_power": int(radio_cfg.get("tx_power", 0) or 0),
        }
        if "preamble_length" in radio_cfg:
            snapshot["preamble_length"] = int(radio_cfg["preamble_length"])
        return snapshot

    def _sync_repeater_handler_radio_config(self, radio_cfg: Dict[str, Any]) -> None:
        repeater_handler = getattr(self.daemon, "repeater_handler", None)
        if not repeater_handler or not hasattr(repeater_handler, "radio_config"):
            return

        if not isinstance(repeater_handler.radio_config, dict):
            repeater_handler.radio_config = {}

        repeater_handler.radio_config.update(
            {key: value for key, value in radio_cfg.items() if value not in (None, 0)}
        )

    def _kiss_transport_restart_required(self) -> bool:
        radio = getattr(self.daemon, "radio", None)
        kiss_cfg = self.config.get("kiss", {}) or {}
        if radio is None or not kiss_cfg:
            return False

        runtime_port = getattr(radio, "port", None)
        runtime_baudrate = getattr(radio, "baudrate", None)

        configured_port = kiss_cfg.get("port")
        configured_baudrate = kiss_cfg.get("baud_rate")

        if configured_port and runtime_port and str(configured_port) != str(runtime_port):
            logger.info("KISS port change detected; service restart required")
            return True

        if (
            configured_baudrate
            and runtime_baudrate
            and int(configured_baudrate) != int(runtime_baudrate)
        ):
            logger.info("KISS baud rate change detected; service restart required")
            return True

        return False

    def physical_radio(self, radio_id: Optional[str] = None):
        """A radio's hardware object, unwrapped from Fabric/adapters.

        ``radio_id`` names a ``radios[]`` entry; None is the default radio. On a
        single-radio node only None names a radio. Returns None for an id the
        running fabric does not have.
        """
        radio = getattr(self.daemon, "radio", None)
        root = getattr(radio, "_radio", radio)
        fabric = getattr(root, "fabric", None)
        radios = getattr(fabric, "radios", None)
        if radios:
            if radio_id is None:
                radio_id = getattr(fabric, "default_radio_id", None)
            return radios.get(radio_id)
        return root if radio_id is None else None

    def default_physical_radio(self):
        """The default radio's hardware object, unwrapped from Fabric/adapters."""
        return self.physical_radio()

    def radio_ids(self) -> list:
        """Ids of the configured ``radios[]`` entries, in order; empty on a single-radio node."""
        radios_cfg = self.config.get("radios")
        if not isinstance(radios_cfg, list):
            return []
        return [
            str(entry.get("id") or entry.get("radio_id"))
            for entry in radios_cfg
            if isinstance(entry, dict) and (entry.get("id") or entry.get("radio_id"))
        ]

    def _radio_entry(self, radio_id: Optional[str] = None) -> Optional[dict]:
        """The ``radios[]`` entry for ``radio_id``, or the default radio's for None.

        None on a single-radio node, and for an id no entry has.
        """
        radios_cfg = self.config.get("radios")
        if not isinstance(radios_cfg, list) or not radios_cfg:
            return None
        if radio_id is None:
            fabric_cfg = (
                self.config.get("fabric") if isinstance(self.config.get("fabric"), dict) else {}
            )
            radio_id = fabric_cfg.get("default_radio") or fabric_cfg.get("default_radio_id")
            fallback = radios_cfg[0] if isinstance(radios_cfg[0], dict) else None
        else:
            fallback = None
        for entry in radios_cfg:
            if isinstance(entry, dict) and radio_id is not None:
                if str(entry.get("id") or entry.get("radio_id")) == str(radio_id):
                    return entry
        return fallback

    def _default_radio_entry(self) -> Optional[dict]:
        return self._radio_entry()

    def _radio_section(self, name: str, radio_id: Optional[str] = None) -> dict:
        """The named transport mapping a radio is built from, for writing.

        ``radio_id`` names a ``radios[]`` entry; None is the default radio. A
        ``radios[]`` entry that inherits the top-level section gets its own copy
        first, so a change to one radio does not leak into other radios that
        share that section on the next restart.
        """
        entry = self._radio_entry(radio_id)
        if radio_id is not None and entry is None:
            raise KeyError(radio_id)
        top = self.config.get(name)
        if not isinstance(top, dict):
            top = self.config[name] = {}
        if entry is None:
            return top
        if not isinstance(entry.get(name), dict):
            entry[name] = dict(top)
        return entry[name]

    def default_kiss_section(self) -> dict:
        """The ``kiss`` mapping the default radio is built from, for writing."""
        return self._radio_section("kiss")

    def frontend_section(self, radio_id: Optional[str] = None) -> dict:
        """The kiss, modem_tcp, or modem_usb mapping a radio reads its front end from."""
        from repeater.config import frontend_section_name

        return self._radio_section(
            frontend_section_name(self._radio_board_config(radio_id)), radio_id
        )

    def default_frontend_section(self) -> dict:
        """The kiss, modem_tcp, or modem_usb mapping the default radio reads."""
        return self.frontend_section()

    def _radio_board_config(self, radio_id: Optional[str] = None) -> dict:
        entry = self._radio_entry(radio_id)
        if entry is None:
            if radio_id is not None:
                raise KeyError(radio_id)
            return self.config
        from repeater.config import _merge_radio_entry

        return _merge_radio_entry(self.config, entry)

    def _default_radio_board_config(self) -> dict:
        return self._radio_board_config()

    # KISS front-end config key -> KissModemWrapper capability check
    KISS_FRONTEND_CONTROLS = {
        "agc_reset_interval_seconds": "supports_agc_reset_control",
        "fem_rx_gain": "supports_fem_rx_gain",
        "fem_tx_gain": "supports_fem_tx_gain",
        "rx_boosted_gain": "supports_rx_boosted_gain",
    }

    @staticmethod
    def _radio_supports(radio, check: str) -> bool:
        # An openhop-core that predates a control has no method for it.
        method = getattr(radio, check, None)
        return bool(method()) if callable(method) else False

    def _kiss_frontend_radio(self, radio_id: Optional[str] = None):
        radio = self.physical_radio(radio_id)
        return radio if callable(getattr(radio, "set_agc_reset_interval", None)) else None

    _FRONTEND_SNAPSHOT_KEYS = ("kiss", "modem_tcp", "modem_usb", "radios")

    def persist_default_kiss_settings(self, updates: Dict[str, Any]) -> bool:
        """Save settings the modem has already applied into the default radio's section."""
        return self.persist_kiss_settings(updates, self._frontend_radio_id(None))

    def persist_kiss_settings(
        self, updates: Dict[str, Any], radio_id: Optional[str] = None
    ) -> bool:
        """Save settings the modem has already applied into a radio's section.

        ``radio_id`` names a ``radios[]`` entry; None is the default radio. KISS
        radios write ``kiss:``. OpenHop modems write ``modem_tcp:`` or
        ``modem_usb:``. On a failed save the in-memory config is restored, so a
        later unrelated save cannot persist them. The modem keeps running the
        values until restart.
        """
        with _CONFIG_WRITE_LOCK:
            if pending_radio_configuration(self.config_path) is not None:
                return False
            snapshot = {
                k: copy.deepcopy(self.config[k])
                for k in self._FRONTEND_SNAPSHOT_KEYS
                if k in self.config
            }
            repeater_cfg = self.config.get("repeater")
            repeater_cfg = repeater_cfg if isinstance(repeater_cfg, dict) else {}
            legacy = repeater_cfg.get("agc_reset_interval")

            self.frontend_section(radio_id).update(updates)
            if "agc_reset_interval_seconds" in updates and not self.radio_ids():
                # Legacy location. Only a single radio drops it: on a multi-radio
                # node every radio without its own AGC key still inherits it, and
                # the key just written takes precedence for this radio anyway.
                repeater_cfg.pop("agc_reset_interval", None)
            if self.save_to_file():
                return True

            for k in self._FRONTEND_SNAPSHOT_KEYS:
                if k in snapshot:
                    self.config[k] = snapshot[k]
                else:
                    self.config.pop(k, None)
            if legacy is not None:
                repeater_cfg["agc_reset_interval"] = legacy
            return False

    def _default_radio_id(self) -> Optional[str]:
        entry = self._radio_entry()
        if entry is None:
            return None
        radio_id = entry.get("id") or entry.get("radio_id")
        return str(radio_id) if radio_id else None

    def _frontend_radio_id(self, radio_id: Optional[str]) -> Optional[str]:
        """The radios[] id a front-end request acts on; None on a single-radio node.

        Without an id, the default radio is the one the running fabric uses: a
        default_radio edited in the config takes effect only at restart, and
        reading one radio while saving into another's entry would apply a value
        to the wrong radio at the next start.
        """
        if radio_id is not None:
            return radio_id
        radio = getattr(self.daemon, "radio", None)
        root = getattr(radio, "_radio", radio)
        running = getattr(getattr(root, "fabric", None), "default_radio_id", None)
        if running is not None and str(running) in self.radio_ids():
            return str(running)
        return self._default_radio_id()

    def frontend_unavailable_reason(self, radio_id: Optional[str]) -> Optional[str]:
        """Explain a configured but absent radio for an explicitly selected id."""
        if radio_id is not None and radio_id in self.radio_ids():
            if self.physical_radio(radio_id) is None:
                return (
                    f"radio {radio_id!r} is configured but not running "
                    "(restart to apply radios[] changes)"
                )
        return None

    def pending_frontend_status(self, radio_id: str) -> Optional[Dict[str, Any]]:
        """Front-end status of a radio saved in a pending radio configuration.

        A radio added by a staged radio change is on disk but not in the running
        config until restart. None when ``radio_id`` is running-configured, or no
        pending saved config has it.
        """
        from repeater.config import _merge_radio_entry, radio_frontend_config

        if radio_id in self.radio_ids() or pending_radio_configuration(self.config_path) is None:
            return None
        try:
            saved = read_pending_saved_config(self.config_path)
        except ValueError:
            return None
        radios_cfg = saved.get("radios")
        entry = next(
            (
                e
                for e in (radios_cfg if isinstance(radios_cfg, list) else [])
                if isinstance(e, dict) and str(e.get("id") or e.get("radio_id")) == radio_id
            ),
            None,
        )
        if entry is None:
            return None
        board_config = _merge_radio_entry(saved, entry)
        radio_type = board_config.get("radio_type")
        return {
            "radio_id": radio_id,
            "available": False,
            "radio_type": str(radio_type).lower().strip() if radio_type is not None else None,
            "limits": {},
            "supports": {key: False for key in self.KISS_FRONTEND_CONTROLS},
            "running": {},
            "configured": radio_frontend_config(board_config),
            "unavailable_reason": (
                f"radio {radio_id!r} is saved but not running (restart to apply radios[] changes)"
            ),
        }

    def kiss_frontend_status(self, radio_id: Optional[str] = None) -> Dict[str, Any]:
        """Front-end controls of one radio, read from the modem.

        ``radio_id`` names a ``radios[]`` entry; None is the default radio. Raises
        KeyError for an id no entry has. ``configured`` is what the config asks
        for (absent = board default); ``running`` is what the modem reports now.
        """
        from repeater.config import agc_reset_interval_limits, radio_frontend_config

        unavailable_reason = self.frontend_unavailable_reason(radio_id)
        radio_id = self._frontend_radio_id(radio_id)
        board_config = self._radio_board_config(radio_id)
        radio_type = board_config.get("radio_type")
        radio = self._kiss_frontend_radio(radio_id)
        supports = {key: False for key in self.KISS_FRONTEND_CONTROLS}
        running: Dict[str, Any] = {}
        limits: Dict[str, Any] = {}
        if radio is not None:
            for key, check in self.KISS_FRONTEND_CONTROLS.items():
                supports[key] = self._radio_supports(radio, check)
            if supports["agc_reset_interval_seconds"]:
                agc_limits = agc_reset_interval_limits(radio)
                if agc_limits is not None:
                    limits["agc_reset_interval_seconds"] = agc_limits
                interval = radio.get_agc_reset_interval()
                if interval is not None:
                    running["agc_reset_interval_seconds"] = interval
            if supports["fem_rx_gain"] or supports["fem_tx_gain"]:
                state = radio.get_fem_state() or {}
                for key in ("rx_gain", "tx_gain"):
                    if state.get(key) is not None:
                        running[f"fem_{key}"] = state[key]
            if supports["rx_boosted_gain"]:
                boosted = radio.get_rx_boosted_gain()
                if boosted is not None:
                    running["rx_boosted_gain"] = boosted
        status = {
            "radio_id": radio_id,
            "available": radio is not None,
            "radio_type": str(radio_type).lower().strip() if radio_type is not None else None,
            "limits": limits,
            "supports": supports,
            "running": running,
            "configured": radio_frontend_config(board_config),
        }
        if radio is None and unavailable_reason:
            status["unavailable_reason"] = unavailable_reason
        return status

    def apply_kiss_frontend(
        self, updates: Dict[str, Any], radio_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """Apply front-end settings to one radio, then persist what it confirmed.

        ``radio_id`` names a ``radios[]`` entry; None is the default radio. Raises
        KeyError for an id no entry has. ``updates`` must already be validated
        (AGC 0-3600 int, gains bools). The radio may still reject a value outside
        its own range. Returns ``{"applied": {...}, "errors": {key: reason}}``; a
        failed save is reported under the ``"save"`` error key.
        """
        from repeater.config import agc_reset_interval_error

        radio_id = self._frontend_radio_id(radio_id)
        self._radio_board_config(radio_id)  # KeyError before touching any radio
        radio = self._kiss_frontend_radio(radio_id)
        applied: Dict[str, Any] = {}
        errors: Dict[str, str] = {}
        for key in updates:
            check = self.KISS_FRONTEND_CONTROLS[key]
            if radio is None or not self._radio_supports(radio, check):
                errors[key] = "unsupported"

        agc = updates.get("agc_reset_interval_seconds")
        if agc is not None and "agc_reset_interval_seconds" not in errors:
            error = agc_reset_interval_error(radio, agc)
            if error:
                errors["agc_reset_interval_seconds"] = error
            else:
                try:
                    effective = radio.set_agc_reset_interval(agc)
                except ValueError:
                    effective = None
                if effective is None:
                    errors["agc_reset_interval_seconds"] = "radio did not apply setting"
                else:
                    applied["agc_reset_interval_seconds"] = effective

        fem = {
            key[4:]: updates[key]
            for key in ("fem_rx_gain", "fem_tx_gain")
            if key in updates and key not in errors
        }
        if fem:
            state = radio.set_fem_state(**fem) or {}
            for key, value in fem.items():
                if state.get(key) == value:
                    applied[f"fem_{key}"] = value
                else:
                    errors[f"fem_{key}"] = "radio did not apply setting"

        boosted = updates.get("rx_boosted_gain")
        if boosted is not None and "rx_boosted_gain" not in errors:
            if radio.set_rx_boosted_gain(boosted) == boosted:
                applied["rx_boosted_gain"] = boosted
            else:
                # Refused while a packet was on air, or the radio read back otherwise.
                errors["rx_boosted_gain"] = "radio did not apply setting"

        if applied and not self.persist_kiss_settings(applied, radio_id):
            errors["save"] = "applied to radio but failed to save config"
        return {"applied": applied, "errors": errors}

    def _apply_live_kiss_hardware_config(self) -> bool:
        """Push changed AGC/FEM/boosted-gain settings to every radio.

        Each ``radios[]`` entry is checked against its own section; a
        single-radio node checks its one radio. Returns False when a configured
        setting could not be applied to the default radio. Another radio's
        failure is logged (by ``_apply_live_frontend``) without failing the
        update: it may inherit a setting its board cannot take, which at build
        time is a warning too.
        """
        radio_ids = self.radio_ids()
        if not radio_ids:
            return self._apply_live_frontend(None)
        default_id = self._frontend_radio_id(None)
        ok = True
        for radio_id in radio_ids:
            applied = self._apply_live_frontend(radio_id)
            if radio_id == default_id:
                ok = applied
        return ok

    def _apply_live_frontend(self, radio_id: Optional[str] = None) -> bool:
        """Push one radio's changed AGC/FEM/boosted-gain settings to it.

        Compares against what the modem has confirmed on this link, so an
        unrelated section update does not resend settings (which would also
        restart the modem's AGC countdown) while a setting that failed or was
        unsupported at startup is still retried. The radio's own effective
        interval is the match, so a KISS value of 10 already running as 8 is
        not sent again and an OpenHop modem value of 30 is not treated as 28.
        Returns False when a configured setting could not be applied.
        """
        from repeater.config import agc_reset_interval_error, radio_frontend_config

        desired = radio_frontend_config(self._radio_board_config(radio_id))
        if not desired:
            return True
        radio = self.physical_radio(radio_id)
        if not callable(getattr(radio, "set_agc_reset_interval", None)):
            # Not a modem (or an openhop-core without the controls): nothing to
            # apply, as at build time. The legacy repeater key made this common.
            logger.debug(
                "Radio %s has no AGC/FEM controls; skipping %s", radio_id or "(default)", desired
            )
            return True
        applied = getattr(radio, "applied_hardware_config", None)
        applied = applied if isinstance(applied, dict) else {}
        ok = True

        agc = desired.get("agc_reset_interval_seconds")
        if agc is not None:
            normalize = getattr(radio, "effective_agc_reset_interval", None)
            try:
                expected = normalize(agc) if callable(normalize) else agc
            except (TypeError, ValueError):
                expected = None
            if expected is None:
                logger.warning(
                    "%s",
                    agc_reset_interval_error(radio, agc)
                    or f"Invalid AGC reset interval {agc} for this radio",
                )
                ok = False
            elif applied.get("agc_reset_interval_seconds") != expected:
                if not radio.supports_agc_reset_control():
                    logger.warning("Modem does not support AGC reset interval control")
                    ok = False
                else:
                    try:
                        result = radio.set_agc_reset_interval(agc)
                    except ValueError:
                        result = None
                    if result is None:
                        logger.warning("Failed to apply AGC reset interval %ss", agc)
                        ok = False

        fem = {}
        for key in ("fem_rx_gain", "fem_tx_gain"):
            value = desired.get(key)
            if value is None or applied.get(key) == value:
                continue
            if not self._radio_supports(radio, self.KISS_FRONTEND_CONTROLS[key]):
                logger.warning("Modem does not support %s", key)
                ok = False
                continue
            fem[key[4:]] = value  # rx_gain / tx_gain
        if fem:
            state = radio.set_fem_state(**fem)
            if state is None or any(state.get(k) != v for k, v in fem.items()):
                logger.warning("Failed to apply FEM state %s (modem reports %s)", fem, state)
                ok = False

        boosted = desired.get("rx_boosted_gain")
        if boosted is not None and applied.get("rx_boosted_gain") != boosted:
            if not self._radio_supports(radio, "supports_rx_boosted_gain"):
                logger.warning("Modem does not support RX boosted gain control")
                ok = False
            elif radio.set_rx_boosted_gain(boosted) != boosted:
                logger.warning("Failed to apply RX boosted gain %s", boosted)
                ok = False
        return ok

    def _apply_live_radio_config(self) -> bool:
        radio = getattr(self.daemon, "radio", None)
        if radio is None:
            logger.warning("Radio not available for live update")
            return False

        radio_cfg = self._get_live_radio_snapshot()

        try:
            preamble = radio_cfg.get("preamble_length")
            physical = self.default_physical_radio()
            physical = getattr(physical, "_radio", physical)
            previous_preamble = getattr(physical, "preamble_length", None)
            if preamble is not None and preamble != previous_preamble:
                setter = getattr(physical, "set_preamble_length", None)
                if not callable(setter):
                    logger.info("Preamble change requires a radio restart")
                    return False
                if not setter(preamble):
                    # Modem setters update their cache before sending. Retain the
                    # old value on rejection so a later apply retries the change.
                    physical.preamble_length = previous_preamble
                    return False

            if hasattr(radio, "configure_radio"):
                if hasattr(radio, "radio_config") and isinstance(radio.radio_config, dict):
                    radio.radio_config.update(radio_cfg)

                applied = radio.configure_radio(
                    frequency=radio_cfg["frequency"],
                    bandwidth=radio_cfg["bandwidth"],
                    spreading_factor=radio_cfg["spreading_factor"],
                    coding_rate=radio_cfg["coding_rate"],
                )
                if not applied:
                    logger.warning("Live radio reconfiguration failed")
                    return False
            else:
                current_frequency = getattr(radio, "frequency", None)
                current_bandwidth = getattr(radio, "bandwidth", None)
                current_spreading_factor = getattr(radio, "spreading_factor", None)
                current_coding_rate = getattr(radio, "coding_rate", None)
                current_tx_power = getattr(radio, "tx_power", None)

                if (
                    current_frequency != radio_cfg["frequency"]
                    and hasattr(radio, "set_frequency")
                    and not radio.set_frequency(radio_cfg["frequency"])
                ):
                    return False

                if (
                    current_tx_power != radio_cfg["tx_power"]
                    and hasattr(radio, "set_tx_power")
                    and not radio.set_tx_power(radio_cfg["tx_power"])
                ):
                    return False

                coding_rate_changed = current_coding_rate != radio_cfg["coding_rate"]
                if coding_rate_changed:
                    setattr(radio, "coding_rate", radio_cfg["coding_rate"])

                if current_spreading_factor != radio_cfg["spreading_factor"]:
                    if not hasattr(radio, "set_spreading_factor"):
                        return False
                    if not radio.set_spreading_factor(radio_cfg["spreading_factor"]):
                        return False

                if current_bandwidth != radio_cfg["bandwidth"]:
                    if not hasattr(radio, "set_bandwidth"):
                        return False
                    if not radio.set_bandwidth(radio_cfg["bandwidth"]):
                        return False
                elif coding_rate_changed:
                    if hasattr(radio, "set_bandwidth"):
                        if not radio.set_bandwidth(radio_cfg["bandwidth"]):
                            return False
                    elif hasattr(radio, "set_spreading_factor"):
                        if not radio.set_spreading_factor(radio_cfg["spreading_factor"]):
                            return False
                    else:
                        return False

            self._sync_repeater_handler_radio_config(radio_cfg)
            self._refresh_airtime_radio_params(default_radio_applied=True)
            logger.info("Applied live radio configuration to running daemon")
            return True
        except Exception as e:
            logger.error(f"Failed to apply live radio config: {e}", exc_info=True)
            return False

    def _refresh_airtime_radio_params(self, *, default_radio_applied: bool = False) -> None:
        """Rebuild the duty-cycle budgets after a config change.

        ``default_radio_applied`` says the default radio was just retuned for
        real. Only that radio can be: a change to any other sits in ``radios[]``
        marked restart-required. Metering adopts a new modulation only for the
        radios that actually got one, so an unrelated duty-cycle save cannot
        quietly start charging a radio at a bandwidth its hardware has not been
        given yet -- eight times under the truth, on the 62.5 kHz side.
        """
        repeater_handler = getattr(self.daemon, "repeater_handler", None)
        if repeater_handler is None:
            return

        budgets = getattr(repeater_handler, "airtime_budgets", None)
        if budgets is not None:
            # Rebuild the container even on a legacy single-radio node because
            # it owns both the cached modulation and the cached duty-cycle limit.
            adopt = set()
            if default_radio_applied:
                default_id = getattr(budgets, "default_radio_id", None)
                adopt = {default_id}
            budgets.refresh(adopt_air_for=adopt)
            repeater_handler.airtime_mgr = budgets.default
            return

        airtime_mgr = getattr(repeater_handler, "airtime_mgr", None)
        if airtime_mgr is None or not hasattr(airtime_mgr, "refresh_radio_params"):
            return
        # Use the full radio section when refreshing airtime estimates.
        airtime_mgr.refresh_radio_params(self.config.get("radio", {}) or {})

    @staticmethod
    def _parse_bool(value: Any, default: bool = True) -> bool:
        if value is None:
            return default
        if isinstance(value, str):
            return value.strip().lower() in {"1", "true", "yes", "on"}
        return bool(value)

    def _apply_live_http_config(self) -> bool:
        if not self.daemon:
            logger.warning("Daemon not available for HTTP live update")
            return False

        http_cfg = self.config.get("http", {}) if isinstance(self.config, dict) else {}
        if not isinstance(http_cfg, dict):
            http_cfg = {}
        enabled = self._parse_bool(http_cfg.get("enabled", True), default=True)
        host = str(http_cfg.get("host", "0.0.0.0") or "0.0.0.0")  # nosec B104 - intentional LAN bind default

        try:
            port = int(http_cfg.get("port", 8000))
        except (TypeError, ValueError):
            logger.warning("Invalid http.port=%r, falling back to 8000", http_cfg.get("port"))
            port = 8000

        http_server = getattr(self.daemon, "http_server", None)
        if http_server is None:
            if not enabled:
                logger.info("HTTP server not initialized and http.enabled=false; skipping stop")
                return True
            ensure_http_server = getattr(self.daemon, "ensure_http_server", None)
            if callable(ensure_http_server):
                try:
                    http_server = ensure_http_server()
                except Exception as exc:
                    logger.warning("Failed live HTTP config apply: %s", exc)
                    return False
            if http_server is None:
                # Early in daemon lifecycle, there is nothing to control yet.
                logger.info("HTTP server not initialized yet; skipping live HTTP update")
                return True

        # Keep runtime server settings aligned with config before start/restart.
        http_server.host = host
        http_server.port = port

        from repeater.service_utils import start_http_server, stop_http_server

        if enabled:
            success, message = start_http_server(self.daemon)
        else:
            success, message = stop_http_server(self.daemon)

        if success:
            logger.info("Applied live HTTP config: %s", message)
        else:
            logger.warning("Failed live HTTP config apply: %s", message)
        return success

    def _apply_live_logging_config(self) -> bool:
        if not self.daemon:
            logger.warning("Daemon not available for logging live update")
            return False

        logging_cfg = self.config.get("logging", {}) if isinstance(self.config, dict) else {}
        level = normalize_log_level(logging_cfg.get("level", "INFO"))

        root_logger = logging.getLogger()
        root_logger.setLevel(level)

        repeater_logger = logging.getLogger("RepeaterDaemon")
        repeater_logger.setLevel(level)

        sx1262_logger = logging.getLogger("SX1262_wrapper")
        sx1262_logger.setLevel(level)

        mqtt_logger = logging.getLogger("MQTTHandler")
        mqtt_logger.setLevel(level)

        buffer = getattr(self.daemon, "_log_buffer", None)
        if buffer is not None:
            buffer.setLevel(level)

        logger.info(
            "Applied live logging config: level=%s",
            logging.getLevelName(level) if isinstance(level, int) else level,
        )
        return True

    def save_to_file(self, sections: Optional[List[str]] = None) -> bool:
        """Atomically save current config, normalizing shared state only on success.

        When ``sections`` is provided and a pending radio configuration exists,
        only those non-radio sections are merged onto the saved on-disk config,
        keeping unrelated non-radio saves resilient.
        """
        with _CONFIG_WRITE_LOCK:
            try:
                pending = pending_radio_configuration(self.config_path)
                if pending is not None and sections is not None:
                    if set(sections).intersection(RADIO_CONFIG_KEYS):
                        return False
                    candidate = read_pending_saved_config(self.config_path)
                    for section in sections:
                        if section in self.config:
                            candidate[section] = copy.deepcopy(self.config[section])
                        else:
                            candidate.pop(section, None)
                else:
                    candidate = copy.deepcopy(self.config)
                if not self._persist_config(candidate):
                    return False
                normalize_modem_config_in_place(self.config)
                self._publish_credential_epoch(candidate)
                return True
            except Exception:
                logger.exception("Failed to save config to %s", self.config_path)
                return False

    def _persist_config(
        self, config: dict, *, normalize_modem: bool = True, preserve_pending_radio: bool = True
    ) -> bool:
        """Write a private candidate; the atomic replace is the commit point."""
        temporary_path = None
        try:
            from repeater.config import strip_file_backed_secrets

            config = strip_file_backed_secrets(config)
            self._stamp_credential_epoch(config)
            if normalize_modem:
                normalize_modem_config_in_place(config)
            if preserve_pending_radio:
                config = protect_pending_radio_configuration(config, self.config_path)
            # Follow existing symlinks rather than replacing the link itself.
            path = os.path.realpath(self.config_path)
            directory = os.path.dirname(path)
            os.makedirs(directory, exist_ok=True)
            try:
                previous = os.stat(path)
            except FileNotFoundError:
                previous = None
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=directory, prefix=".config-", delete=False
            ) as f:
                temporary_path = f.name
                yaml.safe_dump(
                    config,
                    f,
                    default_flow_style=False,
                    indent=2,
                    width=1000000,
                    sort_keys=False,
                    allow_unicode=True,
                )
                f.flush()
                if previous is not None:
                    # A new inode can inherit the directory's default ACL. Remove
                    # attributes absent from the original before restoring mode;
                    # otherwise chmod may make an inherited named reader effective.
                    attributes = ()
                    if all(
                        hasattr(os, name)
                        for name in ("listxattr", "getxattr", "setxattr", "removexattr")
                    ):
                        try:
                            attributes = os.listxattr(path)
                        except OSError as exc:
                            if exc.errno not in (errno.ENOTSUP, errno.EOPNOTSUPP):
                                raise
                            # Filesystem has no xattrs to preserve.
                        for name in os.listxattr(f.fileno()):
                            if name not in attributes:
                                os.removexattr(f.fileno(), name)
                    current = os.fstat(f.fileno())
                    if (current.st_uid, current.st_gid) != (previous.st_uid, previous.st_gid):
                        os.fchown(f.fileno(), previous.st_uid, previous.st_gid)
                    os.fchmod(f.fileno(), stat.S_IMODE(previous.st_mode))
                    # Ownership and chmod can clear ACL masks/security attributes.
                    # Apply original xattrs last, before fsync and the commit point;
                    # any unreadable/unwritable attribute aborts the replacement.
                    for name in attributes:
                        os.setxattr(f.fileno(), name, os.getxattr(path, name))
                os.fsync(f.fileno())
            os.replace(temporary_path, path)
            temporary_path = None
            logger.info("Configuration saved to %s", self.config_path)
            return True
        except Exception:
            logger.exception("Failed to save config to %s", self.config_path)
            return False
        finally:
            if temporary_path is not None:
                os.unlink(temporary_path)

    def _stamp_credential_epoch(self, candidate: dict) -> None:
        """Give the candidate a new epoch when it commits a different admin password.

        Every persistence path passes through here, so Web JWTs and MCP agent
        tokens bound to the previous state can never be revived, even by a later
        change back to an old password while MCP is disabled. The comparison is
        against the saved file, the last committed state, because legacy handlers
        edit the shared dictionary before saving. An unchanged password keeps the
        saved epoch, so a backup or stale in-memory copy cannot roll it back.
        """
        security = _security_section(candidate)
        if security is None:
            return
        try:
            with open(self.config_path, encoding="utf-8") as source:
                saved = _security_section(yaml.safe_load(source)) or {}
        except Exception:
            # Unreadable previous state is treated as a change, never as a match.
            saved = {}
        epoch = saved.get(CREDENTIAL_EPOCH_KEY)
        if security.get("admin_password") != saved.get("admin_password"):
            security[CREDENTIAL_EPOCH_KEY] = new_credential_epoch()
        elif type(epoch) is str and epoch:
            security[CREDENTIAL_EPOCH_KEY] = epoch
        else:
            security.pop(CREDENTIAL_EPOCH_KEY, None)

    def _publish_credential_epoch(self, persisted: dict) -> None:
        """Mirror the committed epoch into shared state without replacing sections."""
        security = _security_section(self.config)
        if security is None:
            return
        epoch = (_security_section(persisted) or {}).get(CREDENTIAL_EPOCH_KEY)
        if epoch is None:
            security.pop(CREDENTIAL_EPOCH_KEY, None)
        else:
            security[CREDENTIAL_EPOCH_KEY] = epoch

    @staticmethod
    def _apply_updates(config: dict, updates: dict) -> None:
        for section, values in updates.items():
            if section == "sx1262" and isinstance(values, dict):
                hardware = config.setdefault(section, {})
                hardware.update(values)
                clear_other_enable_pin(hardware, values)
            elif section == "radios" and isinstance(values, list):
                normalize_radio_entry_enable_pins(values)
                config[section] = values
            elif (
                section == "mcp"
                and isinstance(values, dict)
                and not isinstance(config.get(section), dict)
            ):
                # Explicit MCP edits can repair an invalid optional-startup root.
                config[section] = dict(values)
            elif isinstance(values, dict):
                config.setdefault(section, {}).update(values)
            else:
                config[section] = values

    def live_update_daemon(self, sections: Optional[List[str]] = None) -> bool:
        """
        Apply configuration changes to the running daemon's in-memory config.

        Args:
            sections: List of config sections to update (e.g., ['repeater', 'delays']).
                     If None, updates all common sections.

        Returns:
            True if live update was successful, False otherwise
        """
        if not self.daemon or not hasattr(self.daemon, "config"):
            logger.warning("Daemon not available for live update")
            return False

        try:
            daemon_config = self.daemon.config
            live_update_ok = True

            # Default sections to update if not specified
            if sections is None:
                sections = [
                    "repeater",
                    "delays",
                    "radio",
                    "acl",
                    "identities",
                    "glass",
                    "http",
                    "logging",
                ]

            # Update each section
            for section in sections:
                if section == "mcp":
                    # Desired state is persisted, but active settings/listeners
                    # are immutable for this daemon lifecycle. Never live rebind.
                    logger.info("MCP configuration change detected; service restart required")
                    live_update_ok = False
                    continue
                if section in self.config:
                    if section not in daemon_config:
                        daemon_config[section] = {}

                    # Deep copy the section to avoid reference issues
                    if section == "sx1262":
                        daemon_config[section] = copy.deepcopy(self.config[section])
                    elif isinstance(self.config[section], dict):
                        daemon_config[section].update(self.config[section])
                    else:
                        daemon_config[section] = self.config[section]

                    logger.debug(f"Live updated daemon config section: {section}")

            logger.info(f"Live updated daemon config sections: {', '.join(sections)}")

            # Also reload runtime config in RepeaterHandler if delays or repeater sections changed
            if self.daemon and hasattr(self.daemon, "repeater_handler"):
                if any(s in ["delays", "repeater"] for s in sections):
                    if hasattr(self.daemon.repeater_handler, "reload_runtime_config"):
                        self.daemon.repeater_handler.reload_runtime_config()
                        logger.info("Reloaded RepeaterHandler runtime config")

            # Re-apply login security when the repeater section changed; the
            # repeater ACL captures repeater.security at registration, so a
            # saved password change must be pushed to the live ACL explicitly.
            # Through the locked refresh, from the manager's config: a refresh
            # that ran late without the lock could put back a password a newer
            # save has already replaced.
            if "repeater" in sections and self.daemon:
                self.refresh_repeater_security()

            # Also reload advert_helper config if repeater section changed
            if self.daemon and hasattr(self.daemon, "advert_helper") and self.daemon.advert_helper:
                if "repeater" in sections:
                    if hasattr(self.daemon.advert_helper, "reload_config"):
                        self.daemon.advert_helper.reload_config()
                        logger.info("Reloaded AdvertHelper config")

            # Re-apply the flood reception delay base when delays changed
            if "delays" in sections and self.daemon and getattr(self.daemon, "dispatcher", None):
                delays_cfg = self.daemon.config.get("delays", {})
                self.daemon.dispatcher.rx_delay_base = float(delays_cfg.get("rx_delay_base", 0.0))
                logger.info(
                    f"Reloaded flood RX delay base: delays.rx_delay_base="
                    f"{self.daemon.dispatcher.rx_delay_base}"
                )

            # Re-apply dispatcher path hash mode when mesh section changed
            if "mesh" in sections and self.daemon and hasattr(self.daemon, "dispatcher"):
                mesh_cfg = self.daemon.config.get("mesh", {})
                path_hash_mode = mesh_cfg.get("path_hash_mode", 0)
                if path_hash_mode not in (0, 1, 2):
                    logger.warning(
                        f"Invalid mesh.path_hash_mode={path_hash_mode}, must be 0/1/2; using 0"
                    )
                    path_hash_mode = 0
                self.daemon.dispatcher.set_default_path_hash_mode(path_hash_mode)
                logger.info(f"Reloaded path hash mode: mesh.path_hash_mode={path_hash_mode}")

                # mesh.default_region is firmware's default_scope, which decides
                # the REPLY_SCOPE_DEFAULT row. Re-resolve it here rather than
                # leaving it to the transport_keys hook: setting the default region
                # over the web API writes the config *after* it creates the region,
                # so that hook has already run against the previous value.
                # mesh.unscoped_flood_allow sets the receive map's wildcard
                # deny-flood flag; rebuilding the map also re-resolves the
                # default scope.
                refresh_region_map = getattr(self.daemon, "refresh_region_map", None)
                refresh_default_scope = getattr(self.daemon, "refresh_default_flood_scope", None)
                if callable(refresh_region_map):
                    refresh_region_map()
                elif callable(refresh_default_scope):
                    refresh_default_scope()

            if "radio_type" in sections:
                logger.info("radio_type change detected; service restart required")
                live_update_ok = False

            if "radios" in sections:
                logger.info("Non-default radio change detected; service restart required")
                live_update_ok = False

            if "kiss" in sections and self._kiss_transport_restart_required():
                live_update_ok = False
            elif set(sections) & {"kiss", "modem_tcp", "modem_usb", "repeater"}:
                # "repeater" carries the legacy agc_reset_interval key.
                live_update_ok = self._apply_live_kiss_hardware_config() and live_update_ok

            if "radio" in sections:
                live_update_ok = self._apply_live_radio_config() and live_update_ok
            elif "duty_cycle" in sections:
                self._refresh_airtime_radio_params()

            if "http" in sections:
                live_update_ok = self._apply_live_http_config() and live_update_ok

            if "logging" in sections:
                live_update_ok = self._apply_live_logging_config() and live_update_ok

            return live_update_ok

        except Exception as e:
            logger.error(f"Failed to live update daemon config: {e}", exc_info=True)
            return False

    def refresh_repeater_security(self) -> Optional[bool]:
        """Push ``repeater.security`` to the live repeater ACL.

        True once logins check the saved passwords, False when the ACL did not
        take them, None with no running daemon (nothing live to fall behind).
        """
        daemon = self.daemon
        login_helper = getattr(daemon, "login_helper", None) if daemon else None
        refresh = getattr(login_helper, "refresh_repeater_security", None)
        if not callable(refresh):
            return None
        try:
            # The manager's config holds the value just saved; the daemon's
            # copy is synced by the live update that follows.
            with _CONFIG_WRITE_LOCK:
                return refresh(self.config) is not False
        except Exception as e:
            logger.error(f"Failed to refresh repeater security: {e}")
            return False

    def refresh_room_security(self, name: str) -> Optional[bool]:
        """Push the named room's saved passwords to its live ACL."""
        daemon = self.daemon
        login_helper = getattr(daemon, "login_helper", None) if daemon else None
        refresh = getattr(login_helper, "refresh_room_security", None)
        if not callable(refresh):
            return None
        try:
            with _CONFIG_WRITE_LOCK:
                rooms = self.config.get("identities", {}).get("room_servers") or []
                for room in rooms:
                    if room.get("name") == name:
                        return refresh(name, room.get("settings") or {}) is not False
                return False
        except Exception as e:
            logger.error(f"Failed to refresh security for room '{name}': {e}")
            return False

    def update_and_save(
        self,
        updates: Dict[str, Any],
        live_update: bool = True,
        live_update_sections: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Apply updates to config, save to file, and optionally live update daemon.

        This is the main method that should be used by both mesh_cli and api_endpoints.

        Args:
            updates: Dictionary of config updates in nested format.
                    Example: {"repeater": {"node_name": "NewName"}, "delays": {"tx_delay_factor": 1.5}}
            live_update: Whether to apply changes to running daemon immediately
            live_update_sections: Specific sections to live update. If None, auto-detects from updates.

        Returns:
            Dict with keys:
                - success: bool - Whether operation succeeded
                - saved: bool - Whether config was saved to file
                - live_updated: bool - Whether daemon was live updated
                - error: str (optional) - Error message if failed
        """
        result: Dict[str, Any] = {"success": False, "saved": False, "live_updated": False}

        with _CONFIG_WRITE_LOCK:
            try:
                # Stage privately so a failed write cannot leak into running state.
                updates = copy.deepcopy(updates)
                pending = pending_radio_configuration(self.config_path)
                if pending is not None and not updates and live_update_sections:
                    # Legacy owner handlers mutate their declared live sections
                    # before calling this method. Carry those edits into the
                    # disk-based candidate, never the pending radio definition.
                    updates = {
                        key: copy.deepcopy(self.config[key])
                        for key in live_update_sections
                        if key in self.config
                    }
                if pending is not None and set(updates).intersection(RADIO_CONFIG_KEYS):
                    result["error"] = "Apply or restore pending radio configuration first"
                    result["error_code"] = "pending_radio_configuration"
                    return result
                candidate = (
                    read_pending_saved_config(self.config_path)
                    if pending is not None
                    else copy.deepcopy(self.config)
                )
                self._apply_updates(candidate, updates)
                if "mcp" in updates:
                    # Optional startup validation must not become a global config
                    # load failure. Explicit MCP edits, however, validate before
                    # the persistence commit or shared-state publication.
                    try:
                        parse_mcp_settings(candidate)
                    except MCPConfigError as exc:
                        result["error"] = str(exc)
                        result["error_code"] = exc.code
                        return result
                result["saved"] = self._persist_config(candidate)

                if not result["saved"]:
                    result["error"] = "Failed to save config to file"
                    return result

                # Preserve shared section references used by daemon helpers.
                self._apply_updates(self.config, updates)
                normalize_modem_config_in_place(self.config)
                self._publish_credential_epoch(candidate)

                # Live update daemon if requested
                if live_update:
                    # Auto-detect sections if not specified
                    if live_update_sections is None:
                        live_update_sections = list(updates.keys())
                    elif "mcp" in updates and "mcp" not in live_update_sections:
                        live_update_sections = [*live_update_sections, "mcp"]

                    result["live_updated"] = self.live_update_daemon(live_update_sections)

                if "mcp" in updates:
                    result["restart_required"] = True
                    result["live_updated"] = False
                result["success"] = result["saved"]
                return result

            except Exception as e:
                logger.error(f"Error in update_and_save: {e}", exc_info=True)
                result["error"] = str(e)
                return result

    def update_nested(self, path: str, value: Any, live_update: bool = True) -> Dict[str, Any]:
        """
        Update a nested config value using dot notation.

        Convenience method for simple updates like "repeater.node_name" = "NewName"

        Args:
            path: Dot-separated path to config value (e.g., "repeater.node_name")
            value: Value to set
            live_update: Whether to apply changes to running daemon

        Returns:
            Result dict from update_and_save
        """
        parts = path.split(".")

        if len(parts) == 1:
            # Top-level key
            updates = {parts[0]: value}
        elif len(parts) == 2:
            # Nested one level (most common case)
            updates = {parts[0]: {parts[1]: value}}
        else:
            # Build nested dict for deeper paths
            updates = {}
            current = updates
            for i, part in enumerate(parts[:-1]):
                if i == 0:
                    current[part] = {}
                    current = current[part]
                else:
                    current[part] = {}
                    current = current[part]
            current[parts[-1]] = value

        # Determine which section to live update
        section = parts[0]

        return self.update_and_save(
            updates=updates,
            live_update=live_update,
            live_update_sections=[section] if live_update else None,
        )

    def get_status(self) -> Dict[str, Any]:
        """
        Get status information about the ConfigManager.

        Returns:
            Dict with config file path, existence, daemon availability
        """
        return {
            "config_path": self.config_path,
            "config_exists": os.path.exists(self.config_path),
            "daemon_available": self.daemon is not None and hasattr(self.daemon, "config"),
            "config_sections": list(self.config.keys()) if self.config else [],
        }
