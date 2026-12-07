"""Process-local protection for radio settings staged without live application.

The live ConfigManager retains the weakly indexed marker. This is neither a
cross-process lock nor persistent state: restart loads the saved configuration.
"""

from __future__ import annotations

import copy
import os
from pathlib import Path
from weakref import WeakValueDictionary

import yaml

from repeater.modem_config import normalize_modem_config

RADIO_CONFIG_KEYS = (
    "radio_type",
    "radio",
    "radios",
    "fabric",
    "sx1262",
    "ch341",
    "kiss",
    "modem_tcp",
    "modem_usb",
    "pymc_tcp",
    "pymc_usb",
)
_PENDING = WeakValueDictionary()


class PendingRadioConfiguration:
    def __init__(self, loaded):
        self.loaded = owned_radio_configuration(loaded)


def owned_radio_configuration(config):
    return {key: copy.deepcopy(config[key]) for key in RADIO_CONFIG_KEYS if key in config}


def pending_radio_configuration(path):
    return _PENDING.get(os.path.realpath(path))


def record_pending_radio_configuration(manager, loaded):
    marker = PendingRadioConfiguration(loaded)
    manager._pending_radio_configuration = marker
    _PENDING[os.path.realpath(manager.config_path)] = marker


def clear_pending_radio_configuration(manager):
    _PENDING.pop(os.path.realpath(manager.config_path), None)
    manager._pending_radio_configuration = None


def read_pending_saved_config(path):
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise ValueError("configuration_unavailable")
        config = yaml.safe_load(raw)
        if type(config) is not dict:
            raise ValueError("configuration_unavailable")
        return config
    except (OSError, yaml.YAMLError):
        raise ValueError("configuration_unavailable") from None


def _normalised_owned(config):
    return owned_radio_configuration(normalize_modem_config(config, warn=False))


def _overlay_radio_sections(config, saved):
    candidate = copy.deepcopy(config)
    for key in RADIO_CONFIG_KEYS:
        candidate.pop(key, None)
        if key in saved:
            candidate[key] = copy.deepcopy(saved[key])
    return candidate


def overlay_pending_radio_configuration(config, path):
    """Return a snapshot of config with pending saved radio sections overlaid, if any."""
    if pending_radio_configuration(path) is None:
        return copy.deepcopy(config)
    saved = read_pending_saved_config(path)
    return _overlay_radio_sections(config, saved)


def protect_pending_radio_configuration(config, path):
    marker = pending_radio_configuration(path)
    if marker is None:
        return config
    saved = read_pending_saved_config(path)
    current = _normalised_owned(config)
    if current not in (_normalised_owned(marker.loaded), _normalised_owned(saved)):
        raise ValueError("pending_radio_configuration")
    # Preserve exact saved aliases, credentials and values, not a normalised copy.
    return _overlay_radio_sections(config, saved)
