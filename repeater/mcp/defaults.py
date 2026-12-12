"""Add only missing MCP defaults on first boot after a package-only upgrade.

This module is SDK-free. Keep disk reads and atomic persistence under the existing
ConfigManager lock; never save the loader's augmented/stale shared dictionary.
"""

import copy
import logging
from dataclasses import asdict

import yaml

from repeater.config_manager import ConfigManager, _CONFIG_WRITE_LOCK
from repeater.mcp.config import MCPSettings

logger = logging.getLogger(__name__)


def mcp_defaults() -> dict:
    """Fresh operator-only YAML values from the SDK-free settings schema."""
    defaults = asdict(MCPSettings())
    defaults.pop("origin")  # Internal, derived by the running listener.
    return {
        name: list(value) if isinstance(value, tuple) else value for name, value in defaults.items()
    }


def _add_missing(target: dict, defaults: dict) -> bool:
    changed = False
    for name, value in defaults.items():
        if name not in target:
            target[name] = copy.deepcopy(value)
            changed = True
        elif isinstance(value, dict) and isinstance(target[name], dict):
            # Detach each edited mapping: YAML aliases can also refer to nested
            # MCP values from unknown fields that must remain untouched.
            section = copy.deepcopy(target[name])
            if _add_missing(section, value):
                target[name] = section
                changed = True
    return changed


def sync_missing_mcp_defaults(config_path: str, config: dict) -> bool:
    """Persist safe defaults without enabling MCP or rewriting unchanged files.

    Returns whether a change was saved. Failure leaves disk/shared state alone;
    optional-default provisioning must not prevent the ordinary daemon starting.
    The shared lock serializes in-process writers, not unsynchronized editors in
    another process. As with ConfigManager, YAML comments are not round-tripped.
    """
    with _CONFIG_WRITE_LOCK:
        try:
            with open(config_path, encoding="utf-8") as source:
                saved = yaml.safe_load(source)
        except (OSError, UnicodeError, yaml.YAMLError):
            # YAML exception text can contain private configuration values.
            logger.warning("Could not read configuration for MCP defaults; file left unchanged")
            return False
        if not isinstance(saved, dict):
            return False
        candidate = copy.deepcopy(saved)
        if not _add_missing(candidate, {"mcp": mcp_defaults()}):
            return False
        manager = ConfigManager(config_path, config)
        # Avoid unrelated modem/default migrations during this MCP-only change.
        if not manager._persist_config(candidate, normalize_modem=False):
            logger.warning("Could not persist MCP defaults; configuration left unchanged")
            return False
        config["mcp"] = copy.deepcopy(candidate["mcp"])
        logger.info("Added missing MCP configuration defaults (explicit enablement unchanged)")
        return True
