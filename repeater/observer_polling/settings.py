"""Operator settings. No passwords, tokens or private identities are configuration fields."""

import hashlib
import json
import re
from urllib.parse import urlsplit

DEFAULTS: dict = dict(
    enabled=False,
    url="",
    broker="",
    radio="",
    requests=False,
    interval_minutes=60,
    status_hours=6,
    limit=8,
    gps=False,
    targets=[],
)


def target_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("Use a full 64-character hexadecimal repeater public key.")
    return value.lower()


def coordinator(url):
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if (
            len(url) <= 95
            and re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]+)?(?:/[a-zA-Z0-9._~-]*)*", url)
            and 0 < len(host) <= 89
            and parts.port != 0
            and all(x not in {"..", "."} for x in parts.path.split("/"))
        ):
            return url.rstrip("/")
    except ValueError:
        pass
    raise ValueError("Use an HTTPS analyzer URL without credentials, query or fragment.")


def parse(raw):
    if not isinstance(raw, dict) or raw.keys() - DEFAULTS.keys():
        raise ValueError("Unexpected observer polling settings.")
    values: dict = {**DEFAULTS, **raw}
    for name, value in values.items():
        if type(value) is not type(DEFAULTS[name]):
            raise ValueError(f"Invalid {name} type.")
    for label in (values["broker"], values["radio"]):
        if len(label) > 128 or not label.isprintable() or label.strip() != label:
            raise ValueError("Invalid MQTT broker or radio name.")
    values["url"] = coordinator(values["url"])
    if not values["url"] and values["requests"]:
        raise ValueError("Community requests need an HTTPS analyzer.")
    if values["enabled"] and not (values["url"] or values["broker"]):
        raise ValueError("Select a broker for local polling.")
    if not 30 <= values["interval_minutes"] <= 1440 or values["status_hours"] not in (
        1,
        3,
        6,
        12,
        24,
    ):
        raise ValueError("Invalid polling interval or status period.")
    if not 1 <= values["limit"] <= 8 or len(values["targets"]) > values["limit"]:
        raise ValueError("Keep configured targets within the 1–8 target limit.")
    values["targets"] = [target_id(v) for v in values["targets"]]
    if len(set(values["targets"])) != len(values["targets"]):
        raise ValueError("Duplicate polling target.")
    return values


def revision(settings):
    return hashlib.sha256(json.dumps(settings, sort_keys=True).encode()).hexdigest()


class Conflict(Exception):
    """The owner needs to refresh rather than overwriting a newer change."""


class Unconfirmed(OSError):
    """The replacement committed, but its current contents could not be confirmed."""


def block(config):
    """Polling is an optional MQTT feature, independent of neighbour publishing."""
    mqtt = config.get("mqtt_brokers") or {}
    if not isinstance(mqtt, dict):
        raise ValueError("Invalid MQTT settings.")
    return mqtt.get("polling", {})


def _merge(config, updates):
    # Replace the mapping, rather than mutating an aliased YAML subtree.
    config["mqtt_brokers"] = {**(config.get("mqtt_brokers") or {}), **updates}


def recover(manager):
    """Reconcile only the stopped poller's desired settings, never start it on GET."""
    from repeater.config_manager import _CONFIG_WRITE_LOCK
    from repeater.radio_pending import read_pending_saved_config

    with _CONFIG_WRITE_LOCK:
        try:
            saved = parse(block(read_pending_saved_config(manager.config_path)))
        except (ValueError, OSError) as exc:
            raise Unconfirmed from exc
        _merge(manager.config, {"polling": parse(saved)})
        return saved


def persist(manager, expected, settings, mqtt_updates=None):
    """Commit the MQTT form once, including polling, under ConfigManager's writer lock."""
    from repeater.config_manager import _CONFIG_WRITE_LOCK
    from repeater.radio_pending import read_pending_saved_config

    with _CONFIG_WRITE_LOCK:
        disk = read_pending_saved_config(manager.config_path)
        for source in (disk, manager.config):
            if revision(parse(block(source))) != expected:
                raise Conflict
        updates = {**(mqtt_updates or {}), "polling": parse(settings)}
        _merge(disk, updates)
        if mqtt_updates:
            disk.update(mqtt=None, letsmesh=None)
        if not manager._persist_config(disk, normalize_modem=False):
            raise OSError("MQTT settings were not saved")
        # os.replace committed. An unrelated save must not reinstate the old
        # enabled section while the service is awaiting confirmation.
        _merge(manager.config, updates)
        if mqtt_updates:
            manager.config.update(mqtt=None, letsmesh=None)
        try:
            saved = read_pending_saved_config(manager.config_path)
            current = parse(block(saved))
        except (ValueError, OSError, RecursionError) as exc:
            raise Unconfirmed from exc
        if saved.get("mqtt_brokers") != disk["mqtt_brokers"] or revision(current) != revision(
            settings
        ):
            _merge(manager.config, {"polling": current})
            raise Unconfirmed
