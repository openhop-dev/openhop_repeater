"""Small explicit domain controls, never CherryPy/REST/command passthroughs."""

from __future__ import annotations

import copy
import math
import unicodedata
from contextlib import contextmanager

from repeater.config import _merge_radio_entry
from repeater.config_manager import _CONFIG_WRITE_LOCK

from .models import RuntimeReadError

WRITE_TOOLS = frozenset(
    {
        "set_repeater_mode",
        "update_repeater_settings",
        "update_radio_settings",
        "set_duty_cycle",
        "send_advert",
        "restart_repeater",
        "apply_radio_changes",
    }
)
SETTINGS_TOOLS = WRITE_TOOLS | {
    "get_repeater_settings",
    "get_radio_configuration",
    "preview_radio_changes",
}
REPEATER_FIELDS = {
    "mode",
    "node_name",
    "owner_info",
    "latitude",
    "longitude",
    "max_flood_hops",
    "send_advert_interval_hours",
    "advert_interval_minutes",
    "direct_advert_interval_hours",
}
RADIO_FIELDS = {"frequency", "bandwidth", "spreading_factor", "coding_rate", "tx_power"}


def validate(name, args):
    if type(args) is not dict:
        raise RuntimeReadError("invalid_arguments")
    if name in ("get_repeater_settings", "get_radio_configuration", "restart_repeater"):
        if args:
            raise RuntimeReadError("invalid_arguments")
    elif name == "preview_radio_changes":
        if set(args) != {"operations"} or type(args["operations"]) is not list:
            raise RuntimeReadError("invalid_arguments")
    elif name == "apply_radio_changes":
        if (
            set(args) != {"operations", "expected_revision"}
            or type(args["operations"]) is not list
            or type(args["expected_revision"]) is not str
            or not 1 <= len(args["expected_revision"]) <= 128
        ):
            raise RuntimeReadError("invalid_arguments")
    elif name == "set_repeater_mode":
        if (
            set(args) != {"mode"}
            or type(args["mode"]) is not str
            or args["mode"] not in ("forward", "monitor", "no_tx")
        ):
            raise RuntimeReadError("invalid_arguments")
    elif name == "update_repeater_settings":
        patch = args.get("settings")
        if (
            set(args) != {"settings"}
            or type(patch) is not dict
            or not patch
            or set(patch) - (REPEATER_FIELDS - {"mode"})
        ):
            raise RuntimeReadError("invalid_arguments")
        for key, value in patch.items():
            if key in ("node_name", "owner_info"):
                text(value, maximum=31 if key == "node_name" else 1024, name=key == "node_name")
            elif key in ("latitude", "longitude"):
                number(value, -90 if key == "latitude" else -180, 90 if key == "latitude" else 180)
            else:
                minimum, maximum = {
                    "max_flood_hops": (0, 64),
                    "send_advert_interval_hours": (3, 168),
                    "advert_interval_minutes": (1, 10080),
                    "direct_advert_interval_hours": (1, 168),
                }[key]
                number(value, 0, maximum, integer=True)
                if value and value < minimum:
                    raise RuntimeReadError("invalid_arguments")
    elif name == "update_radio_settings":
        patch = args.get("settings")
        if (
            set(args) - {"settings", "radio_id"}
            or type(patch) is not dict
            or not patch
            or set(patch) - RADIO_FIELDS
        ):
            raise RuntimeReadError("invalid_arguments")
        if args.get("radio_id") is not None:
            text(args["radio_id"], maximum=128, name=True)
        for key, value in patch.items():
            minimum, maximum = {
                "frequency": (100000000, 1000000000),
                "bandwidth": (7800, 500000),
                "spreading_factor": (5, 12),
                "coding_rate": (5, 8),
                "tx_power": (2, 30),
            }[key]
            number(value, minimum, maximum, integer=True)
            if key == "bandwidth" and value not in (
                7800,
                10400,
                15600,
                20800,
                31250,
                41700,
                62500,
                125000,
                250000,
                500000,
            ):
                raise RuntimeReadError("invalid_arguments")
    elif name == "set_duty_cycle":
        patch = args.get("settings")
        if (
            set(args) != {"settings"}
            or type(patch) is not dict
            or not patch
            or set(patch) - {"enforcement_enabled", "max_airtime_percent"}
        ):
            raise RuntimeReadError("invalid_arguments")
        if "enforcement_enabled" in patch and type(patch["enforcement_enabled"]) is not bool:
            raise RuntimeReadError("invalid_arguments")
        if "max_airtime_percent" in patch:
            number(patch["max_airtime_percent"], 0.1, 100)
    elif name == "send_advert":
        if (
            set(args) != {"mode"}
            or type(args["mode"]) is not str
            or args["mode"] not in ("direct", "flood")
        ):
            raise RuntimeReadError("invalid_arguments")
    return args


def outcome(status, error_code=None):
    return {
        "status": status,
        "saved": None,
        "applied": None,
        "restart_required": False,
        "scheduled": None if status == "unknown" else False,
        "error_code": error_code,
    }


async def transmit(daemon, args):
    if daemon.config.get("repeater", {}).get("mode", "forward") == "no_tx":
        return outcome("failed", "no_tx")
    callback = getattr(daemon, "send_advert", None)
    if not callable(callback):
        raise RuntimeReadError("unavailable")
    try:
        accepted = await callback(advert_kind=args["mode"])
    except Exception:
        return outcome("unknown", "outcome_unknown")
    if accepted is True:
        return outcome("accepted")
    return (
        outcome("failed", "send_failed")
        if accepted is False
        else outcome("unknown", "outcome_unknown")
    )


def number(value, minimum, maximum, *, integer=False):
    if (
        type(value) not in ((int,) if integer else (int, float))
        or not minimum <= value <= maximum
        or not math.isfinite(value)
    ):
        raise RuntimeReadError("invalid_arguments")


def text(value, *, maximum, name=False):
    if type(value) is not str or len(value) > maximum:
        raise RuntimeReadError("invalid_arguments")
    try:
        valid_size = len(value.encode("utf-8")) <= maximum
    except UnicodeError:
        valid_size = False
    if (
        not valid_size
        or name
        and not value.strip()
        or any(
            unicodedata.category(char).startswith("C") and (name or char != "\n") for char in value
        )
    ):
        raise RuntimeReadError("invalid_arguments")


@contextmanager
def config_lock(check):
    """Wait cooperatively on the same bounded lane as monitoring operations."""
    while not _CONFIG_WRITE_LOCK.acquire(timeout=0.02):
        check()
    try:
        check()
        yield
    finally:
        _CONFIG_WRITE_LOCK.release()


def _public(section, fields):
    if not isinstance(section, dict):
        return {}
    return {
        key: value
        for key, value in section.items()
        if key in fields
        and (
            type(value) in (bool, int)
            or type(value) is float
            and math.isfinite(value)
            or type(value) is str
            and len(value) <= 1024
        )
    }


def radio_targets(daemon):
    """Resolve the current Fabric/default against the real factory's config IDs.

    Never use a pending default change to retarget a control, or a dictionary
    lookup's default value to turn an unknown ID into the default radio.
    """
    config = daemon.config
    radio = getattr(daemon, "radio", None)
    root = getattr(radio, "_radio", radio)
    fabric = getattr(root, "fabric", None)
    running = getattr(fabric, "radios", None)
    fabric_config = config.get("fabric") or {}
    requested_default = fabric_config.get("default_radio") or fabric_config.get("default_radio_id")
    entries = config.get("radios")
    if isinstance(entries, list) and entries:
        boards = []
        for entry in entries:
            if not isinstance(entry, dict):
                raise RuntimeReadError("unavailable")
            if (
                entry.get("id")
                and entry.get("radio_id")
                and str(entry["id"]) != str(entry["radio_id"])
            ):
                raise RuntimeReadError("invalid_arguments")
            try:
                boards.append(_merge_radio_entry(config, entry))
            except (ValueError, TypeError):
                raise RuntimeReadError("unavailable") from None
        ids = [board["_radio_id"] for board in boards]
        if len(set(ids)) != len(ids):
            raise RuntimeReadError("invalid_arguments")
        default = str(requested_default) if requested_default else ids[0]
    else:
        default = (
            str(requested_default or "radio0") if fabric_config.get("use_fabric") else "radio0"
        )
        ids, boards = [default], [config]
    for identifier in ids:
        text(identifier, maximum=128, name=True)
    if running is not None:
        if (
            not isinstance(running, dict)
            or set(running) != set(ids)
            or getattr(fabric, "default_radio_id", None) != default
        ):
            raise RuntimeReadError("unavailable")
    elif len(ids) != 1 or entries or fabric_config.get("use_fabric"):
        raise RuntimeReadError("unavailable")
    return ids, default, boards


def settings_snapshot(daemon):
    config = daemon.config
    ids, default, boards = radio_targets(daemon)
    return {
        "repeater": _public(config.get("repeater"), REPEATER_FIELDS),
        "duty_cycle": _public(
            config.get("duty_cycle"), {"enforcement_enabled", "max_airtime_per_minute"}
        ),
        "default_radio_id": default,
        "radios": [
            {"id": identifier, "settings": _public(board.get("radio"), RADIO_FIELDS)}
            for identifier, board in zip(ids, boards)
        ],
    }


def save(daemon, updates, *, live_sections=None, live_update=True):
    manager = getattr(daemon, "config_manager", None)
    if manager is None:
        raise RuntimeReadError("unavailable")
    result = manager.update_and_save(
        updates, live_update=live_update, live_update_sections=live_sections
    )
    saved = result.get("saved") is True
    applied = saved and result.get("live_updated") is True
    return {
        "status": "applied" if applied else "saved" if saved else "failed",
        "saved": saved,
        "applied": True if applied else None if saved and live_update else False,
        "restart_required": saved and not applied,
        "scheduled": False,
        "error_code": None if saved else "save_failed",
    }


def execute(daemon, name, args):
    if name == "restart_repeater":
        from repeater.service_utils import restart_service, get_container_restart_message

        try:
            ok, message = restart_service()
        except Exception:
            ok, message = None, "unconfirmed"
        uncertain = not isinstance(message, str) or any(
            word in message.lower() for word in ("unconfirmed", "likely", "timeout")
        )
        confirmed_schedule = ok is True and message in {
            "Service restart initiated (scheduled in 2 seconds)",
            "Service restart initiated",
            "Service restart initiated (legacy fallback)",
            get_container_restart_message(),
        }
        if confirmed_schedule:
            result = outcome("scheduled")
            result["scheduled"] = True
        elif ok is False and not uncertain:
            result = outcome("failed", "schedule_failed")
        else:
            result = outcome("unknown", "outcome_unknown")
            result["scheduled"] = None
        return result
    if name == "get_repeater_settings":
        return settings_snapshot(daemon)
    if name == "set_duty_cycle":
        patch = dict(args["settings"])
        if "max_airtime_percent" in patch:
            patch["max_airtime_per_minute"] = int(patch.pop("max_airtime_percent") * 600)
        return save(daemon, {"duty_cycle": patch})
    if name == "update_radio_settings":
        config = daemon.config
        ids, default, boards = radio_targets(daemon)
        target = default if args.get("radio_id") is None else args["radio_id"]
        if target not in ids:
            raise RuntimeReadError("invalid_arguments")
        patch = args["settings"]
        entries = config.get("radios")
        updates = {}
        if isinstance(entries, list) and entries:
            staged = copy.deepcopy(entries)
            for index, entry in enumerate(staged):
                # Freeze inherited RF settings before updating top-level defaults
                # so a change to one radio cannot silently reconfigure another.
                if target == default or ids[index] == target:
                    entry["radio"] = copy.deepcopy(boards[index].get("radio") or {})
                if ids[index] == target:
                    entry["radio"].update(patch)
            updates["radios"] = staged
        if target == default:
            updates["radio"] = patch
        # Existing ConfigManager live retuning does not confirm every power/
        # Fabric hardware path. RF writes are deliberately restart-only rather
        # than reporting a saved/queued retune as confirmed application.
        return save(daemon, updates, live_update=False)
    if name == "update_repeater_settings":
        return save(daemon, {"repeater": args["settings"]})
    return save(daemon, {"repeater": {"mode": args["mode"]}})
