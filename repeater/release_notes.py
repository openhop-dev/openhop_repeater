"""Read the single, offline release-notes resource shipped with this package."""

from __future__ import annotations

import json
import logging
import re
from importlib import metadata, resources
from typing import Any

logger = logging.getLogger(__name__)
_STABLE_VERSION = re.compile(r"v?([0-9]+\.[0-9]+\.[0-9]+)")


def installed_version() -> str:
    """Keep raw suffixes: a local/dev install must not announce stable notes."""
    try:
        return metadata.version("openhop_repeater")
    except metadata.PackageNotFoundError:
        from repeater import __version__

        return __version__


def _strings(value: Any, names: tuple[str, ...]) -> bool:
    return isinstance(value, dict) and all(isinstance(value.get(key), str) for key in names)


def _content_valid(value: Any) -> bool:
    if not _strings(value, ("summary", "thanks")):
        return False
    highlights, fixes, changes = (value.get(key) for key in ("highlights", "fixes", "changes"))
    return (
        isinstance(highlights, list)
        and all(_strings(item, ("id", "title", "description")) for item in highlights)
        and isinstance(fixes, list)
        and all(isinstance(item, str) for item in fixes)
        and isinstance(changes, list)
        and all(
            _strings(item, ("text",)) and ("url" not in item or isinstance(item["url"], str))
            for item in changes
        )
    )


def load_release_notes() -> dict[str, Any] | None:
    """Return validated structured text, or None for an unavailable/broken resource."""
    try:
        notes = json.loads(
            resources.files("repeater").joinpath("release_notes.json").read_text("utf-8")
        )
    except (OSError, UnicodeError, ValueError) as exc:
        logger.debug("Bundled release notes unavailable: %s", exc)
        return None
    if not _strings(notes, ("id", "version", "core_version", "changelog_url")):
        return None
    if type(notes.get("schema_version")) is not int or notes["schema_version"] != 1:
        return None
    if not notes["id"].strip() or not notes["version"].strip():
        return None
    content, contributors = notes.get("content"), notes.get("contributors")
    if not isinstance(content, dict) or not all(
        _content_valid(content.get(lang)) for lang in ("en", "de")
    ):
        return None
    if not isinstance(contributors, list) or not all(
        _strings(item, ("login", "url")) for item in contributors
    ):
        return None
    return notes


def release_notes_response() -> dict[str, Any]:
    """Match only exact stable versions, normalizing an optional leading v."""
    installed = installed_version()
    notes = load_release_notes()
    actual = _STABLE_VERSION.fullmatch(installed)
    bundled = _STABLE_VERSION.fullmatch(notes["version"]) if notes else None
    return {
        "installed": installed,
        "applicable": bool(actual and bundled and actual.group(1) == bundled.group(1)),
        "release": notes,
    }
