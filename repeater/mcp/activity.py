"""Private, credential-independent MCP activity (never raw arguments/results)."""

from __future__ import annotations

import json
import math
from pathlib import Path
import re
import time
import unicodedata

from . import controls
from .store import CredentialStore, StoreError
from .workers import WorkerError

RADIO_FIELDS = controls.RADIO_FIELDS | {"preamble_length", "sync_word"}
FABRIC_FIELDS = {"tx_mode", "repeat_on_ingress", "origin_tx"}
READ_TOOLS = frozenset(
    {
        "get_repeater_status",
        "get_repeater_settings",
        "get_radio_configuration",
        "preview_radio_changes",
        "get_radio_diagnostics",
        "get_radio_capabilities",
        "get_sensor_readings",
        "get_neighbor_links",
        "query_packets",
        "get_traffic_summary",
    }
)
PROTOCOL_OPERATIONS = {
    "server/discover": "mcp.discover",
    "initialize": "mcp.initialize",
    "ping": "mcp.ping",
    "tools/list": "mcp.tools_list",
    "resources/list": "mcp.resources_list",
    "resources/templates/list": "mcp.resource_templates_list",
    "resources/read": "mcp.resources_read",
    "resources/subscribe": "mcp.resources_subscribe",
    "resources/unsubscribe": "mcp.resources_unsubscribe",
    "prompts/list": "mcp.prompts_list",
    "prompts/get": "mcp.prompts_get",
    "completion/complete": "mcp.complete",
    "logging/setLevel": "mcp.logging_level",
    "notifications/initialized": "mcp.initialized",
    "notifications/cancelled": "mcp.cancelled",
    "notifications/progress": "mcp.progress",
    "notifications/roots/list_changed": "mcp.roots_changed",
}
HTTP_OPERATIONS = frozenset(
    "http." + name
    for name in (
        "get",
        "post",
        "head",
        "options",
        "delete",
        "put",
        "patch",
        "trace",
        "connect",
        "other",
    )
)
OPERATION_KINDS = {
    **dict.fromkeys(READ_TOOLS, "read"),
    **dict.fromkeys(controls.WRITE_TOOLS, "control"),
    **dict.fromkeys(PROTOCOL_OPERATIONS.values(), "protocol"),
    **dict.fromkeys(
        {"mcp.unknown_tool", "mcp.unknown_method", "mcp.invalid_request", "mcp.response"},
        "protocol",
    ),
    **dict.fromkeys(HTTP_OPERATIONS, "transport"),
}
UNVERIFIED_ACTOR = {"grant_id": "unverified-client", "grant_name": "Unverified client"}
PATCH_FIELDS = {
    "update_repeater_settings": controls.REPEATER_FIELDS - {"mode"},
    "update_radio_settings": RADIO_FIELDS,
    "set_duty_cycle": {"enforcement_enabled", "max_airtime_percent"},
}
ACTIONS = {"add", "remove", "rename", "update", "set_default", "configure_fabric", "restore_loaded"}
SUMMARY_VALUES = frozenset(
    {"mode:" + mode for mode in ("forward", "monitor", "no_tx", "direct", "flood")}
    | {"action:" + action for action in ACTIONS | {"restart"}}
    | {"field:" + field for fields in PATCH_FIELDS.values() for field in fields}
    | {"field:" + field for field in FABRIC_FIELDS}
)
STATUSES = frozenset(
    {"completed", "applied", "saved", "accepted", "scheduled", "rejected", "failed", "unknown"}
)
ERROR_CODES = WorkerError._CODES | {
    "save_failed",
    "save_unconfirmed",
    "send_failed",
    "schedule_failed",
    "no_tx",
    "outcome_unknown",
    "invalid_request",
    "invalid_token",
    "invalid_host",
    "invalid_origin",
    "lan_peer_required",
    "not_found",
    "method_not_allowed",
    "request_too_large",
    "request_timeout",
    "request_interrupted",
    "rpc_error",
    "temporarily_unavailable",
}
MAX_ID = 9223372036854775807


def safe_target(value):
    return (
        type(value) is str
        and 1 <= len(value) <= 128
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value) is not None
    )


def projection(daemon, tool, arguments):
    """Finite edited-field/action labels, never values, endpoints or owner text.

    RF/hardware arguments are edits, not confirmed hardware capability evidence.
    """
    args = arguments if type(arguments) is dict else {}
    targets, summary = [], []

    if tool in READ_TOOLS:
        # Read filters and returned data can contain private text and endpoints.
        # Only the fixed operation/category is retained, never their values.
        category = (
            "radios"
            if tool
            in {
                "get_radio_configuration",
                "preview_radio_changes",
                "get_radio_diagnostics",
                "get_radio_capabilities",
            }
            else "sensors"
            if tool == "get_sensor_readings"
            else "neighbors"
            if tool == "get_neighbor_links"
            else "packet_history"
            if tool == "query_packets"
            else "traffic"
            if tool == "get_traffic_summary"
            else "repeater"
        )
        return [category], []

    def target(value):
        if safe_target(value) and value not in targets and len(targets) < 32:
            targets.append(value)

    if tool == "apply_radio_changes":
        operations = args.get("operations")
        for op in operations[:16] if type(operations) is list else []:
            if (
                type(op) is not dict
                or type(op.get("action")) is not str
                or op["action"] not in ACTIONS
            ):
                continue
            summary.append("action:" + op["action"])
            target(op.get("id"))
            if op["action"] == "rename":
                target(op.get("new_id"))
            patch = op.get("radio")
            if type(patch) is dict:
                summary.extend("field:" + field for field in sorted(RADIO_FIELDS & patch.keys()))
            patch = op.get("settings")
            if op["action"] == "configure_fabric" and type(patch) is dict:
                summary.extend("field:" + field for field in sorted(FABRIC_FIELDS & patch.keys()))
        if not targets:
            target("radios")
    elif tool == "update_radio_settings":
        identifier = args.get("radio_id")
        if identifier is None:
            try:
                _, identifier, _ = controls.radio_targets(daemon)
            except Exception:
                identifier = None
        target(identifier)
    else:
        target(
            "service"
            if tool == "restart_repeater"
            else "duty_cycle"
            if tool == "set_duty_cycle"
            else "repeater"
        )
    if tool in PATCH_FIELDS and type(args.get("settings")) is dict:
        summary.extend(
            "field:" + field for field in sorted(PATCH_FIELDS[tool] & args["settings"].keys())
        )
    elif tool in ("set_repeater_mode", "send_advert"):
        allowed = (
            ("forward", "monitor", "no_tx") if tool == "set_repeater_mode" else ("direct", "flood")
        )
        if type(args.get("mode")) is str and args["mode"] in allowed:
            summary.append("mode:" + args["mode"])
    elif tool == "restart_repeater":
        summary.append("action:restart")
    return targets, list(dict.fromkeys(summary))[:32]


def _record_fields(actor, tool, targets, summary):
    if (
        type(actor) is not dict
        or not safe_target(actor.get("grant_id"))
        or type(actor.get("grant_name")) is not str
        or not 1 <= len(actor["grant_name"]) <= 128
        or any(unicodedata.category(char).startswith("C") for char in actor["grant_name"])
        or (
            actor["grant_id"] == UNVERIFIED_ACTOR["grant_id"]
            and actor["grant_name"] != UNVERIFIED_ACTOR["grant_name"]
        )
        or type(tool) is not str
        or tool not in OPERATION_KINDS
        or type(targets) is not list
        or len(targets) > 32
        or any(not safe_target(target) for target in targets)
        or type(summary) is not list
        or len(summary) > 32
        or any(type(item) is not str or item not in SUMMARY_VALUES for item in summary)
    ):
        raise StoreError("invalid_request")


def _result_fields(result):
    if (
        type(result) is not dict
        or type(result.get("status")) is not str
        or result["status"] not in STATUSES
        or any(
            field not in result or (result[field] is not None and type(result[field]) is not bool)
            for field in ("saved", "applied", "scheduled")
        )
        or type(result.get("restart_required")) is not bool
        or "error_code" not in result
        or (
            result["error_code"] is not None
            and (type(result["error_code"]) is not str or result["error_code"] not in ERROR_CODES)
        )
    ):
        raise StoreError("invalid_request")


def _bounds(limit, before_id):
    if (
        type(limit) is not int
        or not 1 <= limit <= 50
        or (before_id is not None and (type(before_id) is not int or not 1 <= before_id <= MAX_ID))
    ):
        raise StoreError("invalid_request")


class ActivityStore(CredentialStore):
    """Separate schema/anchors; no credential synchronization or token migration.

    Use only on a bounded worker. Each writer handle owns a lifetime lock; owner
    inspection uses existing-only, query_only SQLite and never repairs or prunes.
    """

    MAX_RECORDS = 1000
    MAX_AGE_SECONDS = 30 * 86400
    MAX_DB_BYTES = 16 * 1024 * 1024
    DB_NAME = "activity.sqlite3"
    MARKER_NAME = "activity.json"
    KEY_NAME = "activity.key"
    LOCK_NAME = "activity.lock"
    _COEXISTING_FILES = frozenset()
    _SCHEMA = """
        CREATE TABLE meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE activity (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at REAL NOT NULL, updated_at REAL NOT NULL,
            actor_id TEXT NOT NULL, actor_name TEXT NOT NULL, tool TEXT NOT NULL,
            targets TEXT NOT NULL, summary TEXT NOT NULL,
            status TEXT NOT NULL, saved INTEGER, applied INTEGER, scheduled INTEGER,
            restart_required INTEGER NOT NULL, error_code TEXT
        );
    """
    _TABLE_SQL = {
        statement.strip().split()[2]: " ".join(statement.split())
        for statement in _SCHEMA.split(";")
        if statement.strip().startswith("CREATE TABLE ")
    }

    @classmethod
    def _preflight(cls, directory):
        directory = Path(directory).absolute()
        try:
            # Reject linked ancestors as well as the immediate private directory.
            for path in (directory, *directory.parents):
                if path.is_symlink() or (path.exists() and not path.is_dir()):
                    raise StoreError("state_invalid")
            if not directory.exists():
                return
            limits = {
                cls.DB_NAME: cls.MAX_DB_BYTES,
                cls.MARKER_NAME: 2048,
                cls.KEY_NAME: 32,
                cls.LOCK_NAME: 4096,
                **{
                    cls.DB_NAME + suffix: cls.MAX_DB_BYTES
                    for suffix in ("-journal", "-wal", "-shm")
                },
            }
            for index, path in enumerate(directory.iterdir()):
                if index >= len(limits) or path.name not in limits:
                    raise StoreError("state_invalid")
                cls._private(path, repair=False)
                if path.stat().st_size > limits[path.name]:
                    raise StoreError("state_invalid")
        except OSError:
            raise StoreError("state_invalid") from None

    def __init__(self, directory, *, clock=time.time):
        self._preflight(directory)
        super().__init__(directory, lambda: None, clock=clock)

    def _load_state(self, repair=True):
        self._preflight(self.directory)
        super()._load_state(repair=repair)

    def _check_anchors(self):
        self._preflight(self.directory)
        super()._check_anchors()

    def _validate_database(self, db, marker=None, key=None):
        super()._validate_database(db, marker, key)
        if db.execute(
            "SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view') LIMIT 1"
        ).fetchone():
            raise StoreError("state_invalid")

    def _sync_credential(self, db):
        # History survives token revocation, admin credential changes and disable.
        pass

    def _now(self):
        value = self.clock()
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise StoreError("invalid_request")
        return float(value)

    def _cleanup(self, db):
        db.execute("DELETE FROM activity WHERE created_at<?", (self._now() - self.MAX_AGE_SECONDS,))
        db.execute(
            "DELETE FROM activity WHERE id IN (SELECT id FROM activity ORDER BY id DESC LIMIT -1 OFFSET ?)",
            (self.MAX_RECORDS,),
        )

    @classmethod
    def existing_page(cls, directory, *, limit=20, before_id=None):
        _bounds(limit, before_id)
        directory = Path(directory)
        cls._preflight(directory)
        if not directory.exists():
            return {"entries": [], "has_more": False, "next_before_id": None}
        history = cls.open_existing(directory, readonly=True)
        try:
            return history.page(limit=limit, before_id=before_id)
        finally:
            history.close()

    def begin(self, actor, tool, targets, summary):
        _record_fields(actor, tool, targets, summary)
        now = self._now()
        with self._transaction(auth=False) as db:
            cursor = db.execute(
                "INSERT INTO activity (created_at,updated_at,actor_id,actor_name,tool,targets,"
                "summary,status,saved,applied,scheduled,restart_required,error_code) "
                "VALUES (?,?,?,?,?,?,?,'unknown',NULL,NULL,NULL,0,NULL)",
                (
                    now,
                    now,
                    actor["grant_id"],
                    actor["grant_name"],
                    tool,
                    json.dumps(targets),
                    json.dumps(summary),
                ),
            )
            self._cleanup(db)
            return cursor.lastrowid

    def refine(self, identifier, actor, tool, targets, summary):
        """Commit verified metadata on the existing request before any control handoff."""
        _bounds(1, identifier)
        if identifier is None:
            raise StoreError("invalid_request")
        _record_fields(actor, tool, targets, summary)
        with self._transaction(auth=False) as db:
            return (
                db.execute(
                    "UPDATE activity SET actor_id=?,actor_name=?,tool=?,targets=?,summary=? WHERE id=?",
                    (
                        actor["grant_id"],
                        actor["grant_name"],
                        tool,
                        json.dumps(targets),
                        json.dumps(summary),
                        identifier,
                    ),
                ).rowcount
                == 1
            )

    def finish(self, identifier, result):
        _bounds(1, identifier)
        if identifier is None:
            raise StoreError("invalid_request")
        _result_fields(result)
        now = self._now()
        with self._transaction(auth=False) as db:
            return (
                db.execute(
                    "UPDATE activity SET updated_at=MAX(created_at,?),status=?,saved=?,applied=?,scheduled=?,"
                    "restart_required=?,error_code=? WHERE id=?",
                    (
                        now,
                        result["status"],
                        result["saved"],
                        result["applied"],
                        result["scheduled"],
                        result["restart_required"],
                        result["error_code"],
                        identifier,
                    ),
                ).rowcount
                == 1
            )

    def page(self, *, limit=20, before_id=None):
        _bounds(limit, before_id)
        with self._transaction(auth=False) as db:
            rows = db.execute(
                "SELECT * FROM activity WHERE created_at>=? AND (? IS NULL OR id<?) ORDER BY id DESC LIMIT ?",
                (self._now() - self.MAX_AGE_SECONDS, before_id, before_id, limit + 1),
            ).fetchall()
            entries = []
            for row in rows[:limit]:
                entry = dict(row)
                try:
                    if any(
                        type(entry[field]) is not str or len(entry[field]) > 5000
                        for field in ("targets", "summary")
                    ):
                        raise ValueError
                    for field in ("targets", "summary"):
                        entry[field] = json.loads(entry[field])
                    _record_fields(
                        {"grant_id": entry["actor_id"], "grant_name": entry["actor_name"]},
                        entry["tool"],
                        entry["targets"],
                        entry["summary"],
                    )
                    for field in ("saved", "applied", "scheduled", "restart_required"):
                        value = entry[field]
                        if value is not None:
                            if type(value) is not int or value not in (0, 1):
                                raise ValueError
                            entry[field] = bool(value)
                    _result_fields(entry)
                    _bounds(1, entry["id"])
                    for field in ("created_at", "updated_at"):
                        value = entry[field]
                        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                            raise ValueError
                        entry[field] = float(value)
                    if entry["updated_at"] < entry["created_at"]:
                        raise ValueError
                except (ValueError, TypeError, StoreError):
                    raise StoreError("state_invalid") from None
                entry["kind"] = OPERATION_KINDS[entry["tool"]]
                entry["actor_verified"] = entry["actor_id"] != UNVERIFIED_ACTOR["grant_id"]
                entries.append(entry)
        more = len(rows) > limit
        return {
            "entries": entries,
            "has_more": more,
            "next_before_id": entries[-1]["id"] if more else None,
        }
