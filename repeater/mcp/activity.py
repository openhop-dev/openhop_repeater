"""Private, credential-independent MCP activity (never raw arguments/results)."""

from __future__ import annotations

from contextlib import contextmanager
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
# MCPTokenStore.PREFIX and the shorter family prefix, compared case-insensitively.
CREDENTIAL_PREFIXES = ("ohm_", "ohmcp_")


def safe_target(value):
    return (
        type(value) is str
        and 1 <= len(value) <= 128
        and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", value) is not None
    )


def credential_shaped(value):
    """An agent bearer (or its ``ohm`` family) put where an identifier belongs."""
    return isinstance(value, str) and value.lower().startswith(CREDENTIAL_PREFIXES)


def projection(daemon, tool, arguments, validated=True):
    """Finite edited-field/action labels, never values, endpoints or owner text.

    RF/hardware arguments are edits, not confirmed hardware capability evidence.
    ``validated`` is False for a call already known to be rejected: none of its
    caller-chosen identifiers is copied, only the fixed labels.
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
        if (
            safe_target(value)
            and not credential_shaped(value)
            and value not in targets
            and len(targets) < 32
        ):
            targets.append(value)

    def named(value):
        # A caller-chosen radio ID, as opposed to a fixed or configured label.
        if validated:
            target(value)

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
            named(op.get("id"))
            if op["action"] == "rename":
                named(op.get("new_id"))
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
            named(identifier)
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


def _replacement_targets(targets):
    if targets is not None and (
        type(targets) is not list
        or len(targets) > 32
        or any(not safe_target(target) for target in targets)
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
            # The private leaves (mcp and mcp/activity) are never links. A link
            # above them is the operator's storage root, as for the token store,
            # and it only has to lead to directories.
            for path in (directory, directory.parent):
                if path.is_symlink():
                    raise StoreError("state_invalid")
            for path in (directory, *directory.parents):
                if path.exists() and not path.is_dir():
                    raise StoreError("state_invalid")
            if not directory.exists():
                return
            limits = {
                cls.DB_NAME: cls.MAX_DB_BYTES,
                cls.MARKER_NAME: 2048,
                cls.KEY_NAME: 32,
                cls.LOCK_NAME: 4096,
                **dict.fromkeys(cls._sidecars(), cls.MAX_DB_BYTES),
            }
            for index, path in enumerate(directory.iterdir()):
                if index >= len(limits) or path.name not in limits:
                    raise StoreError("state_invalid")
                try:
                    info = cls._private(path, repair=False)
                except FileNotFoundError:
                    if path.name in cls._sidecars():
                        # A writer's SQLite removed it after this listing saw it.
                        continue
                    raise
                if info.st_size > limits[path.name]:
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
    def existing_page(cls, directory, *, limit=20, before_id=None, clock=time.time):
        _bounds(limit, before_id)
        directory = Path(directory)
        cls._preflight(directory)
        if not directory.exists():
            return {"entries": [], "has_more": False, "next_before_id": None}
        history = cls.open_existing(directory, readonly=True, clock=clock)
        try:
            return history.page(limit=limit, before_id=before_id)
        finally:
            history.close()

    @contextmanager
    def _activity_transaction(self):
        """Activity-only atomic rollback; credential rejection semantics stay untouched."""
        with self._locked():
            db = None
            try:
                self._check_anchors()
                if self._readonly:
                    raise StoreError("state_invalid")
                db = self._connect()
                db.execute("BEGIN IMMEDIATE")
                self._validate_database(db)
                yield db
                self._commit_activity(db)
            except Exception as exc:
                if db is not None and db.in_transaction:
                    db.rollback()
                if isinstance(exc, StoreError):
                    raise
                raise StoreError("temporarily_unavailable") from None
            finally:
                if db is not None:
                    db.close()

    def _commit_activity(self, db):
        db.commit()

    def reserve_ids(self, count=1024):
        """Publish only a confirmed range; ambiguous reservations are burned locally."""
        if type(count) is not int or not 1 <= count <= 1024:
            raise StoreError("invalid_request")
        with self._activity_transaction() as db:
            row = db.execute("SELECT value FROM meta WHERE name='activity_highwater'").fetchone()
            try:
                high = int(row[0]) if row else 0
                if high < 0 or high > MAX_ID or (row and str(high) != row[0]):
                    raise ValueError
            except (TypeError, ValueError):
                raise StoreError("state_invalid") from None
            sequence = db.execute(
                "SELECT seq FROM sqlite_sequence WHERE name='activity'"
            ).fetchone()
            high = max(
                high,
                sequence[0] if sequence else 0,
                db.execute("SELECT COALESCE(MAX(id),0) FROM activity").fetchone()[0],
                getattr(self, "_reservation_floor", 0),
            )
            if high > MAX_ID - count:
                raise StoreError("state_invalid")
            self._reservation_floor = high + count
            db.execute(
                "INSERT INTO meta(name,value) VALUES ('activity_highwater',?) "
                "ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                (str(high + count),),
            )
        return high + 1, high + count

    _COLUMNS = (
        "id",
        "created_at",
        "updated_at",
        "actor_id",
        "actor_name",
        "tool",
        "targets",
        "summary",
        "status",
        "saved",
        "applied",
        "scheduled",
        "restart_required",
        "error_code",
    )

    @classmethod
    def snapshot_values(cls, snapshot):
        """Validate a bounded complete snapshot before opening any write transaction."""
        if type(snapshot) is not dict or set(snapshot) != set(cls._COLUMNS):
            raise StoreError("invalid_request")
        _bounds(1, snapshot["id"])
        if snapshot["id"] is None:
            raise StoreError("invalid_request")
        _record_fields(
            {"grant_id": snapshot["actor_id"], "grant_name": snapshot["actor_name"]},
            snapshot["tool"],
            snapshot["targets"],
            snapshot["summary"],
        )
        _result_fields(snapshot)
        for field in ("created_at", "updated_at"):
            value = snapshot[field]
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise StoreError("invalid_request")
        if snapshot["updated_at"] < snapshot["created_at"]:
            raise StoreError("invalid_request")
        values = tuple(
            json.dumps(snapshot[key]) if key in ("targets", "summary") else snapshot[key]
            for key in cls._COLUMNS
        )
        if len(json.dumps(values).encode("utf-8")) > 16384:
            raise StoreError("invalid_request")
        return values

    def apply_batch(self, changes, *, protected_ids=()):
        """CAS full snapshots, reconcile lost acknowledgements, then confirm retention.

        A missing previously-existing row is never resurrected. Callers retain the
        same immutable batch until its ambiguous commit has been reconciled.
        """
        if not isinstance(changes, (list, tuple)) or not 1 <= len(changes) <= 64:
            raise StoreError("invalid_request")
        if len(protected_ids) > 256:
            raise StoreError("invalid_request")
        protected = tuple(protected_ids)
        for identifier in protected:
            _bounds(1, identifier)
        validated = [
            (None if old is None else self.snapshot_values(old), self.snapshot_values(new))
            for old, new in changes
        ]
        if len({new[0] for _, new in validated}) != len(validated):
            raise StoreError("invalid_request")
        for expected, desired in validated:
            if expected is not None and (expected[0] != desired[0] or expected[1] != desired[1]):
                raise StoreError("invalid_request")
        confirmed = set()
        with self._activity_transaction() as db:
            cutoff = self._now() - self.MAX_AGE_SECONDS
            retired = db.execute(
                "SELECT value FROM meta WHERE name='activity_retired_through'"
            ).fetchone()
            try:
                retired_through = int(retired[0]) if retired else 0
                if not 0 <= retired_through <= MAX_ID or (
                    retired and str(retired_through) != retired[0]
                ):
                    raise ValueError
            except (TypeError, ValueError):
                raise StoreError("state_invalid") from None
            for expected, desired in validated:
                if expected is not None and expected[0] != desired[0]:
                    raise StoreError("invalid_request")
                current = db.execute("SELECT * FROM activity WHERE id=?", (desired[0],)).fetchone()
                current = tuple(current) if current else None
                if current == desired:
                    continue
                if current is None:
                    if (
                        expected is not None
                        or desired[0] <= retired_through
                        or (desired[1] < cutoff and desired[0] not in protected)
                    ):
                        continue
                    db.execute("INSERT INTO activity VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", desired)
                elif current == expected:
                    db.execute(
                        "UPDATE activity SET created_at=?, updated_at=?, actor_id=?, actor_name=?, "
                        "tool=?, targets=?, summary=?, status=?, saved=?, applied=?, scheduled=?, "
                        "restart_required=?, error_code=? WHERE id=?",
                        (*desired[1:], desired[0]),
                    )
                else:
                    raise StoreError("state_invalid")
            exclusion = (
                " AND id NOT IN (" + ",".join("?" * len(protected)) + ")" if protected else ""
            )
            # Only bounded generated placeholders enter SQL; IDs/cutoffs stay bound parameters.
            aged = db.execute(
                "SELECT COALESCE(MAX(id),0) FROM activity WHERE created_at<?" + exclusion,  # nosec B608
                (cutoff, *protected),
            ).fetchone()[0]
            retired_through = max(retired_through, aged)
            # Same placeholder-only clause; no identifier or value is interpolated.
            db.execute(
                "DELETE FROM activity WHERE created_at<?" + exclusion,  # nosec B608
                (cutoff, *protected),
            )
            excess = max(
                0, db.execute("SELECT COUNT(*) FROM activity").fetchone()[0] - self.MAX_RECORDS
            )
            if excess:
                # Protected IDs and the limit are parameters, never SQL fragments.
                pruned = db.execute(
                    "SELECT id FROM activity WHERE 1=1" + exclusion + " ORDER BY id LIMIT ?",  # nosec B608
                    (*protected, excess),
                ).fetchall()
                if pruned:
                    retired_through = max(retired_through, max(row[0] for row in pruned))
                # Reuse only the generated placeholder clause; all values remain bound.
                db.execute(
                    "DELETE FROM activity WHERE id IN (SELECT id FROM activity WHERE 1=1"  # nosec B608
                    + exclusion
                    + " ORDER BY id LIMIT ?)",
                    (*protected, excess),
                )
            if retired_through:
                db.execute(
                    "INSERT INTO meta(name,value) VALUES ('activity_retired_through',?) "
                    "ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                    (str(retired_through),),
                )
            for _, desired in validated:
                row = db.execute("SELECT * FROM activity WHERE id=?", (desired[0],)).fetchone()
                if row is not None and tuple(row) == desired:
                    confirmed.add(desired[0])
            retained_ids = frozenset(row[0] for row in db.execute("SELECT id FROM activity"))
        self.retained_ids = retained_ids
        return confirmed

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

    def finish(self, identifier, result, *, targets=None):
        """Record the outcome; ``targets`` also replaces what the attempt named."""
        _bounds(1, identifier)
        if identifier is None:
            raise StoreError("invalid_request")
        _result_fields(result)
        _replacement_targets(targets)
        now = self._now()
        replaced = None if targets is None else json.dumps(targets)
        with self._transaction(auth=False) as db:
            return (
                db.execute(
                    "UPDATE activity SET updated_at=MAX(created_at,?),status=?,saved=?,applied=?,scheduled=?,"
                    "restart_required=?,error_code=?,targets=COALESCE(?,targets) WHERE id=?",
                    (
                        now,
                        result["status"],
                        result["saved"],
                        result["applied"],
                        result["scheduled"],
                        result["restart_required"],
                        result["error_code"],
                        replaced,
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
