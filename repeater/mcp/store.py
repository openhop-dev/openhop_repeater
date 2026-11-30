"""Private, versioned opaque OAuth state. No daemon or web-secret dependency.

Back up oauth.sqlite3, initialized.json and epoch.key together, with writers stopped.
The stable store.lock inode is never replaced, including during explicit reset.
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
import fcntl
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
import time
from typing import Callable
import uuid


class _OpaqueSecret(str):
    """Wire-compatible string which does not disclose a bearer in container repr."""

    def __repr__(self):
        return "<opaque secret redacted>"


class StoreError(Exception):
    """Stable safe reason; underlying exceptions and credentials are never exposed."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


class OAuthStore:
    """Synchronous runtime state; callers own bounded scheduling and lifecycle."""

    DB_NAME = "oauth.sqlite3"
    MARKER_NAME = "initialized.json"
    KEY_NAME = "epoch.key"
    LOCK_NAME = "store.lock"
    VERSION = 1
    # Co-located but independent local-agent authority. Never migrate, reset or
    # write these files from OAuth; only allow first initialization beside them.
    _COEXISTING_FILES = frozenset(
        {
            "agent-tokens.sqlite3",
            "agent-tokens.sqlite3-journal",
            "agent-tokens.sqlite3-wal",
            "agent-tokens.sqlite3-shm",
            "agent-tokens.json",
            "agent-tokens.key",
            "agent-tokens.lock",
        }
    )
    # Retain used refresh hashes to detect replay until the absolute deadline,
    # but bound an aggressively refreshed family's retained history as well.
    MAX_TOKENS_PER_GRANT: int = 8192
    _SCHEMA = """
        CREATE TABLE meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE clients (client_id TEXT PRIMARY KEY, metadata TEXT NOT NULL,
                              created_at REAL NOT NULL, last_used REAL NOT NULL);
        CREATE TABLE pending (tx_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL
                              REFERENCES clients(client_id), params TEXT NOT NULL,
                              cookie_hash TEXT NOT NULL, csrf_hash TEXT NOT NULL,
                              expires_at REAL NOT NULL);
        CREATE TABLE codes (code_hash TEXT PRIMARY KEY, client_id TEXT NOT NULL
                            REFERENCES clients(client_id), params TEXT NOT NULL,
                            expires_at REAL NOT NULL);
        CREATE TABLE grants (grant_id TEXT PRIMARY KEY, client_id TEXT NOT NULL
                             REFERENCES clients(client_id), resource TEXT NOT NULL,
                             scopes TEXT NOT NULL, created_at REAL NOT NULL,
                             expires_at REAL NOT NULL, refresh_enabled INTEGER NOT NULL);
        CREATE TABLE tokens (token_hash TEXT PRIMARY KEY, kind TEXT NOT NULL,
                             grant_id TEXT NOT NULL REFERENCES grants(grant_id) ON DELETE CASCADE,
                             expires_at REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX tokens_grant ON tokens(grant_id);
        CREATE INDEX pending_expiry ON pending(expires_at);
        CREATE INDEX codes_expiry ON codes(expires_at);
        CREATE INDEX grants_expiry ON grants(expires_at);
        CREATE INDEX tokens_expiry ON tokens(kind, expires_at);
    """
    _TABLE_SQL = {
        statement.strip().split()[2]: " ".join(statement.split())
        for statement in _SCHEMA.split(";")
        if statement.strip().startswith("CREATE TABLE ")
    }

    def __init__(
        self,
        directory: Path,
        credential_getter: Callable[[], str | None],
        *,
        max_clients=128,
        max_pending=64,
        max_grants=128,
        access_seconds=900,
        refresh_seconds=2592000,
        code_seconds=120,
        clock=time.time,
    ):
        self.directory = Path(directory).absolute()
        self.credential_getter = credential_getter
        self.max_clients, self.max_pending, self.max_grants = max_clients, max_pending, max_grants
        self.access_seconds, self.refresh_seconds = access_seconds, refresh_seconds
        self.code_seconds, self.clock = code_seconds, clock
        self._mutex = threading.RLock()
        self._work_context = threading.local()
        self._lock_fd = None
        self._closed = False
        self._readonly = False
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._private(self.directory, directory=True)
            lock = self.directory / self.LOCK_NAME
            initialized = any(
                (self.directory / n).exists() or (self.directory / n).is_symlink()
                for n in (self.DB_NAME, self.MARKER_NAME, self.KEY_NAME)
            )
            if initialized and not lock.exists():
                raise StoreError("state_invalid")
            self._lock_fd = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            self._private(lock)
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise StoreError("store_locked") from None
            if not any(
                (self.directory / n).exists()
                for n in (self.DB_NAME, self.MARKER_NAME, self.KEY_NAME)
            ):
                self._initialize()
            self._load_state()
        except StoreError:
            self.close()
            raise
        except (OSError, ValueError, TypeError, sqlite3.Error):
            self.close()
            raise StoreError("state_invalid") from None

    @staticmethod
    def _private(path, directory=False, repair=True):
        info = path.lstat()
        if (
            stat.S_ISLNK(info.st_mode)
            or info.st_uid != os.geteuid()
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            or (not directory and info.st_nlink != 1)
        ):
            raise StoreError("state_invalid")
        mode = 0o700 if directory else 0o600
        if stat.S_IMODE(info.st_mode) != mode:
            if not repair:
                raise StoreError("state_invalid")
            os.chmod(path, mode)

    def _sync_directory(self):
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _write_marker(self, marker):
        path = self.directory / (".initialized." + secrets.token_hex(12))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, "w") as output:
                os.fchmod(output.fileno(), 0o600)
                json.dump(marker, output, sort_keys=True)
                output.flush()
                os.fsync(output.fileno())
            os.replace(path, self.directory / self.MARKER_NAME)
            self._sync_directory()
        finally:
            if path.exists():
                path.unlink()

    def _connect(self, readonly=False):
        uri = (self.directory / self.DB_NAME).as_uri() + ("?mode=ro" if readonly else "?mode=rw")
        budget = getattr(getattr(self, "_work_context", None), "budget", None)
        timeout = min(0.05, max(0.001, budget[1] - time.monotonic())) if budget else 5
        db = sqlite3.connect(uri, uri=True, timeout=timeout, isolation_level=None)
        if budget:
            cancel, deadline = budget
            db.set_progress_handler(
                lambda: int(cancel.is_set() or time.monotonic() >= deadline), 1000
            )
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        if readonly:
            db.execute("PRAGMA query_only=ON")
        else:
            db.execute("PRAGMA synchronous=FULL")
        return db

    def _initialize(self):
        if any(
            path.name not in {self.LOCK_NAME, *self._COEXISTING_FILES}
            for path in self.directory.iterdir()
        ):
            raise StoreError("state_invalid")
        marker = {
            "version": self.VERSION,
            "state": "initializing",
            "instance_id": str(uuid.uuid4()),
            "epoch": secrets.token_hex(32),
        }
        self._write_marker(marker)
        key = secrets.token_bytes(32)
        fd = os.open(
            self.directory / self.KEY_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(key)
            output.flush()
            os.fsync(output.fileno())
        fd = os.open(
            self.directory / self.DB_NAME,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        db = self._connect()
        try:
            db.executescript("BEGIN IMMEDIATE; " + self._SCHEMA)
            values = {
                "instance_id": marker["instance_id"],
                "epoch": marker["epoch"],
                "key_check": hmac.new(
                    key, (marker["instance_id"] + marker["epoch"]).encode(), hashlib.sha256
                ).hexdigest(),
            }
            db.executemany("INSERT INTO meta VALUES (?,?)", values.items())
            db.execute("PRAGMA user_version=1")
            db.commit()
        finally:
            db.close()
        fd = os.open(self.directory / self.DB_NAME, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self._sync_directory()
        marker["state"] = "ready"
        self._write_marker(marker)

    def _load_state(self, repair=True):
        self._private(self.directory, directory=True, repair=repair)
        for name in (self.DB_NAME, self.MARKER_NAME, self.KEY_NAME, self.LOCK_NAME):
            self._private(self.directory / name, repair=repair)
        self._check_sidecars(repair=repair)
        self._check_db_format()
        marker = json.loads((self.directory / self.MARKER_NAME).read_text())
        key = (self.directory / self.KEY_NAME).read_bytes()
        if (
            not isinstance(marker, dict)
            or marker.get("state") != "ready"
            or type(marker.get("version")) is not int
            or marker["version"] != self.VERSION
            or not isinstance(marker.get("instance_id"), str)
            or str(uuid.UUID(marker["instance_id"])) != marker["instance_id"]
            or not isinstance(marker.get("epoch"), str)
            or len(marker["epoch"]) != 64
            or len(key) != 32
        ):
            raise StoreError("state_invalid")
        db = self._connect(readonly=not repair)
        try:
            self._validate_database(db, marker, key)
            if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise StoreError("state_invalid")
            if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                raise StoreError("state_invalid")
        finally:
            db.close()
        self._marker, self._key = marker, key
        self._identities = {
            name: (self.directory / name).stat().st_ino
            for name in (self.DB_NAME, self.MARKER_NAME, self.KEY_NAME, self.LOCK_NAME)
        }

    def _check_db_format(self):
        # A mode=ro SQLite connection may create WAL/SHM files for a WAL database.
        # This store uses rollback journals only; reject WAL before opening SQLite.
        with (self.directory / self.DB_NAME).open("rb") as source:
            header = source.read(100)
        if (
            len(header) != 100
            or header[:16] != b"SQLite format 3\0"
            or header[18:20] != b"\x01\x01"
        ):
            raise StoreError("state_invalid")

    def _check_sidecars(self, repair=False):
        for suffix in ("-journal", "-wal", "-shm"):
            path = self.directory / (self.DB_NAME + suffix)
            if path.exists() or path.is_symlink():
                self._private(path, repair=repair)

    def _validate_database(self, db, marker=None, key=None):
        marker, key = marker or self._marker, key or self._key
        if db.execute("PRAGMA user_version").fetchone()[0] != self.VERSION:
            raise StoreError("state_invalid")
        # Version validation includes types, keys, nullability and cascade rules,
        # not just column names that an incompatible table could retain.
        actual = {
            row[0]: " ".join(row[1].split())
            for row in db.execute(
                "SELECT name,sql FROM sqlite_master WHERE type='table' AND name NOT GLOB 'sqlite_*'"
            )
        }
        if actual != self._TABLE_SQL:
            raise StoreError("state_invalid")
        values = dict(db.execute("SELECT name,value FROM meta"))
        expected = hmac.new(
            key, (marker["instance_id"] + marker["epoch"]).encode(), hashlib.sha256
        ).hexdigest()
        if (
            values.get("instance_id") != marker["instance_id"]
            or values.get("epoch") != marker["epoch"]
            or not hmac.compare_digest(values.get("key_check", ""), expected)
        ):
            raise StoreError("state_invalid")

    def _check_anchors(self):
        if self._closed:
            raise StoreError("store_closed")
        self._private(self.directory, directory=True, repair=False)
        for name, inode in self._identities.items():
            path = self.directory / name
            info = path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_ino != inode
                or info.st_nlink != 1
                or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600
            ):
                raise StoreError("state_invalid")
        self._check_sidecars()
        self._check_db_format()
        if json.loads(
            (self.directory / self.MARKER_NAME).read_text()
        ) != self._marker or not hmac.compare_digest(
            (self.directory / self.KEY_NAME).read_bytes(), self._key
        ):
            raise StoreError("state_invalid")

    def _sync_credential(self, db):
        revision = "unavailable"
        try:
            credential = self.credential_getter() if self.credential_getter is not None else None
            if isinstance(credential, str) and credential.strip():
                revision = hmac.new(
                    self._key, b"admin-credential\0" + credential.encode(), hashlib.sha256
                ).hexdigest()
        except Exception:
            # Getter/encoding failures are an observed unavailable credential,
            # not permission to continue using the previous persisted revision.
            revision = "unavailable"
        valid = revision != "unavailable"
        current = db.execute("SELECT value FROM meta WHERE name='credential_revision'").fetchone()
        if current is None or not hmac.compare_digest(current[0], revision):
            db.execute("DELETE FROM pending")
            db.execute("DELETE FROM codes")
            db.execute("DELETE FROM grants")
            db.execute("INSERT OR REPLACE INTO meta VALUES ('credential_revision',?)", (revision,))
        if not valid:
            raise StoreError("credential_unavailable")

    @contextmanager
    def bounded(self, cancel_event, deadline):
        """Bind a worker's real lifetime to its SQLite and mutex operations."""
        previous = getattr(self._work_context, "budget", None)
        self._work_context.budget = (cancel_event, deadline)
        try:
            yield
        finally:
            self._work_context.budget = previous

    @contextmanager
    def _locked(self):
        budget = getattr(getattr(self, "_work_context", None), "budget", None)
        if budget is None:
            with self._mutex:
                yield
            return
        cancel, deadline = budget
        while True:
            remaining = deadline - time.monotonic()
            if cancel.is_set() or remaining <= 0:
                raise StoreError("temporarily_unavailable")
            if self._mutex.acquire(timeout=min(0.02, remaining)):
                break
        try:
            yield
        finally:
            self._mutex.release()

    @contextmanager
    def _transaction(self, *, auth=True):
        with self._locked():
            db = None
            operation_started = False
            try:
                self._check_anchors()
                db = self._connect(readonly=self._readonly)
                db.execute("BEGIN" if self._readonly else "BEGIN IMMEDIATE")
                self._validate_database(db)
                if auth:
                    self._sync_credential(db)
                db.execute("SAVEPOINT operation")
                operation_started = True
                if not self._readonly:
                    self._cleanup(db)
                yield db
                db.commit()
            except StoreError:
                # Credential invalidation and refresh-reuse revocations must survive rejection.
                if db is not None and db.in_transaction:
                    try:
                        db.commit()
                    except sqlite3.Error:
                        db.rollback()
                        raise StoreError("state_invalid") from None
                raise
            except (OSError, ValueError, TypeError, sqlite3.Error):
                if db is not None:
                    try:
                        if operation_started and db.in_transaction:
                            # Roll back the failed action, not an already observed credential change.
                            db.execute("ROLLBACK TO operation")
                            db.execute("RELEASE operation")
                            db.commit()
                        else:
                            db.rollback()
                    except sqlite3.Error:
                        db.rollback()
                raise StoreError("state_invalid") from None
            finally:
                if db is not None:
                    db.close()

    def register_client(self, metadata: dict, client_id: str | None = None) -> dict:
        allowed = {
            "client_name",
            "redirect_uris",
            "grant_types",
            "response_types",
            "token_endpoint_auth_method",
            "scope",
            "client_uri",
            "logo_uri",
            "contacts",
            "policy_uri",
            "tos_uri",
            "software_id",
            "software_version",
        }
        if not isinstance(metadata, dict):
            raise StoreError("invalid_client_metadata")
        data = {k: v for k, v in metadata.items() if k in allowed}
        try:
            serialized = json.dumps(data, separators=(",", ":"), allow_nan=False)
        except (ValueError, TypeError):
            raise StoreError("invalid_client_metadata") from None
        if len(serialized.encode()) > 16384:
            raise StoreError("invalid_client_metadata")
        if client_id is None:
            client_id = secrets.token_urlsafe(32)
        if not isinstance(client_id, str) or not 1 <= len(client_id) <= 2048:
            raise StoreError("invalid_client_metadata")
        with self._transaction() as db:
            if db.execute("SELECT COUNT(*) FROM clients").fetchone()[0] >= self.max_clients:
                raise StoreError("quota_exceeded")
            if db.execute("SELECT 1 FROM clients WHERE client_id=?", (client_id,)).fetchone():
                raise StoreError("invalid_client_metadata")
            now = self.clock()
            db.execute("INSERT INTO clients VALUES (?,?,?,?)", (client_id, serialized, now, now))
            return dict(data, client_id=client_id, client_id_issued_at=int(now))

    def get_client(self, client_id: str) -> dict | None:
        with self._transaction() as db:
            row = db.execute("SELECT * FROM clients WHERE client_id=?", (client_id,)).fetchone()
            return (
                dict(
                    json.loads(row["metadata"]),
                    client_id=row["client_id"],
                    client_id_issued_at=int(row["created_at"]),
                )
                if row
                else None
            )

    def update_cimd(self, client_id: str, metadata: dict) -> None:
        """Update only an already validated HTTPS metadata-document identity."""
        from .clients import validate_metadata

        if not isinstance(client_id, str) or not client_id.startswith("https://"):
            raise StoreError("invalid_client_metadata")
        data = validate_metadata(dict(metadata, client_id=client_id), client_id)
        serialized = json.dumps(data, separators=(",", ":"), allow_nan=False)
        if len(serialized.encode()) > 16384:
            raise StoreError("invalid_client_metadata")
        with self._transaction() as db:
            changed = db.execute(
                "UPDATE clients SET metadata=?,last_used=? WHERE client_id=?",
                (serialized, self.clock(), client_id),
            ).rowcount
            if not changed:
                raise StoreError("invalid_client")

    def _cleanup(self, db):
        now = self.clock()
        db.execute("DELETE FROM pending WHERE expires_at<=?", (now,))
        db.execute("DELETE FROM codes WHERE expires_at<=?", (now,))
        db.execute("DELETE FROM grants WHERE expires_at<=?", (now,))
        db.execute("DELETE FROM tokens WHERE kind='access' AND expires_at<=?", (now,))

    @staticmethod
    def _hash(kind, value):
        if not isinstance(value, str) or not 1 <= len(value) <= 4096:
            raise StoreError("invalid_request")
        return hashlib.sha256((kind + "\0" + value).encode()).hexdigest()

    @staticmethod
    def _scopes(scopes):
        if (
            not isinstance(scopes, list)
            or len(scopes) > 16
            or any(
                not isinstance(x, str) or not 1 <= len(x) <= 128 or any(c.isspace() for c in x)
                for x in scopes
            )
        ):
            raise StoreError("invalid_scope")
        return list(dict.fromkeys(scopes))

    def create_pending(self, params: dict, cookie: str, csrf: str) -> str:
        cookie_hash, csrf_hash = self._hash("cookie", cookie), self._hash("csrf", csrf)
        if not isinstance(params, dict):
            raise StoreError("invalid_request")
        data = {
            k: params.get(k)
            for k in (
                "client_id",
                "redirect_uri",
                "resource",
                "scopes",
                "state",
                "challenge",
                "issuer",
            )
        }
        for key in ("client_id", "redirect_uri", "resource", "challenge", "issuer"):
            if not isinstance(data[key], str) or not 1 <= len(data[key]) <= 2048:
                raise StoreError("invalid_target" if key == "resource" else "invalid_request")
        if data["state"] is not None and (
            not isinstance(data["state"], str) or len(data["state"]) > 2048
        ):
            raise StoreError("invalid_request")
        data["scopes"] = self._scopes(data["scopes"])
        with self._transaction() as db:
            row = db.execute(
                "SELECT metadata FROM clients WHERE client_id=?", (data["client_id"],)
            ).fetchone()
            if row is None:
                raise StoreError("invalid_client")
            metadata = json.loads(row[0])
            from .clients import redirect_matches

            if not any(
                redirect_matches(uri, data["redirect_uri"])
                for uri in metadata.get("redirect_uris", [])
            ):
                raise StoreError("invalid_request")
            if "authorization_code" not in metadata.get("grant_types", ["authorization_code"]):
                raise StoreError("unauthorized_client")
            count = db.execute(
                "SELECT (SELECT COUNT(*) FROM pending) + (SELECT COUNT(*) FROM codes)"
            ).fetchone()[0]
            if count >= self.max_pending:
                raise StoreError("quota_exceeded")
            tx_id = _OpaqueSecret(secrets.token_urlsafe(32))
            db.execute(
                "INSERT INTO pending VALUES (?,?,?,?,?,?)",
                (
                    self._hash("tx", tx_id),
                    data["client_id"],
                    json.dumps(data),
                    cookie_hash,
                    csrf_hash,
                    self.clock() + 600,
                ),
            )
            db.execute(
                "UPDATE clients SET last_used=? WHERE client_id=?",
                (self.clock(), data["client_id"]),
            )
            return tx_id

    def get_pending(self, tx_id: str, cookie: str) -> dict | None:
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM pending WHERE tx_hash=?", (self._hash("tx", tx_id),)
            ).fetchone()
            if row is None or not hmac.compare_digest(
                row["cookie_hash"], self._hash("cookie", cookie)
            ):
                return None
            return dict(
                json.loads(row["params"]), csrf_hash=row["csrf_hash"], expires_at=row["expires_at"]
            )

    def complete_pending(
        self, tx_id: str, cookie: str, csrf: str, approve: bool, scopes: list | None = None
    ) -> dict:
        if type(approve) is not bool:
            raise StoreError("invalid_request")
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM pending WHERE tx_hash=?", (self._hash("tx", tx_id),)
            ).fetchone()
            if (
                row is None
                or not hmac.compare_digest(row["cookie_hash"], self._hash("cookie", cookie))
                or not hmac.compare_digest(row["csrf_hash"], self._hash("csrf", csrf))
            ):
                raise StoreError("invalid_grant")
            data = json.loads(row["params"])
            selected = data["scopes"] if scopes is None else self._scopes(scopes)
            if not set(selected).issubset(data["scopes"]):
                raise StoreError("invalid_scope")
            db.execute("DELETE FROM pending WHERE tx_hash=?", (row["tx_hash"],))
            data["scopes"] = selected
            if approve:
                code = _OpaqueSecret(secrets.token_urlsafe(32))
                db.execute(
                    "INSERT INTO codes VALUES (?,?,?,?)",
                    (
                        self._hash("code", code),
                        row["client_id"],
                        json.dumps(data),
                        self.clock() + self.code_seconds,
                    ),
                )
                return dict(data, code=code)
            return data

    def exchange_code(
        self, code: str, client_id: str, redirect_uri: str, resource: str, verifier: str
    ) -> dict:
        self._resource(resource)
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM codes WHERE code_hash=?", (self._hash("code", code),)
            ).fetchone()
            if row is None:
                raise StoreError("invalid_grant")
            data = json.loads(row["params"])
            # Resource rejection precedes consumption, including direct method callers.
            if data["resource"] != resource:
                raise StoreError("invalid_target")
            if data["client_id"] != client_id or data["redirect_uri"] != redirect_uri:
                raise StoreError("invalid_grant")
            if (
                not isinstance(verifier, str)
                or not 43 <= len(verifier) <= 128
                or any(
                    c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
                    for c in verifier
                )
            ):
                raise StoreError("invalid_grant")
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(
                b"="
            )
            if not hmac.compare_digest(challenge, data["challenge"].encode()):
                raise StoreError("invalid_grant")
            if db.execute("SELECT COUNT(*) FROM grants").fetchone()[0] >= self.max_grants:
                raise StoreError("quota_exceeded")
            grant_id = secrets.token_urlsafe(24)
            now = self.clock()
            client = db.execute(
                "SELECT metadata FROM clients WHERE client_id=?", (client_id,)
            ).fetchone()
            refresh_enabled = (
                "offline_access" in data["scopes"]
                and client is not None
                and "refresh_token" in json.loads(client[0]).get("grant_types", [])
            )
            grant = {
                "grant_id": grant_id,
                "client_id": client_id,
                "resource": resource,
                "scopes": json.dumps(data["scopes"]),
                "created_at": now,
                "expires_at": now
                + (self.refresh_seconds if refresh_enabled else self.access_seconds),
                "refresh_enabled": int(refresh_enabled),
            }
            db.execute("INSERT INTO grants VALUES (?,?,?,?,?,?,?)", tuple(grant.values()))
            result = self._mint(db, grant, now)
            db.execute("DELETE FROM codes WHERE code_hash=?", (row["code_hash"],))
            return result

    @staticmethod
    def _resource(resource):
        if not isinstance(resource, str) or not 1 <= len(resource) <= 2048:
            raise StoreError("invalid_target")

    def _mint(self, db, grant, now):
        token = _OpaqueSecret(secrets.token_urlsafe(32))
        deadline = min(now + self.access_seconds, grant["expires_at"])
        db.execute(
            "INSERT INTO tokens VALUES (?,?,?,?,0)",
            (self._hash("token", token), "access", grant["grant_id"], deadline),
        )
        result = {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": int(deadline - now),
            "scope": " ".join(json.loads(grant["scopes"])),
        }
        if grant["refresh_enabled"]:
            refresh = _OpaqueSecret(secrets.token_urlsafe(32))
            db.execute(
                "INSERT INTO tokens VALUES (?,?,?,?,0)",
                (self._hash("token", refresh), "refresh", grant["grant_id"], grant["expires_at"]),
            )
            result["refresh_token"] = refresh
        return result

    def refresh(
        self, token: str, client_id: str, resource: str, scopes: list | None = None
    ) -> dict:
        self._resource(resource)
        with self._transaction() as db:
            row = db.execute(
                "SELECT g.*, t.used AS token_used FROM tokens t "
                "JOIN grants g ON g.grant_id=t.grant_id "
                "WHERE t.token_hash=? AND t.kind='refresh'",
                (self._hash("token", token),),
            ).fetchone()
            if row is None:
                raise StoreError("invalid_grant")
            if row["resource"] != resource:
                raise StoreError("invalid_target")
            if row["client_id"] != client_id:
                raise StoreError("invalid_grant")
            if row["token_used"]:
                db.execute("DELETE FROM grants WHERE grant_id=?", (row["grant_id"],))
                raise StoreError("invalid_grant")
            selected = json.loads(row["scopes"]) if scopes is None else self._scopes(scopes)
            if not set(selected).issubset(json.loads(row["scopes"])):
                raise StoreError("invalid_scope")
            count = db.execute(
                "SELECT COUNT(*) FROM tokens WHERE grant_id=?", (row["grant_id"],)
            ).fetchone()[0]
            if count + 2 > self.MAX_TOKENS_PER_GRANT:
                raise StoreError("quota_exceeded")
            grant = dict(row)
            grant["scopes"] = json.dumps(selected)
            db.execute(
                "UPDATE grants SET scopes=? WHERE grant_id=?", (grant["scopes"], row["grant_id"])
            )
            db.execute("UPDATE tokens SET used=1 WHERE token_hash=?", (self._hash("token", token),))
            return self._mint(db, grant, self.clock())

    def verify_access(self, token: str, resource: str) -> dict | None:
        self._resource(resource)
        with self._transaction() as db:
            row = db.execute(
                "SELECT g.*, t.expires_at AS access_expires FROM tokens t "
                "JOIN grants g ON g.grant_id=t.grant_id "
                "WHERE t.token_hash=? AND t.kind='access' AND t.used=0",
                (self._hash("token", token),),
            ).fetchone()
            if row is None or row["resource"] != resource or row["access_expires"] <= self.clock():
                return None
            return {
                "grant_id": row["grant_id"],
                "client_id": row["client_id"],
                "resource": row["resource"],
                "scopes": json.loads(row["scopes"]),
                "subject": "local:admin",
                "expires_at": row["access_expires"],
            }

    def revoke(self, token: str, client_id: str, hint=None) -> None:
        with self._transaction() as db:
            row = db.execute(
                "SELECT t.kind, t.token_hash, t.grant_id FROM tokens t "
                "JOIN grants g ON g.grant_id=t.grant_id "
                "WHERE t.token_hash=? AND g.client_id=?",
                (self._hash("token", token), client_id),
            ).fetchone()
            if row is not None:
                if row["kind"] == "refresh":
                    db.execute("DELETE FROM grants WHERE grant_id=?", (row["grant_id"],))
                else:
                    db.execute("DELETE FROM tokens WHERE token_hash=?", (row["token_hash"],))

    def list_grants(self) -> list:
        with self._transaction(auth=not self._readonly) as db:
            rows = db.execute(
                "SELECT g.*, c.metadata FROM grants g JOIN clients c "
                "ON c.client_id=g.client_id WHERE g.expires_at>? "
                "ORDER BY g.created_at,g.grant_id",
                (self.clock(),),
            ).fetchall()
            return [
                {
                    "grant_id": row["grant_id"],
                    "client_id": row["client_id"],
                    "client_name": json.loads(row["metadata"]).get("client_name", ""),
                    "resource": row["resource"],
                    "scopes": json.loads(row["scopes"]),
                    "created_at": row["created_at"],
                    "expires_at": row["expires_at"],
                }
                for row in rows
            ]

    def revoke_grant(self, grant_id: str) -> bool:
        with self._transaction(auth=False) as db:
            return db.execute("DELETE FROM grants WHERE grant_id=?", (grant_id,)).rowcount > 0

    def revoke_all(self) -> int:
        with self._transaction(auth=False) as db:
            count = db.execute("DELETE FROM grants").rowcount
            db.execute("DELETE FROM pending")
            db.execute("DELETE FROM codes")
            return count

    @classmethod
    def open_existing(cls, directory: Path, credential_getter=None, *, readonly=True, **options):
        """Existing-file-only local inspection/mutation; does not acquire the service lock.

        Only administrative list/revoke operations may omit credential_getter.
        Read-only inspection never synchronizes credentials or changes filesystem metadata.
        """
        self = cls.__new__(cls)
        self.directory, self.credential_getter = Path(directory).absolute(), credential_getter
        defaults = {
            "max_clients": 128,
            "max_pending": 64,
            "max_grants": 128,
            "access_seconds": 900,
            "refresh_seconds": 2592000,
            "code_seconds": 120,
            "clock": time.time,
        }
        if set(options) - set(defaults):
            raise StoreError("invalid_request")
        defaults.update(options)
        for key, value in defaults.items():
            setattr(self, key, value)
        self._mutex, self._lock_fd = threading.RLock(), None
        self._closed, self._readonly = False, readonly
        try:
            self._load_state(repair=False)
        except StoreError:
            self.close()
            raise
        except (OSError, ValueError, TypeError, sqlite3.Error):
            self.close()
            raise StoreError("state_invalid") from None
        return self

    @classmethod
    def reset(cls, directory: Path, *, confirm=False):
        """Destructive local recovery. Service must be stopped; stable lock is retained."""
        if confirm is not True:
            raise StoreError("confirmation_required")
        directory = Path(directory).absolute()
        fd = None
        try:
            cls._private(directory, directory=True, repair=False)
            cls._private(directory / cls.LOCK_NAME, repair=False)
            fd = os.open(directory / cls.LOCK_NAME, os.O_RDWR | os.O_NOFOLLOW)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise StoreError("store_locked") from None
            self = cls.__new__(cls)
            self.directory = directory
            self._write_marker({"version": cls.VERSION, "state": "resetting"})
            for name in (
                cls.DB_NAME,
                cls.DB_NAME + "-wal",
                cls.DB_NAME + "-shm",
                cls.DB_NAME + "-journal",
                cls.KEY_NAME,
            ):
                path = directory / name
                if path.exists() or path.is_symlink():
                    path.unlink()
            for path in directory.glob(".initialized.*"):
                path.unlink()
            self._sync_directory()
            (directory / cls.MARKER_NAME).unlink()
            self._sync_directory()
        except StoreError:
            raise
        except (OSError, ValueError):
            raise StoreError("state_invalid") from None
        finally:
            if fd is not None:
                os.close(fd)

    def close(self):
        with self._mutex:
            if self._lock_fd is not None:
                os.close(self._lock_fd)
                self._lock_fd = None
            self._closed = True
