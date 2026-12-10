"""Secure SQLite credential filesystem and bounded transaction primitives."""

from __future__ import annotations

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


class CredentialStore:
    """Shared private state mechanics; token authority supplies schema and policy."""

    VERSION = 1

    def __init__(
        self,
        directory: Path,
        credential_getter: Callable[[], str | None],
        *,
        clock=time.time,
    ):
        self.directory = Path(directory).absolute()
        self.credential_getter = credential_getter
        self.clock = clock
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

    SIDECAR_SUFFIXES = ("-journal", "-wal", "-shm")

    @classmethod
    def _sidecars(cls):
        return tuple(cls.DB_NAME + suffix for suffix in cls.SIDECAR_SUFFIXES)

    @staticmethod
    def _private(path, directory=False, repair=True):
        """Check one private entry without following it; return its own lstat."""
        info = path.lstat()
        if info.st_nlink == 0:
            # Unlinked while it was being examined: the same as no longer there.
            raise FileNotFoundError(path)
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
        return info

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
        for name in self._sidecars():
            try:
                # One lstat, so a link is still rejected and there is no gap in
                # which a concurrent SQLite writer can remove its own journal.
                self._private(self.directory / name, repair=repair)
            except FileNotFoundError:
                continue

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
                # Credential invalidation must survive rejection.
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

    @staticmethod
    def _hash(kind, value):
        if not isinstance(value, str) or not 1 <= len(value) <= 4096:
            raise StoreError("invalid_request")
        return hashlib.sha256((kind + "\0" + value).encode()).hexdigest()

    @staticmethod
    def _resource(resource):
        if not isinstance(resource, str) or not 1 <= len(resource) <= 2048:
            raise StoreError("invalid_target")

    @classmethod
    def open_existing(cls, directory: Path, credential_getter=None, *, readonly=True, **options):
        """Existing-file-only local inspection/mutation; does not acquire the service lock.

        Read-only inspection never synchronizes credentials or changes filesystem metadata.
        """
        self = cls.__new__(cls)
        self.directory, self.credential_getter = Path(directory).absolute(), credential_getter
        if set(options) - {"clock"}:
            raise StoreError("invalid_request")
        self.clock = options.get("clock", time.time)
        self._work_context = threading.local()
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

    def close(self):
        with self._mutex:
            if self._lock_fd is not None:
                os.close(self._lock_fd)
                self._lock_fd = None
            self._closed = True
