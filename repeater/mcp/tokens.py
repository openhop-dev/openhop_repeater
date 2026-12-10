"""Private scoped agent-token authority, independent of Web credentials.

Administrative ``open_existing`` handles share SQLite transactions without taking
the service's lifetime lock. Foreign state files are never opened or migrated.
"""

from __future__ import annotations

import hashlib
import hmac
from contextlib import contextmanager
from pathlib import Path
import secrets
import threading
import time
import unicodedata

from .store import CredentialStore, StoreError, _OpaqueSecret


class MCPTokenStore(CredentialStore):
    """Scoped opaque bearer tokens; persistent authority follows the local admin."""

    DB_NAME = "agent-tokens.sqlite3"
    MARKER_NAME = "agent-tokens.json"
    KEY_NAME = "agent-tokens.key"
    LOCK_NAME = "agent-tokens.lock"
    # Foreign former-authority files are allowed but never opened or migrated.
    _COEXISTING_FILES = frozenset(
        {
            "oauth.sqlite3",
            "oauth.sqlite3-journal",
            "oauth.sqlite3-wal",
            "oauth.sqlite3-shm",
            "initialized.json",
            "epoch.key",
            "store.lock",
        }
    )
    PREFIX = "ohmcp_agent_"
    SCOPES = {"read_only": "openhop:read", "read_write": "openhop:read openhop:write"}
    _SCHEMA = """
        CREATE TABLE meta (name TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE agent_tokens (id TEXT PRIMARY KEY, name TEXT NOT NULL,
                                  token_hash TEXT NOT NULL UNIQUE, resource TEXT NOT NULL,
                                  access TEXT NOT NULL CHECK(access IN ('read_only','read_write')),
                                  created_at REAL NOT NULL, expires_at REAL NOT NULL,
                                  last_used_at REAL);
        CREATE INDEX agent_tokens_expiry ON agent_tokens(expires_at);
    """
    _TABLE_SQL = {
        statement.strip().split()[2]: " ".join(statement.split())
        for statement in _SCHEMA.split(";")
        if statement.strip().startswith("CREATE TABLE ")
    }

    def __init__(self, directory, credential_getter, *, max_tokens=128, clock=time.time):
        if type(max_tokens) is not int or not 1 <= max_tokens <= 4096:
            raise StoreError("invalid_request")
        directory = Path(directory)
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self._private(directory, directory=True)
        self.max_tokens = max_tokens
        super().__init__(directory, credential_getter, clock=clock)
        try:
            # Only the startup owner changes this persisted quota. Existing-only
            # WebUI handles must not silently replace a stricter runtime limit.
            with self._transaction(auth=False) as db:
                db.execute(
                    "INSERT OR REPLACE INTO meta VALUES ('token_limit',?)", (str(max_tokens),)
                )
        except BaseException:
            self.close()
            raise

    @classmethod
    def open_existing(
        cls, directory, credential_getter, *, readonly=False, max_tokens=128, clock=time.time
    ):
        if type(max_tokens) is not int or not 1 <= max_tokens <= 4096:
            raise StoreError("invalid_request")
        try:
            cls._private(Path(directory), directory=True, repair=False)
        except OSError:
            raise StoreError("state_invalid") from None
        self = super().open_existing(
            Path(directory), credential_getter, readonly=readonly, clock=clock
        )
        self.max_tokens = max_tokens
        self._work_context = threading.local()
        return self

    @contextmanager
    def _locked(self):
        context = getattr(self, "_work_context", None)
        if context is not None and getattr(context, "budget", None) is not None:
            with super()._locked():
                yield
        else:
            if context is None:
                self._work_context = threading.local()
            with self.bounded(threading.Event(), time.monotonic() + 1):
                with super()._locked():
                    yield

    def _connect(self, readonly=False):
        context = getattr(self, "_work_context", None)
        if context is not None and getattr(context, "budget", None) is not None:
            return super()._connect(readonly)
        if context is None:
            self._work_context = threading.local()
        with self.bounded(threading.Event(), time.monotonic() + 1):
            return super()._connect(readonly)

    def _revision(self):
        try:
            credential = self.credential_getter()
            if isinstance(credential, str) and credential.strip():
                return hmac.new(
                    self._key, b"agent-admin-credential\0" + credential.encode(), hashlib.sha256
                ).hexdigest()
        except Exception:
            # Let _sync_credential commit authority invalidation before rejection.
            # An early raise here could leave old tokens valid after recovery.
            return "unavailable"
        return "unavailable"

    def _sync_credential(self, db):
        revision = self._revision()
        row = db.execute("SELECT value FROM meta WHERE name='credential_revision'").fetchone()
        if self._readonly:
            if (
                revision == "unavailable"
                or row is None
                or not hmac.compare_digest(row[0], revision)
            ):
                raise StoreError("credential_unavailable")
            return
        if row is None or not hmac.compare_digest(row[0], revision):
            db.execute("DELETE FROM agent_tokens")
            db.execute("INSERT OR REPLACE INTO meta VALUES ('credential_revision',?)", (revision,))
        if revision == "unavailable":
            raise StoreError("credential_unavailable")

    def _cleanup(self, db):
        db.execute("DELETE FROM agent_tokens WHERE expires_at<=?", (self.clock(),))

    @classmethod
    def _metadata(cls, row):
        return {
            "id": row["id"],
            "name": row["name"],
            "access": row["access"],
            "scope": cls.SCOPES[row["access"]],
            "created_at": float(row["created_at"]),
            "expires_at": float(row["expires_at"]),
            "last_used_at": float(row["last_used_at"]) if row["last_used_at"] is not None else None,
        }

    def issue(self, name, resource, *, access, expires_days=365):
        if type(access) is not str or access not in self.SCOPES:
            raise StoreError("invalid_request")
        self._resource(resource)
        if type(name) is not str or any(
            unicodedata.category(char).startswith("C") for char in name
        ):
            raise StoreError("invalid_request")
        name = name.strip()
        if (
            type(name) is not str
            or not 1 <= len(name) <= 128
            or not name.strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
            or type(expires_days) is not int
            or not 1 <= expires_days <= 365
        ):
            raise StoreError("invalid_request")
        with self._transaction() as db:
            limit = db.execute("SELECT value FROM meta WHERE name='token_limit'").fetchone()
            if limit is None or not 1 <= int(limit[0]) <= 4096:
                raise StoreError("state_invalid")
            if db.execute("SELECT COUNT(*) FROM agent_tokens").fetchone()[0] >= min(
                self.max_tokens, int(limit[0])
            ):
                raise StoreError("quota_exceeded")
            now = float(self.clock())
            token = _OpaqueSecret(self.PREFIX + secrets.token_urlsafe(32))
            row = {
                "id": "agent_" + secrets.token_urlsafe(24),
                "name": name,
                "token_hash": self._hash("agent-token", token),
                "resource": resource,
                "access": access,
                "created_at": now,
                "expires_at": now + expires_days * 86400,
                "last_used_at": None,
            }
            db.execute("INSERT INTO agent_tokens VALUES (?,?,?,?,?,?,?,?)", tuple(row.values()))
            return {"token": token, "token_info": self._metadata(row)}

    def list_tokens(self):
        with self._transaction() as db:
            return [
                self._metadata(row)
                for row in db.execute(
                    "SELECT * FROM agent_tokens WHERE expires_at>? ORDER BY created_at,id",
                    (self.clock(),),
                )
            ]

    def revoke(self, token_id):
        with self._transaction() as db:
            return db.execute("DELETE FROM agent_tokens WHERE id=?", (token_id,)).rowcount > 0

    # Reasons why the authority could not answer, as opposed to a denial.
    UNAVAILABLE = frozenset(
        {"temporarily_unavailable", "state_invalid", "store_locked", "store_closed"}
    )

    def verify(self, token, resource, *, strict=False):
        """Return the grant or None. ``strict`` raises when storage could not answer,

        so that a caller can report a retryable failure, not an invalid credential.
        """
        if not isinstance(token, str) or not token.startswith(self.PREFIX) or len(token) > 256:
            return None
        try:
            return self._verify(token, resource)
        except StoreError as error:
            if strict and error.code in self.UNAVAILABLE:
                raise
            return None

    # Recheck after the existing five-tool worker's queue wait, independently
    # of SDK authentication-context caching.
    verify_access = verify

    def _verify(self, token, resource):
        with self._transaction() as db:
            row = db.execute(
                "SELECT * FROM agent_tokens WHERE token_hash=? AND resource=? AND expires_at>?",
                (self._hash("agent-token", token), resource, self.clock()),
            ).fetchone()
            if row is None:
                return None
            now = self.clock()
            if not self._readonly and (
                row["last_used_at"] is None or now - row["last_used_at"] >= 60
            ):
                db.execute("UPDATE agent_tokens SET last_used_at=? WHERE id=?", (now, row["id"]))
            return {
                "grant_id": row["id"],
                "grant_name": row["name"],
                "client_id": row["id"],
                "resource": row["resource"],
                "scopes": self.SCOPES[row["access"]].split(),
                "subject": "local:admin",
                "expires_at": row["expires_at"],
            }
