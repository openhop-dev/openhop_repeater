"""Framework-neutral verification of the effective local administrator credential.

The config dictionary is held by reference: ConfigManager/mesh CLI updates become
visible without caching passwords. No service, throttle or credential copy is
inserted into the YAML configuration. Web JWTs and MCP agent tokens remain the
responsibility of their separate adapters.
"""

import hashlib
import hmac
import math
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass

from repeater.passwords import credential_state, password_matches


class _LoginThrottle:
    """In-memory login throttle with exponential backoff."""

    def __init__(
        self,
        per_ip_threshold: int = 5,
        per_user_threshold: int = 5,
        global_threshold: int = 20,
        base_backoff_sec: int = 1,
        max_backoff_sec: int = 60,
        window_sec: int = 300,
        time_fn=None,
    ):
        self.per_ip_threshold = per_ip_threshold
        self.per_user_threshold = per_user_threshold
        self.global_threshold = global_threshold
        self.base_backoff_sec = base_backoff_sec
        self.max_backoff_sec = max_backoff_sec
        self.window_sec = window_sec
        self.max_states = 4096
        self._time_fn = time_fn or time.monotonic
        self._lock = threading.Lock()
        self._ip_states = {}
        self._user_states = {}
        self._global_state = {"failures": 0, "last_failure": 0.0, "blocked_until": 0.0}

    @staticmethod
    def _keys(client_ip: str, username: str) -> tuple[bytes, bytes]:
        # Fixed-size digests also bound storage for oversized attacker input.
        user_key = hashlib.sha256(
            ((username or "").strip().lower() or "<unknown>").encode("utf-8")
        ).digest()
        ip_key = hashlib.sha256((client_ip or "<unknown>").encode("utf-8")).digest()
        return ip_key, user_key

    def _state(self, bucket: dict, key: bytes):
        if key not in bucket:
            bucket[key] = {"failures": 0, "last_failure": 0.0, "blocked_until": 0.0}
        return bucket[key]

    def _maybe_decay(self, state: dict, now: float) -> None:
        last = state.get("last_failure", 0.0)
        if (now - last) > self.window_sec and state.get("blocked_until", 0.0) <= now:
            state["failures"] = 0
            state["blocked_until"] = 0.0

    def _record_failure(self, state: dict, threshold: int, now: float) -> None:
        self._maybe_decay(state, now)
        state["failures"] = int(state.get("failures", 0)) + 1
        state["last_failure"] = now
        if state["failures"] >= threshold:
            exponent = state["failures"] - threshold
            delay = min(self.max_backoff_sec, self.base_backoff_sec * (2**exponent))
            state["blocked_until"] = max(float(state.get("blocked_until", 0.0)), now + delay)

    def _retry_after(self, state: dict, now: float) -> int:
        self._maybe_decay(state, now)
        blocked_until = float(state.get("blocked_until", 0.0))
        if blocked_until <= now:
            return 0
        return max(1, math.ceil(blocked_until - now))

    def _get_retry_after(self, ip_key: bytes, user_key: bytes, now: float) -> int:
        # Rejected requests must not allocate attacker-controlled keys.
        global_retry = self._retry_after(self._global_state, now)
        if global_retry:
            return global_retry
        for bucket in (self._ip_states, self._user_states):
            expired = [
                key
                for key, state in bucket.items()
                if now - state["last_failure"] > self.window_sec and state["blocked_until"] <= now
            ]
            for key in expired:
                del bucket[key]
        retry = 0
        for bucket, key in ((self._ip_states, ip_key), (self._user_states, user_key)):
            if key in bucket:
                retry = max(retry, self._retry_after(bucket[key], now))
            elif len(bucket) >= self.max_states:
                # Fail closed until space expires; evicting active failures would
                # let a rotating-key attacker reset another client's backoff.
                expires = min(
                    max(state["last_failure"] + self.window_sec, state["blocked_until"])
                    for state in bucket.values()
                )
                retry = max(retry, max(1, math.ceil(expires - now)))
        return retry

    def get_retry_after(self, client_ip: str, username: str) -> int:
        now = self._time_fn()
        ip_key, user_key = self._keys(client_ip, username)
        with self._lock:
            return self._get_retry_after(ip_key, user_key, now)

    def register_failure(self, client_ip: str, username: str) -> int:
        now = self._time_fn()
        ip_key, user_key = self._keys(client_ip, username)
        with self._lock:
            retry = self._get_retry_after(ip_key, user_key, now)
            if retry:
                return retry
            self._record_failure(self._state(self._ip_states, ip_key), self.per_ip_threshold, now)
            self._record_failure(
                self._state(self._user_states, user_key), self.per_user_threshold, now
            )
            self._record_failure(self._global_state, self.global_threshold, now)
            ip_retry = self._retry_after(self._state(self._ip_states, ip_key), now)
            user_retry = self._retry_after(self._state(self._user_states, user_key), now)
            global_retry = self._retry_after(self._global_state, now)
            return max(ip_retry, user_retry, global_retry)

    def register_success(self, client_ip: str, username: str) -> None:
        ip_key, user_key = self._keys(client_ip, username)
        with self._lock:
            self._ip_states.pop(ip_key, None)
            self._user_states.pop(user_key, None)
            self._global_state["failures"] = max(0, int(self._global_state.get("failures", 0)) - 1)


@dataclass(frozen=True)
class AuthResult:
    authenticated: bool
    subject: str | None = None
    retry_after: int = 0
    configured: bool = False


def _text(value) -> str:
    # Never invoke attacker-supplied __str__, __eq__ or custom encode methods.
    if type(value) is not str:
        return ""
    try:
        value.encode("utf-8")
    except UnicodeError:
        return ""
    return value


# Device-local rotation marker stored beside the password; never exported or imported.
CREDENTIAL_EPOCH_KEY = "credential_epoch"


def new_credential_epoch() -> str:
    return secrets.token_hex(32)


def _admin_security(config) -> dict:
    value = config
    for key in ("repeater", "security"):
        if type(value) is not dict:
            return {}
        value = value.get(key)
    return value if type(value) is dict else {}


def admin_credential_state(config) -> str | None:
    """Return the admin password bound to its rotation epoch, or None when unset.

    ConfigManager replaces the epoch on every committed password change, so
    A -> B -> A never reproduces an earlier state. Web JWTs and MCP agent tokens
    are tied to this value and die with it. A configuration that has never
    rotated has no epoch and yields the bare password, which keeps MCP tokens
    issued before the epoch existed valid across the upgrade.
    """
    security = _admin_security(config)
    password = credential_state(_admin_security(config).get("admin_password"))
    if not password:
        return None
    epoch = _text(security.get(CREDENTIAL_EPOCH_KEY))
    return f"{epoch}\0{password}" if epoch else password


class LocalAuthentication:
    """Verify local admin credentials with a shared bounded login throttle.

    ``peer`` is an already-validated socket/proxy identity supplied by the
    adapter. This service does not interpret X-Forwarded-For or HTTP headers.
    """

    def __init__(self, config, throttle=None):
        self._config = config
        self.throttle = throttle if throttle is not None else _LoginThrottle()

    def _password(self):
        return _admin_security(self._config).get("admin_password")

    @property
    def configured(self) -> bool:
        return bool(credential_state(self._password()))

    def authenticate(self, username, password, peer) -> AuthResult:
        expected = self._password()
        state = admin_credential_state(self._config)
        configured = bool(credential_state(expected))
        username, password = _text(username), _text(password)
        peer = _text(peer) or "unknown"
        retry_after = self.throttle.get_retry_after(peer, username)
        if retry_after:
            return AuthResult(False, retry_after=retry_after, configured=configured)
        if not configured:
            return AuthResult(False)
        password_ok = password_matches(password, expected)
        username_ok = hmac.compare_digest(username.encode("utf-8"), b"admin")
        if password_ok and username_ok and state == admin_credential_state(self._config):
            self.throttle.register_success(peer, username)
            return AuthResult(True, "local:admin", configured=True)
        retry_after = self.throttle.register_failure(peer, username)
        return AuthResult(False, retry_after=retry_after, configured=True)


_SERVICES: OrderedDict[int, LocalAuthentication] = OrderedDict()
_SERVICES_LOCK = threading.Lock()
_MAX_SERVICES = 16


def get_local_authentication(config) -> LocalAuthentication:
    """Share by root config identity, retaining at most 16 service/config pairs.

    Strong references prevent id reuse. Existing adapters retain their service
    if a different daemon/config evicts an entry; the normal single-daemon
    composition requests both adapters from the same root config reference.
    """
    key = id(config)
    with _SERVICES_LOCK:
        service = _SERVICES.get(key)
        if service is None or service._config is not config:
            service = LocalAuthentication(config)
            _SERVICES[key] = service
        _SERVICES.move_to_end(key)
        while len(_SERVICES) > _MAX_SERVICES:
            _SERVICES.popitem(last=False)
        return service
