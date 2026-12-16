"""Password comparison shared by every login and password check."""

import hmac
import asyncio
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

from argon2 import PasswordHasher, Type
from argon2.exceptions import VerificationError, InvalidHashError, VerifyMismatchError, HashingError

PASSWORD_MAX_BYTES = 15
_HASHER = PasswordHasher(
    time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, salt_len=16, type=Type.ID
)
# Canonical unpadded Base64: the 16-byte salt and 32-byte checksum must
# have zero unused trailing bits, otherwise libargon2 rejects the verifier.
_PHC = re.compile(
    r"\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{21}[AQgw]"
    r"\$[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]\Z"
)
_MEMORY_SLOT = threading.BoundedSemaphore(1)
_WORK_SLOT = threading.BoundedSemaphore(1)
_WORKER = None
_WORKER_LOCK = threading.Lock()


class PasswordBusy(RuntimeError):
    """No password worker is available; callers must reject rather than queue."""


class PasswordHashError(RuntimeError):
    """A verifier could not be processed safely; contains no credential data."""


def validate_password(value, path="password"):
    if value is None or value == "":
        return
    if type(value) is not str:
        raise ValueError(f"{path}: password must be text")
    try:
        valid = len(value.encode("utf-8")) <= PASSWORD_MAX_BYTES and "\0" not in value
    except UnicodeError:
        valid = False
    if not valid:
        raise ValueError(f"{path}: password must fit within 15 UTF-8 bytes and contain no NUL")


def is_password_hash(value):
    return (
        type(value) is dict
        and set(value) == {"version", "argon2id"}
        and type(value.get("version")) is int
        and value["version"] == 1
        and type(value.get("argon2id")) is str
        and len(value["argon2id"]) < 200
        and _PHC.fullmatch(value["argon2id"]) is not None
    )


def credential_state(value):
    """Stable internal session binding, never a user-visible credential."""
    if is_password_hash(value):
        return "argon2id-v1:" + value["argon2id"]
    if type(value) is str:
        try:
            value.encode("utf-8")
            return value
        except UnicodeError:
            pass
    return ""


@lru_cache(maxsize=64)
def _hash_is_default(encoded):
    if not _MEMORY_SLOT.acquire(blocking=False):
        raise PasswordBusy("Password verification is busy; retry later")
    try:
        try:
            return _HASHER.verify(encoded, "admin123")
        except VerifyMismatchError:
            return False
        except (VerificationError, InvalidHashError):
            raise PasswordHashError("Password hash could not be checked safely") from None
    finally:
        _MEMORY_SLOT.release()


def is_default_admin(value):
    if is_password_hash(value):
        return _hash_is_default(value["argon2id"])
    return value is None or (type(value) is str and (not value.strip() or value == "admin123"))


def hash_password(value):
    validate_password(value)
    if not value:
        return value
    if not _MEMORY_SLOT.acquire(blocking=False):
        raise PasswordBusy("Password verification is busy; retry later")
    try:
        try:
            return {"version": 1, "argon2id": _HASHER.hash(value)}
        except (HashingError, MemoryError):
            raise PasswordHashError("Password hash could not be created safely") from None
    finally:
        _MEMORY_SLOT.release()


def passwords_conflict(first, second):
    """Compare known role values without treating a verifier as a password."""
    if not first or not second:
        return False
    if is_password_hash(first):
        return (
            first == second
            if is_password_hash(second)
            else password_matches(second, first, busy_raises=True)
        )
    return password_matches(first, second, busy_raises=True)


async def run_password_job(callback):
    """One admitted job, no queue; cancellation never releases a running job's slot."""
    global _WORKER
    if not _WORK_SLOT.acquire(blocking=False):
        raise PasswordBusy("Password verification is busy; retry later")
    try:
        with _WORKER_LOCK:
            if _WORKER is None:
                _WORKER = ThreadPoolExecutor(max_workers=1, thread_name_prefix="password-check")
            future = _WORKER.submit(callback)
    except BaseException:
        _WORK_SLOT.release()
        raise
    future.add_done_callback(lambda _: _WORK_SLOT.release())
    return await asyncio.shield(asyncio.wrap_future(future))


async def close_password_worker():
    """Join the bounded worker before reporting actual shutdown blockers."""
    global _WORKER
    with _WORKER_LOCK:
        worker, _WORKER = _WORKER, None
    if worker is not None:
        await asyncio.to_thread(worker.shutdown, wait=True, cancel_futures=True)


def password_matches(password, stored_password, *, busy_raises=False) -> bool:
    if not stored_password:
        return False
    if type(stored_password) is dict:
        if not is_password_hash(stored_password):
            return False
        if type(password) in (bytes, bytearray):
            try:
                password = password.decode("utf-8")
            except UnicodeError:
                return False
        if type(password) is not str or not password:
            return False
        try:
            validate_password(password)
        except ValueError:
            return False
        if not _MEMORY_SLOT.acquire(blocking=False):
            if busy_raises:
                raise PasswordBusy("Password verification is busy; retry later")
            return False
        try:
            return _HASHER.verify(stored_password["argon2id"], password)
        except (VerificationError, InvalidHashError):
            return False
        finally:
            _MEMORY_SLOT.release()
    if isinstance(password, str) and isinstance(stored_password, str):
        return hmac.compare_digest(
            password.encode("utf-8", errors="surrogatepass"),
            stored_password.encode("utf-8", errors="surrogatepass"),
        )
    if isinstance(password, (bytes, bytearray)) and isinstance(stored_password, (bytes, bytearray)):
        return hmac.compare_digest(password, stored_password)
    # Preserve equality for legacy non-text configuration values.
    return password == stored_password
