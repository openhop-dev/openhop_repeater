"""Real verifier, wire-size and bounded-worker security boundaries."""

import asyncio
import copy
import threading

import pytest

from repeater import passwords
from repeater.authentication import LocalAuthentication, admin_credential_state
from repeater.handler_helpers.acl import ACL
from openhop_core.protocol import LocalIdentity, Identity


def test_hashes_are_salted_and_only_plaintext_authenticates():
    first = passwords.hash_password("test-password")
    second = passwords.hash_password("test-password")
    assert first != second
    assert passwords.password_matches("test-password", first)
    assert not passwords.password_matches("wrong", first)
    assert not passwords.password_matches(first["argon2id"], first)
    assert not passwords.password_matches(first, first)


def test_hashing_the_default_password_does_not_complete_setup():
    assert passwords.is_default_admin(passwords.hash_password("admin123"))
    assert not passwords.is_default_admin(passwords.hash_password("custom-admin"))
    from repeater.web.api_endpoints import APIEndpoints

    api = APIEndpoints.__new__(APIEndpoints)
    value = {"repeater": {"security": {"admin_password": passwords.hash_password("admin123")}}}
    assert api._setup_status_from_config(value)[0]


@pytest.mark.parametrize("value", ["x" * 16, "ü" * 8, "null\0password", 123])
def test_unrepresentable_wire_passwords_are_rejected(value):
    with pytest.raises(ValueError):
        passwords.hash_password(value)


def test_fifteen_utf8_bytes_are_not_fifteen_characters():
    value = "ü" * 7 + "a"
    assert passwords.password_matches(value, passwords.hash_password(value))


def test_known_role_conflicts_work_with_either_hash_on_either_side():
    hashed = passwords.hash_password("role-password")
    assert passwords.passwords_conflict("role-password", hashed)
    assert passwords.passwords_conflict(hashed, "role-password")
    assert passwords.passwords_conflict(hashed, hashed)
    assert not passwords.passwords_conflict("other", hashed)
    with passwords._MEMORY_SLOT:
        with pytest.raises(passwords.PasswordBusy):
            passwords.passwords_conflict("role-password", hashed)


@pytest.mark.parametrize(
    "change",
    [
        {"version": 2},
        {"version": True},
        {"argon2id": "$argon2id$v=19$m=999999999,t=2,p=1$abc$def"},
        {"argon2id": "not-a-hash"},
        {"extra": "unsupported"},
    ],
)
def test_invalid_records_fail_closed_without_becoming_plaintext(change):
    record = {"version": 1, "argon2id": "invalid"} | change
    assert not passwords.password_matches("test", record)
    assert not passwords.password_matches(record, record)


@pytest.mark.parametrize("field", [4, 5], ids=["salt", "checksum"])
def test_noncanonical_hash_encoding_is_rejected(field):
    record = passwords.hash_password("test-password")
    parts = record["argon2id"].split("$")
    # B has nonzero unused trailing bits in both supported field lengths.
    parts[field] = parts[field][:-1] + "B"
    record["argon2id"] = "$".join(parts)
    assert not passwords.is_password_hash(record)
    assert not passwords.password_matches("test-password", record)


def test_local_authentication_accepts_hashes_and_binds_sessions_to_rotations():
    security = {"admin_password": passwords.hash_password("test-password")}
    config = {"repeater": {"security": security}}
    service = LocalAuthentication(config)
    assert service.configured
    assert service.authenticate("admin", "test-password", "test-peer").authenticated
    assert not service.authenticate("admin", "wrong", "test-peer").authenticated
    original = admin_credential_state(config)
    security["admin_password"] = passwords.hash_password("new-password")
    assert admin_credential_state(config) != original
    security["admin_password"] = copy.deepcopy(security["admin_password"])
    assert admin_credential_state(config) is not None


@pytest.mark.asyncio
async def test_cancelled_password_work_keeps_admission_closed_until_worker_finishes():
    entered, release = threading.Event(), threading.Event()

    def blocking_job():
        entered.set()
        release.wait(5)
        return True

    task = asyncio.create_task(passwords.run_password_job(blocking_job))
    try:
        for _ in range(100):
            if entered.is_set():
                break
            await asyncio.sleep(0.005)
        assert entered.is_set()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        with pytest.raises(passwords.PasswordBusy):
            await passwords.run_password_job(lambda: False)
    finally:
        release.set()
    for _ in range(100):
        try:
            assert await passwords.run_password_job(lambda: True)
            break
        except passwords.PasswordBusy:
            await asyncio.sleep(0.005)
    else:
        pytest.fail("worker admission did not reopen")


@pytest.mark.asyncio
async def test_password_worker_is_joined_at_shutdown_and_can_restart():
    assert await passwords.run_password_job(lambda: True)
    await passwords.close_password_worker()
    assert not any(thread.name.startswith("password-check_") for thread in threading.enumerate())
    assert await passwords.run_password_job(lambda: True)
    await passwords.close_password_worker()


@pytest.mark.asyncio
async def test_async_acl_verifies_without_holding_radio_loop_or_acl_lock(monkeypatch):
    import time
    import repeater.handler_helpers.acl as acl_module

    acl = ACL(
        admin_password=passwords.hash_password("test-admin"),
        ro_password=passwords.hash_password("test-ro"),
    )
    real_matches = acl_module.password_matches
    entered, release = threading.Event(), threading.Event()

    def delayed_matches(*args):
        entered.set()
        assert release.wait(3)
        return real_matches(*args)

    monkeypatch.setattr(acl_module, "password_matches", delayed_matches)
    client = Identity(LocalIdentity().get_public_key())
    task = asyncio.create_task(
        acl.authenticate_client_async(client, b"x" * 32, "test-ro", int(time.time()))
    )
    try:
        for _ in range(100):
            if entered.is_set():
                break
            await asyncio.sleep(0.005)
        assert entered.is_set()
        # A status/refresh operation on the radio loop must not wait for Argon2.
        acl.update_settings(
            32, passwords.hash_password("new-admin"), "", False, ro_password="new-ro"
        )
    finally:
        release.set()
    assert await task == (False, 0)  # the verified credential changed meanwhile
