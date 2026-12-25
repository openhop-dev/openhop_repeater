"""MeshCore 1.19 ACL: read-only password, shared logins, eviction order."""

from unittest.mock import MagicMock

import pytest
from openhop_core import LocalIdentity
from openhop_core.protocol import Identity

from repeater.data_acquisition.sqlite_handler import SQLiteHandler
from repeater.handler_helpers.acl import (
    ACL,
    PERM_ACL_ADMIN,
    PERM_ACL_GUEST,
    PERM_ACL_READ_ONLY,
    PERM_ACL_READ_WRITE,
)

ROOM = {
    "type": "room_server",
    "settings": {"admin_password": "adminpw", "guest_password": "guestpw"},
}


@pytest.fixture
def db(tmp_path):
    return SQLiteHandler(tmp_path)


def _acl(db=None, local=None, **kwargs):
    kwargs.setdefault("max_clients", 10)
    kwargs.setdefault("admin_password", "adminpw")
    kwargs.setdefault("guest_password", "guestpw")
    kwargs.setdefault("ro_password", "ropw")
    return ACL(
        store=db,
        local_identity=local or LocalIdentity(),
        identity_label="repeater",
        **kwargs,
    )


def _login(acl, client, password, timestamp, config=None):
    return acl.authenticate_client(
        client_identity=Identity(client.get_public_key()),
        shared_secret=b"s" * 32,
        password=password,
        timestamp=timestamp,
        target_identity_config=config,
    )


def _client(acl, ident):
    return acl.get_client(ident.get_public_key())


def test_read_only_password_logs_in_read_only_and_is_never_stored(db):
    local, peer = LocalIdentity(), LocalIdentity()
    acl = _acl(db, local)
    assert _login(acl, peer, "ropw", 1) == (True, PERM_ACL_READ_ONLY)
    assert _client(acl, peer).shared_login is True
    assert not acl.is_persisted(peer.get_public_key())
    assert _acl(db, local).load() == 0


def test_login_order_is_admin_then_read_only_then_guest():
    acl = _acl(admin_password="same", ro_password="same", guest_password="same")
    assert _login(acl, LocalIdentity(), "same", 1) == (True, PERM_ACL_ADMIN)
    acl = _acl(ro_password="same", guest_password="same")
    assert _login(acl, LocalIdentity(), "same", 1) == (True, PERM_ACL_READ_ONLY)


@pytest.mark.parametrize("stored", [None, ""])
def test_unset_passwords_match_nothing_and_keep_blank_guest_login(stored):
    acl = _acl(admin_password=stored, guest_password=stored, ro_password=stored)
    assert _login(acl, LocalIdentity(), "ropw", 1) == (False, 0)
    assert _login(acl, LocalIdentity(), "", 1) == (True, PERM_ACL_GUEST)


@pytest.mark.parametrize(
    "field, room, role",
    [
        ("admin_password", False, PERM_ACL_ADMIN),
        ("ro_password", False, PERM_ACL_READ_ONLY),
        ("guest_password", False, PERM_ACL_GUEST),
        ("admin_password", True, PERM_ACL_ADMIN),
        ("guest_password", True, PERM_ACL_READ_WRITE),
    ],
)
def test_non_ascii_login_passwords(field, room, role):
    password = "mot-de-pässé"
    acl = _acl(**{field: password}, allow_read_only=False)
    config = {**ROOM, "settings": {**ROOM["settings"], field: password}} if room else None
    assert _login(acl, LocalIdentity(), "mot-de-passe", 1, config) == (False, 0)
    assert _login(acl, LocalIdentity(), password, 1, config) == (True, role)


def test_a_long_read_only_password_matches_what_a_companion_sends():
    """[fails pre-fix] Companions send at most 15 bytes of password."""
    acl = _acl(ro_password="0123456789abcdefXYZ")
    assert _login(acl, LocalIdentity(), "0123456789abcde", 1) == (True, PERM_ACL_READ_ONLY)
    acl.update_settings(10, "adminpw", "guestpw", False, ro_password="ABCDEFGHIJKLMNOPQ")
    assert _login(acl, LocalIdentity(), "ABCDEFGHIJKLMNO", 2) == (True, PERM_ACL_READ_ONLY)


def test_long_repeater_admin_and_guest_passwords_match_what_a_companion_sends():
    """[fails pre-fix] MeshCore truncates admin/guest passwords to 15 UTF-8 bytes."""
    acl = _acl(
        admin_password="admin0123456789EXTRA",
        guest_password="guest0123456789EXTRA",
    )
    assert _login(acl, LocalIdentity(), "admin0123456789", 1) == (True, PERM_ACL_ADMIN)
    assert _login(acl, LocalIdentity(), "guest0123456789", 2) == (True, PERM_ACL_GUEST)
    acl.update_settings(10, "ABCDEFGHIJKLMNO_admin", "ABCDEFGHIJKLMNO_guest", False)
    assert _login(acl, LocalIdentity(), "ABCDEFGHIJKLMNO", 3) == (True, PERM_ACL_ADMIN)
    acl.update_settings(10, "replaced_admin_pw", "PQRST0123456789_guest", False)
    assert _login(acl, LocalIdentity(), "PQRST0123456789", 4) == (True, PERM_ACL_GUEST)


def test_long_room_server_admin_and_guest_passwords_match_what_a_companion_sends():
    """[fails pre-fix] Room settings passwords are truncated on the wire too."""
    config = {
        "type": "room_server",
        "settings": {
            "admin_password": "admin0123456789EXTRA",
            "guest_password": "guest0123456789EXTRA",
        },
    }
    acl = _acl(admin_password="unused", guest_password="unused")
    assert _login(acl, LocalIdentity(), "admin0123456789", 1, config) == (True, PERM_ACL_ADMIN)
    assert _login(acl, LocalIdentity(), "guest0123456789", 2, config) == (
        True,
        PERM_ACL_READ_WRITE,
    )
    assert _login(acl, LocalIdentity(), "adminpw", 3, ROOM) == (True, PERM_ACL_ADMIN)


def test_rooms_have_no_read_only_password():
    acl = _acl(ro_password="ropw")
    assert _login(acl, LocalIdentity(), "ropw", 1, ROOM) == (False, 0)
    ok, perms = _login(acl, LocalIdentity(), "guestpw", 1, ROOM)
    assert (ok, perms) == (True, PERM_ACL_READ_WRITE)


def test_a_shared_login_keeps_a_saved_entrys_permissions(db):
    local, peer = LocalIdentity(), LocalIdentity()
    acl = _acl(db, local)
    assert acl.apply_permissions(peer.get_public_key(), PERM_ACL_READ_WRITE)
    assert _login(acl, peer, "ropw", 1) == (True, PERM_ACL_READ_WRITE)
    assert _login(acl, peer, "guestpw", 2) == (True, PERM_ACL_READ_WRITE)
    assert _client(acl, peer).shared_login is False
    assert _acl(db, local).load() == 1


def test_a_shared_login_by_a_saved_entry_writes_nothing(db):
    """firmware marks contacts dirty only after an admin login."""
    local, peer = LocalIdentity(), LocalIdentity()
    acl = _acl(db, local)
    assert acl.apply_permissions(peer.get_public_key(), PERM_ACL_READ_WRITE)
    store = MagicMock(wraps=db)
    acl._store = store
    assert _login(acl, peer, "ropw", 5) == (True, PERM_ACL_READ_WRITE)
    store.upsert_acl_entry.assert_not_called()
    store.delete_acl_entry.assert_not_called()
    store.touch_acl_login.assert_not_called()
    assert _login(acl, peer, "adminpw", 6) == (True, PERM_ACL_ADMIN)
    store.upsert_acl_entry.assert_called_once()


def test_a_shared_session_changes_role_with_the_next_shared_login():
    acl = _acl()
    peer = LocalIdentity()
    assert _login(acl, peer, "guestpw", 1) == (True, PERM_ACL_GUEST)
    assert _login(acl, peer, "ropw", 2) == (True, PERM_ACL_READ_ONLY)
    assert _client(acl, peer).shared_login is True


def test_setperm_promotes_a_shared_session_to_a_saved_grant(db):
    local, peer = LocalIdentity(), LocalIdentity()
    acl = _acl(db, local)
    _login(acl, peer, "ropw", 1)
    assert acl.apply_permissions(peer.get_public_key(), PERM_ACL_READ_ONLY)
    assert _client(acl, peer).shared_login is False
    restarted = _acl(db, local)
    assert restarted.load() == 1
    assert _client(restarted, peer).permissions == PERM_ACL_READ_ONLY


def test_a_failed_setperm_leaves_a_shared_session_shared(db):
    local, peer = LocalIdentity(), LocalIdentity()
    acl = _acl(db, local)
    _login(acl, peer, "ropw", 1)
    db.upsert_acl_entry = MagicMock(side_effect=RuntimeError("disk full"))
    with pytest.raises(Exception):
        acl.apply_permissions(peer.get_public_key(), PERM_ACL_READ_WRITE)
    assert _client(acl, peer).shared_login is True
    assert _client(acl, peer).permissions == PERM_ACL_READ_ONLY


def test_an_admin_login_saves_a_shared_session(db):
    local, peer = LocalIdentity(), LocalIdentity()
    acl = _acl(db, local)
    _login(acl, peer, "guestpw", 1)
    assert _login(acl, peer, "adminpw", 2) == (True, PERM_ACL_ADMIN)
    assert _client(acl, peer).shared_login is False
    assert acl.is_persisted(peer.get_public_key())


def test_blank_login_with_no_guest_password_is_a_shared_guest():
    acl = _acl(guest_password="", allow_read_only=False)
    peer = LocalIdentity()
    assert _login(acl, peer, "", 1) == (True, PERM_ACL_GUEST)
    assert _client(acl, peer).shared_login is True


def test_full_table_evicts_the_oldest_unsaved_entry_first():
    acl = _acl(max_clients=3)
    saved, old_shared, new_shared = (LocalIdentity() for _ in range(3))
    acl.apply_permissions(saved.get_public_key(), PERM_ACL_READ_WRITE)
    _login(acl, old_shared, "guestpw", 1)
    _login(acl, new_shared, "ropw", 1)
    _client(acl, saved).last_activity = 1  # least active, but saved
    _client(acl, old_shared).last_activity = 10
    _client(acl, new_shared).last_activity = 20

    newcomer = LocalIdentity()
    assert _login(acl, newcomer, "adminpw", 1) == (True, PERM_ACL_ADMIN)
    assert _client(acl, old_shared) is None
    assert _client(acl, saved) is not None
    assert _client(acl, new_shared) is not None


def test_a_shared_login_never_evicts_a_saved_entry():
    acl = _acl(max_clients=1)
    saved = LocalIdentity()
    acl.apply_permissions(saved.get_public_key(), PERM_ACL_READ_ONLY)
    assert _login(acl, LocalIdentity(), "ropw", 1) == (False, 0)
    assert _login(acl, LocalIdentity(), "guestpw", 1) == (False, 0)
    assert _client(acl, saved) is not None


def test_an_admin_login_evicts_a_saved_non_admin_when_none_is_unsaved():
    acl = _acl(max_clients=1)
    saved = LocalIdentity()
    acl.apply_permissions(saved.get_public_key(), PERM_ACL_READ_ONLY)
    assert _login(acl, LocalIdentity(), "adminpw", 1) == (True, PERM_ACL_ADMIN)
    assert _client(acl, saved) is None


def test_a_shared_login_evicts_another_shared_session():
    acl = _acl(max_clients=1)
    first, second = LocalIdentity(), LocalIdentity()
    _login(acl, first, "ropw", 1)
    assert _login(acl, second, "guestpw", 1) == (True, PERM_ACL_GUEST)
    assert _client(acl, first) is None


def test_a_reload_gives_a_shared_session_its_stored_grant(db):
    local, peer = LocalIdentity(), LocalIdentity()
    acl = _acl(db, local)
    acl.apply_permissions(peer.get_public_key(), PERM_ACL_ADMIN)

    real_load = db.load_acl_entries
    db.load_acl_entries = MagicMock(side_effect=RuntimeError("busy"))
    joined = _acl(db, local)
    joined.load()  # store unreadable: the peer joins as a shared session
    assert _login(joined, peer, "ropw", 1) == (True, PERM_ACL_READ_ONLY)
    assert _client(joined, peer).shared_login is True
    db.load_acl_entries = real_load
    joined.load()
    assert _client(joined, peer).permissions == PERM_ACL_ADMIN
    assert _client(joined, peer).shared_login is False
    assert joined.is_persisted(peer.get_public_key())


def test_update_settings_sets_and_clears_the_read_only_password():
    acl = _acl(ro_password="")
    acl.update_settings(10, "adminpw", "guestpw", False, ro_password="newro")
    assert _login(acl, LocalIdentity(), "newro", 1) == (True, PERM_ACL_READ_ONLY)
    acl.update_settings(10, "adminpw", "guestpw", False)
    assert _login(acl, LocalIdentity(), "newro", 2) == (False, 0)
