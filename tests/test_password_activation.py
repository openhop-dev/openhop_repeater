"""Authoritative dashboard preflight uses real credential files and commits."""

import copy
import io
import json
import os
from types import SimpleNamespace

import cherrypy
import pytest
import yaml
from openhop_core.node.handlers.login_server import LoginServerHandler

from repeater.authentication import admin_credential_state, LocalAuthentication
from repeater.config_manager import ConfigManager
from repeater.passwords import is_password_hash, password_matches
from repeater.web.api_endpoints import APIEndpoints
from repeater.web.auth.jwt_handler import JWTHandler


@pytest.fixture
def environment(tmp_path, monkeypatch):
    config = {
        "repeater": {
            "node_name": "test",
            "security": {
                "admin_password": "test-admin",
                "guest_password": "test-guest",
                "ro_password": "",
                "hash_passwords": False,
                "jwt_secret": "synthetic-signing-key-with-32-bytes",
            },
        },
        "radio_type": "none",
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config))
    manager = ConfigManager(str(path), config)
    handler = JWTHandler(
        config["repeater"]["security"]["jwt_secret"],
        credential_state=lambda: admin_credential_state(config),
    )
    token = handler.create_jwt("admin", "preflight-test")
    monkeypatch.setitem(cherrypy.config, "jwt_handler", handler)
    monkeypatch.setitem(
        cherrypy.config, "token_manager", SimpleNamespace(verify_token=lambda _: None)
    )
    monkeypatch.setattr(
        cherrypy,
        "request",
        SimpleNamespace(
            method="GET",
            headers={"Authorization": "Bearer " + token},
            params={},
            body=io.BytesIO(),
            user=None,
        ),
    )
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(status=200, headers={}))
    api = APIEndpoints(config=config, config_path=str(path))
    api.config_manager = manager
    return SimpleNamespace(
        config=config, path=path, manager=manager, api=api, jwt=handler, token=token
    )


def call(env, method="GET", body=None):
    cherrypy.request.method = method
    cherrypy.request.body = io.BytesIO(json.dumps(body or {}).encode())
    return env.api.password_storage()


def test_preview_checks_all_credentials_without_writing_or_leaking(environment):
    env = environment
    before, runtime = env.path.read_bytes(), copy.deepcopy(env.config)
    result = call(env)
    data = result["data"]
    assert data["can_enable"] is True
    assert all(check["passed"] is True for check in data["checks"])
    assert {item["path"]: item["utf8_bytes"] for item in data["credentials"]} == {
        "repeater.security.admin_password": 10,
        "repeater.security.guest_password": 10,
        "repeater.security.ro_password": 0,
    }
    assert env.path.read_bytes() == before and env.config == runtime
    assert list(env.path.parent.iterdir()) == [env.path]
    assert "test-admin" not in json.dumps(result) and "$argon2" not in json.dumps(result)
    assert "plaintext_backups" in data["warnings"]


@pytest.mark.parametrize("value", ["x" * 16, "ü" * 8])
def test_overlong_existing_password_blocks_preview_and_direct_enable(environment, value):
    env = environment
    env.config["repeater"]["security"]["guest_password"] = value
    env.path.write_text(yaml.safe_dump(env.config))
    before = env.path.read_bytes()
    assert call(env)["data"]["can_enable"] is False
    result = call(env, "POST", {"acknowledge_backups": True})
    assert result["success"] is False
    assert env.path.read_bytes() == before
    assert env.config["repeater"]["security"]["hash_passwords"] is False


def test_room_wire_limit_is_also_a_blocker(environment):
    env = environment
    env.config["identities"] = {
        "room_servers": [
            {"name": "room", "identity_key": "01" * 32, "settings": {"admin_password": "ü" * 8}}
        ]
    }
    env.path.write_text(yaml.safe_dump(env.config))
    result = call(env, "POST", {"acknowledge_backups": True})
    assert not result["success"]
    assert any(
        error["path"] == "identities.room_servers[0].settings.admin_password"
        for error in result["data"]["errors"]
    )
    assert not env.config["repeater"]["security"]["hash_passwords"]


def test_backup_acknowledgement_is_enforced_by_server(environment):
    env = environment
    before = env.path.read_bytes()
    result = call(env, "POST", {"acknowledge_backups": False})
    assert not result["success"] and result["error_code"] == "backup_acknowledgement_required"
    assert env.path.read_bytes() == before


def test_enable_repeats_checks_after_a_successful_preview(environment):
    env = environment
    assert call(env)["data"]["can_enable"]
    saved = yaml.safe_load(env.path.read_text())
    saved["repeater"]["security"]["guest_password"] = "x" * 16
    env.path.write_text(yaml.safe_dump(saved))
    before = env.path.read_bytes()
    assert not call(env, "POST", {"acknowledge_backups": True})["success"]
    assert (
        env.path.read_bytes() == before and not env.config["repeater"]["security"]["hash_passwords"]
    )


def test_unsupported_core_blocks_enable(environment, monkeypatch):
    env = environment
    monkeypatch.setattr(LoginServerHandler, "SUPPORTS_ASYNC_AUTH", False)
    before = env.path.read_bytes()
    result = call(env, "POST", {"acknowledge_backups": True})
    assert not result["success"] and env.path.read_bytes() == before
    assert any(error["code"] == "core_upgrade_required" for error in result["data"]["errors"])


def test_actual_directory_write_failure_blocks_without_changes(environment):
    if os.geteuid() == 0:
        pytest.skip("root bypasses directory mode restrictions")
    env = environment
    before = env.path.read_bytes()
    env.path.parent.chmod(0o500)
    try:
        result = call(env, "POST", {"acknowledge_backups": True})
        assert not result["success"]
        assert (
            env.path.read_bytes() == before
            and not env.config["repeater"]["security"]["hash_passwords"]
        )
    finally:
        env.path.parent.chmod(0o700)


def test_final_write_failure_does_not_enable_runtime_or_disk(environment, monkeypatch):
    env = environment
    before = env.path.read_bytes()
    original = os.replace

    def fail_config(source, target):
        if str(target) == str(env.path):
            raise OSError("synthetic write failure")
        return original(source, target)

    monkeypatch.setattr(os, "replace", fail_config)
    result = call(env, "POST", {"acknowledge_backups": True})
    assert not result["success"]
    assert (
        env.path.read_bytes() == before and not env.config["repeater"]["security"]["hash_passwords"]
    )


def test_success_commits_hashes_and_invalidates_the_previous_session(environment):
    env = environment
    result = call(env, "POST", {"acknowledge_backups": True})
    assert result["success"] and result["data"]["sign_in_required"]
    saved = yaml.safe_load(env.path.read_text())
    assert saved["repeater"]["security"]["hash_passwords"] is True
    assert is_password_hash(saved["repeater"]["security"]["admin_password"])
    assert is_password_hash(env.config["repeater"]["security"]["admin_password"])
    assert env.jwt.verify_jwt(env.token) is None
    assert (
        LocalAuthentication(env.config)
        .authenticate("admin", "test-admin", "test-peer")
        .authenticated
    )
    assert password_matches("test-guest", saved["repeater"]["security"]["guest_password"])
    assert saved["repeater"]["security"]["ro_password"] == ""


def test_api_keys_and_query_jwts_cannot_activate(environment):
    env = environment
    cherrypy.request.headers = {"X-API-Key": "synthetic-api-key"}
    cherrypy.config["token_manager"] = SimpleNamespace(
        verify_token=lambda _: {"id": "test", "name": "api"}
    )
    before = env.path.read_bytes()
    result = call(env, "POST", {"acknowledge_backups": True})
    assert not result["success"] and cherrypy.response.status == 403
    assert env.path.read_bytes() == before
    cherrypy.request.headers = {}
    cherrypy.request.params = {"token": env.token}
    result = call(env)
    assert not result["success"] and cherrypy.response.status == 403


def test_preview_and_activation_with_separate_credentials_file(environment):
    env = environment
    env.config["repeater"]["security"]["credentials_file"] = "passwords.yaml"
    assert env.manager.save_to_file()
    store = env.path.parent / "passwords.yaml"
    before = {p: p.read_bytes() for p in (env.path, store)}
    assert call(env)["data"]["can_enable"]
    assert all(p.read_bytes() == data for p, data in before.items())
    assert call(env, "POST", {"acknowledge_backups": True})["success"]
    assert "test-admin" not in store.read_text()
    saved = yaml.safe_load(env.path.read_text())
    assert "admin_password" not in saved["repeater"]["security"]
    from repeater.credential_store import saved_credentials

    assert password_matches(
        "test-admin", saved_credentials(env.path)["repeater"]["security"]["admin_password"]
    )


def test_role_conflicts_cannot_be_enabled(environment):
    env = environment
    env.config["repeater"]["security"]["guest_password"] = "test-admin"
    env.path.write_text(yaml.safe_dump(env.config))
    before = env.path.read_bytes()
    result = call(env, "POST", {"acknowledge_backups": True})
    assert not result["success"]
    assert result["data"]["errors"][0]["code"] == "password_conflict"
    assert env.path.read_bytes() == before


def test_missing_legacy_flag_matches_runtime_default(environment):
    env = environment
    saved = copy.deepcopy(env.config)
    del saved["repeater"]["security"]["hash_passwords"]
    env.path.write_text(yaml.safe_dump(saved))
    assert call(env)["data"]["can_enable"]


def test_live_repeater_and_room_acls_are_refreshed_without_radio_work(environment):
    from repeater.handler_helpers.login import LoginHelper
    from repeater.handler_helpers.acl import ACL

    env = environment
    env.config["identities"] = {
        "room_servers": [
            {
                "name": "room",
                "identity_key": "01" * 32,
                "settings": {"admin_password": "room-admin", "guest_password": "room-guest"},
            }
        ]
    }
    env.path.write_text(yaml.safe_dump(env.config))
    # Construct only the real ACL-refresh portion; no radios or network traffic.
    helper = object.__new__(LoginHelper)
    helper.config = env.config
    helper._repeater_acl = ACL(8, "test-admin", "test-guest", False)
    room = ACL(8, "room-admin", "room-guest", False)
    helper.acls_by_name = {"test": helper._repeater_acl, "room": room}
    env.manager.daemon = SimpleNamespace(login_helper=helper, config=env.config)
    result = call(env, "POST", {"acknowledge_backups": True})
    assert result["success"] and not result["data"]["restart_required"]
    assert is_password_hash(helper._repeater_acl.admin_password)
    assert is_password_hash(room.admin_password)
    assert password_matches("room-guest", room.guest_password)


def test_missing_live_authentication_blocks_before_commit(environment):
    env = environment
    env.manager.daemon = SimpleNamespace(login_helper=None)
    before = env.path.read_bytes()
    result = call(env, "POST", {"acknowledge_backups": True})
    assert not result["success"] and env.path.read_bytes() == before
    assert result["data"]["errors"][0]["code"] == "live_authentication_unavailable"


def test_stale_owner_is_rechecked_under_the_write_lock(environment, monkeypatch):
    env = environment
    verify = env.jwt.verify_jwt
    calls = 0

    def expires_after_middleware(token):
        nonlocal calls
        calls += 1
        return verify(token) if calls == 1 else None

    monkeypatch.setattr(env.jwt, "verify_jwt", expires_after_middleware)
    before = env.path.read_bytes()
    result = call(env, "POST", {"acknowledge_backups": True})
    assert not result["success"] and cherrypy.response.status == 403
    assert env.path.read_bytes() == before


def test_detached_live_room_blocks_migration(environment):
    env = environment
    env.config["identities"] = {
        "room_servers": [
            {
                "name": "room",
                "identity_key": "01" * 32,
                "settings": {"admin_password": "room-admin"},
            }
        ]
    }
    env.path.write_text(yaml.safe_dump(env.config))
    helper = SimpleNamespace(
        _repeater_acl=SimpleNamespace(detached=False),
        acls_by_name={"room": SimpleNamespace(detached=True)},
        refresh_repeater_security=lambda _: True,
        refresh_room_security=lambda *_: False,
    )
    env.manager.daemon = SimpleNamespace(login_helper=helper)
    before = env.path.read_bytes()
    result = call(env, "POST", {"acknowledge_backups": True})
    assert not result["success"] and env.path.read_bytes() == before


@pytest.mark.parametrize("field,value", [("name", "renamed-room"), ("identity_key", "02" * 32)])
def test_changed_room_mapping_cannot_leave_live_credentials_behind(environment, field, value):
    env = environment
    env.config["identities"] = {
        "room_servers": [
            {
                "name": "room",
                "identity_key": "01" * 32,
                "settings": {"admin_password": "room-admin"},
            }
        ]
    }
    saved = copy.deepcopy(env.config)
    saved["identities"]["room_servers"][0][field] = value
    env.path.write_text(yaml.safe_dump(saved))
    before = env.path.read_bytes()
    result = call(env, "POST", {"acknowledge_backups": True})
    assert not result["success"] and env.path.read_bytes() == before
    assert result["data"]["errors"][0]["code"] == "configuration_changed"


def test_enabling_with_existing_admin_hash_still_revokes_old_sessions(environment):
    from repeater.passwords import hash_password

    env = environment
    env.config["repeater"]["security"]["admin_password"] = hash_password("test-admin")
    env.path.write_text(yaml.safe_dump(env.config))
    env.token = env.jwt.create_jwt("admin", "preflight-test")
    cherrypy.request.headers = {"Authorization": "Bearer " + env.token}
    state = admin_credential_state(env.config)
    result = call(env, "POST", {"acknowledge_backups": True})
    assert result["success"]
    assert env.jwt.verify_jwt(env.token) is None
    assert admin_credential_state(env.config) != state
    assert (
        LocalAuthentication(env.config)
        .authenticate("admin", "test-admin", "test-peer")
        .authenticated
    )
