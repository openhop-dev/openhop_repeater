"""Owner authority is a password-derived header Web JWT bound to the admin credential.

These regressions run without the optional MCP SDK: API keys must never become
owner sessions, and a committed password change must end every Web JWT and MCP
agent token for good, even when MCP is disabled and the password is changed back.
"""

import copy
import io
import json
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import cherrypy
import pytest
import yaml

from repeater.authentication import (
    CREDENTIAL_EPOCH_KEY,
    LocalAuthentication,
    admin_credential_state,
)
from repeater.config_manager import ConfigManager, _CONFIG_WRITE_LOCK
from repeater.handler_helpers.mesh_cli import MeshCLI
from repeater.mcp.tokens import MCPTokenStore
from repeater.web.api_endpoints import APIEndpoints
from repeater.web.auth.jwt_handler import JWTHandler
from repeater.web.auth.middleware import is_owner_session
from repeater.web.auth_endpoints import AuthEndpoints, _LoginThrottle

SECRET = "synthetic-jwt-secret-with-32-bytes!!"
RESOURCE = "http://192.168.1.10:8001/mcp"
OLD, NEW = "synthetic-old", "synthetic-new"


def _config(password=OLD):
    return {
        "setup_completed": True,
        "repeater": {
            "node_name": "boundary fixture",
            "security": {"admin_password": password, "jwt_secret": SECRET},
        },
        "mcp": {"enabled": False},
    }


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Real config file, ConfigManager, bound JWT handler and auth endpoints."""
    config = _config()
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    manager = ConfigManager(str(path), config)
    handler = JWTHandler(SECRET, credential_state=lambda: admin_credential_state(config))
    api_keys = SimpleNamespace(
        verify_token=lambda key: {"id": 7, "name": "tok"} if key == "synthetic-api-key" else None
    )
    auth = AuthEndpoints(config, handler, api_keys, manager, login_throttle=_LoginThrottle())
    response = SimpleNamespace(status=200, headers={})
    monkeypatch.setattr(cherrypy, "response", response, raising=False)
    monkeypatch.setattr(
        cherrypy, "config", {"jwt_handler": handler, "token_manager": api_keys}, raising=False
    )

    def call(endpoint, body=None, **headers):
        response.status = 200
        request = SimpleNamespace(
            method="POST",
            headers=headers,
            body=io.BytesIO(json.dumps(body or {}).encode()),
            path_info="/auth",
            params={},
            user=None,
        )
        monkeypatch.setattr(cherrypy, "request", request, raising=False)
        return json.loads(getattr(auth, endpoint)().decode()), response.status

    def login(password):
        return call("login", {"username": "admin", "password": password, "client_id": "client-a"})

    def change(current, new, token):
        return call(
            "change_password",
            {"current_password": current, "new_password": new},
            Authorization="Bearer " + token,
        )

    return SimpleNamespace(
        config=config,
        path=path,
        manager=manager,
        handler=handler,
        call=call,
        login=login,
        change=change,
        saved=lambda: yaml.safe_load(path.read_text(encoding="utf-8")),
    )


def _epoch(config):
    return config["repeater"]["security"].get(CREDENTIAL_EPOCH_KEY)


# --- Web JWTs are bound to the admin credential state ---------------------------------


def test_jwt_without_a_credential_source_keeps_its_original_contract():
    handler = JWTHandler(SECRET)
    payload = handler.verify_jwt(handler.create_jwt("admin", "client-1"))
    assert payload["sub"] == "admin" and "cred" not in payload


def test_bound_jwt_dies_with_the_credential_state_it_was_issued_under():
    config = _config()
    security = config["repeater"]["security"]
    handler = JWTHandler(SECRET, credential_state=lambda: admin_credential_state(config))
    token = handler.create_jwt("admin", "client-1")
    assert handler.verify_jwt(token)["sub"] == "admin"

    security["admin_password"] = NEW
    assert handler.verify_jwt(token) is None

    # The same password under a later epoch is a different credential state.
    security["admin_password"] = OLD
    security[CREDENTIAL_EPOCH_KEY] = "1" * 64
    assert handler.verify_jwt(token) is None
    assert handler.verify_jwt(handler.create_jwt("admin", "client-1"))

    for unavailable in (None, "", 12345):
        security["admin_password"] = unavailable
        assert handler.verify_jwt(token) is None


def test_bound_handler_rejects_tokens_without_or_with_a_forged_binding():
    config = _config()
    bound = JWTHandler(SECRET, credential_state=lambda: admin_credential_state(config))
    # Correctly signed, but minted with no credential binding at all.
    assert bound.verify_jwt(JWTHandler(SECRET).create_jwt("admin", "client-1")) is None
    # A binding computed under another signing secret does not transfer.
    foreign = JWTHandler("another-secret-with-32-bytes-long!!", credential_state=lambda: OLD)
    assert bound.verify_jwt(foreign.create_jwt("admin", "client-1")) is None

    def broken():
        raise RuntimeError("credential source unavailable")

    assert (
        JWTHandler(SECRET, credential_state=broken).verify_jwt(bound.create_jwt("a", "c")) is None
    )


def test_token_minted_with_no_admin_credential_ends_when_one_is_set():
    config = _config(None)
    handler = JWTHandler(SECRET, credential_state=lambda: admin_credential_state(config))
    token = handler.create_jwt("admin", "client-1")
    assert handler.verify_jwt(token)
    config["repeater"]["security"]["admin_password"] = OLD
    assert handler.verify_jwt(token) is None
    # A session issued under a password is not valid in the unset state either.
    session = handler.create_jwt("admin", "client-1")
    config["repeater"]["security"]["admin_password"] = None
    assert handler.verify_jwt(session) is None


def test_credential_state_is_the_bare_password_until_the_first_rotation():
    assert admin_credential_state(_config()) == OLD
    rotated = _config()
    rotated["repeater"]["security"][CREDENTIAL_EPOCH_KEY] = "e" * 64
    assert admin_credential_state(rotated) not in (None, OLD)
    assert admin_credential_state(rotated) != admin_credential_state(_config())
    for invalid in ({}, {"repeater": None}, {"repeater": {"security": []}}, None, _config("")):
        assert admin_credential_state(invalid) is None


# --- /auth/refresh only extends an existing Web session -------------------------------


def test_api_key_cannot_mint_a_web_jwt_through_refresh(env):
    create = Mock(wraps=env.handler.create_jwt)
    env.handler.create_jwt = create
    out, status = env.call("refresh", {"client_id": "z"}, **{"X-API-Key": "synthetic-api-key"})
    assert status == 401 and out["success"] is False and "token" not in out
    # A valid API key next to a bad bearer token does not rescue the request.
    out, status = env.call(
        "refresh",
        {"client_id": "z"},
        Authorization="Bearer not-a-session",
        **{"X-API-Key": "synthetic-api-key"},
    )
    assert status == 401 and out["success"] is False and "token" not in out
    create.assert_not_called()


def test_refresh_extends_a_session_into_another_bound_owner_jwt(env):
    token = env.login(OLD)[0]["token"]
    out, status = env.call("refresh", {"client_id": "client-a"}, Authorization="Bearer " + token)
    assert status == 200 and out["success"] is True
    assert env.handler.verify_jwt(out["token"])["client_id"] == "client-a"


# --- A committed password change ends every Web session -------------------------------


def test_password_change_invalidates_issued_jwts_and_blocks_their_refresh(env):
    token = env.login(OLD)[0]["token"]
    assert _epoch(env.config) is None

    out, status = env.change(OLD, NEW, token)
    assert status == 200 and out["success"] is True
    first_epoch = _epoch(env.config)
    assert first_epoch and _epoch(env.saved()) == first_epoch
    assert env.saved()["repeater"]["security"]["admin_password"] == NEW

    assert env.handler.verify_jwt(token) is None
    out, status = env.call("refresh", {"client_id": "client-a"}, Authorization="Bearer " + token)
    assert status == 401 and "token" not in out
    out, status = env.change(NEW, "another-password", token)
    assert status == 401 and env.config["repeater"]["security"]["admin_password"] == NEW

    # Changing back to the original password does not revive the original session.
    second = env.login(NEW)[0]["token"]
    out, status = env.change(NEW, OLD, second)
    assert status == 200 and out["success"] is True
    assert _epoch(env.config) not in (None, first_epoch)
    assert env.handler.verify_jwt(token) is None
    assert env.handler.verify_jwt(second) is None
    assert env.handler.verify_jwt(env.login(OLD)[0]["token"])


def test_failed_password_save_keeps_the_old_password_and_sessions(env, monkeypatch):
    token = env.login(OLD)[0]["token"]
    disk = env.path.read_bytes()
    # Both Web and CLI password changes now stage a private candidate.
    monkeypatch.setattr(env.manager, "_persist_config", Mock(return_value=False))
    out, status = env.change(OLD, NEW, token)
    assert status == 500 and out["success"] is False
    assert env.config["repeater"]["security"]["admin_password"] == OLD
    assert env.path.read_bytes() == disk
    assert env.handler.verify_jwt(token)
    assert LocalAuthentication(env.config).authenticate("admin", OLD, "203.0.113.9").authenticated


# --- ConfigManager owns the durable epoch ---------------------------------------------


def test_unrelated_saves_never_add_or_change_an_epoch(env):
    security = env.config["repeater"]["security"]
    assert env.manager.update_and_save({"repeater": {"node_name": "renamed"}}, live_update=False)[
        "saved"
    ]
    assert env.manager.save_to_file()
    assert _epoch(env.config) is None and _epoch(env.saved()) is None

    security["admin_password"] = NEW
    assert env.manager.save_to_file()
    epoch = _epoch(env.config)
    assert env.manager.update_and_save({"repeater": {"node_name": "again"}}, live_update=False)[
        "saved"
    ]
    assert env.manager.save_to_file()
    assert _epoch(env.config) == epoch == _epoch(env.saved())
    assert env.config["repeater"]["security"] is security


@pytest.mark.parametrize("supplied", [None, "0" * 64])
def test_epoch_cannot_be_dropped_or_rolled_back_by_shared_state_or_updates(env, supplied):
    security = env.config["repeater"]["security"]
    security["admin_password"] = NEW
    assert env.manager.save_to_file()
    epoch = _epoch(env.config)

    # A stale or replaced in-memory value never overrides the committed epoch.
    if supplied is None:
        security.pop(CREDENTIAL_EPOCH_KEY)
    else:
        security[CREDENTIAL_EPOCH_KEY] = supplied
    assert env.manager.save_to_file()
    assert _epoch(env.config) == epoch == _epoch(env.saved())

    replacement = {"admin_password": NEW, "jwt_secret": SECRET}
    if supplied is not None:
        replacement[CREDENTIAL_EPOCH_KEY] = supplied
    assert env.manager.update_and_save({"repeater": {"security": replacement}}, live_update=False)[
        "saved"
    ]
    assert _epoch(env.config) == epoch == _epoch(env.saved())


def test_every_password_change_through_update_and_save_gets_a_fresh_epoch(env):
    states = [admin_credential_state(env.config)]
    for password in (NEW, OLD, NEW, OLD):
        result = env.manager.update_and_save(
            {"repeater": {"security": {"admin_password": password, "jwt_secret": SECRET}}},
            live_update=False,
        )
        assert result["saved"]
        assert _epoch(env.config) == _epoch(env.saved())
        states.append(admin_credential_state(env.config))
    assert len(set(states)) == len(states)


@pytest.mark.parametrize("failure", ["dump", "replace"])
def test_failed_persistence_publishes_no_epoch(env, monkeypatch, failure):
    before = copy.deepcopy(env.config)
    disk = env.path.read_bytes()

    def fail(*args, **kwargs):
        raise OSError("synthetic persistence failure")

    target = "yaml.safe_dump" if failure == "dump" else "os.replace"
    monkeypatch.setattr(f"repeater.config_manager.{target}", fail)
    result = env.manager.update_and_save(
        {"repeater": {"security": {"admin_password": NEW}}}, live_update=False
    )
    assert result["saved"] is False
    assert env.config == before and env.path.read_bytes() == disk


def test_unreadable_previous_state_is_treated_as_a_change(env):
    env.path.write_text("repeater: [unterminated", encoding="utf-8")
    assert env.manager.save_to_file()
    assert _epoch(env.config) and _epoch(env.saved()) == _epoch(env.config)


# --- MCP agent tokens die with the credential state, even while MCP is off ------------


def _store(env, **kwargs):
    return MCPTokenStore(
        env.path.parent / "mcp", lambda: admin_credential_state(env.config), **kwargs
    )


def _set_password(env, password):
    env.config["repeater"]["security"]["admin_password"] = password
    assert env.manager.save_to_file()


def test_hashed_password_changes_and_reversion_invalidate_sessions_and_agent_tokens(env):
    env.config["repeater"]["security"]["hash_passwords"] = True
    assert env.manager.save_to_file()
    session = env.handler.create_jwt("admin", "hashed-client")
    store = _store(env)
    try:
        token = store.issue("Agent", RESOURCE, access="read_write")["token"]
        assert env.handler.verify_jwt(session) and store.verify(token, RESOURCE)
        _set_password(env, NEW)
        _set_password(env, OLD)
        assert env.handler.verify_jwt(session) is None
        assert store.verify(token, RESOURCE) is None
        assert LocalAuthentication(env.config).authenticate("admin", OLD, "test-peer").authenticated
    finally:
        store.close()


def test_tokens_issued_before_the_epoch_existed_survive_the_upgrade(env):
    # The previous revision was derived from the bare password alone.
    legacy = MCPTokenStore(env.path.parent / "mcp", lambda: OLD)
    try:
        token = legacy.issue("Agent", RESOURCE, access="read_only")["token"]
    finally:
        legacy.close()
    store = _store(env)
    try:
        assert store.verify(token, RESOURCE)["subject"] == "local:admin"
    finally:
        store.close()


def test_password_changed_and_reverted_while_mcp_is_off_never_revives_tokens(env):
    store = _store(env)
    try:
        token = store.issue("Agent", RESOURCE, access="read_write")["token"]
        assert store.verify(token, RESOURCE)
    finally:
        store.close()

    # No token-store transaction observes the intermediate password.
    _set_password(env, NEW)
    _set_password(env, OLD)
    assert env.config["repeater"]["security"]["admin_password"] == OLD

    readonly = MCPTokenStore.open_existing(
        env.path.parent / "mcp", lambda: admin_credential_state(env.config), readonly=True
    )
    try:
        assert readonly.verify(token, RESOURCE) is None
    finally:
        readonly.close()
    store = _store(env)
    try:
        assert store.verify(token, RESOURCE) is None
        assert store.list_tokens() == []
        assert store.verify(store.issue("New", RESOURCE, access="read_only")["token"], RESOURCE)
    finally:
        store.close()


def test_running_store_drops_tokens_as_soon_as_the_password_change_commits(env):
    store = _store(env)
    try:
        token = store.issue("Agent", RESOURCE, access="read_only")["token"]
        session = env.login(OLD)[0]["token"]
        assert env.change(OLD, NEW, session)[0]["success"] is True
        assert store.verify(token, RESOURCE) is None
        assert store.list_tokens() == []
    finally:
        store.close()


# --- Owner-only surfaces of the ordinary Web API --------------------------------------

OWNER = {
    "user": {"username": "admin", "client_id": "c1", "auth_type": "jwt"},
    "headers": {"Authorization": "Bearer synthetic-owner-session"},
}
NON_OWNERS = {
    "anonymous": {"user": None, "headers": {}},
    "api_key": {
        "user": {"username": "api_token", "token_id": 7, "auth_type": "api_token"},
        "headers": {"X-API-Key": "synthetic-api-key"},
    },
    "query_jwt": {"user": {"username": "admin", "auth_type": "jwt_query"}, "headers": {}},
    "header_jwt_with_query_token": {**OWNER, "params": {"token": "synthetic"}},
    "api_key_with_unverified_bearer": {
        "user": {"username": "api_token", "token_id": 7, "auth_type": "api_token"},
        "headers": {"Authorization": "Bearer invalid", "X-API-Key": "synthetic-api-key"},
    },
}


@pytest.fixture
def api_call(env, monkeypatch):
    api = APIEndpoints(config=env.config, config_path=str(env.path))
    monkeypatch.setattr(api.config_manager, "live_update_daemon", Mock(return_value=False))
    response = SimpleNamespace(status=200, headers={})
    monkeypatch.setattr(cherrypy, "response", response, raising=False)

    def call(session, method="GET", body=None):
        response.status = 200
        request = SimpleNamespace(
            method=method,
            json=body or {},
            user=copy.deepcopy(session.get("user")),
            headers=dict(session.get("headers", {})),
            params=dict(session.get("params", {})),
        )
        monkeypatch.setattr(cherrypy, "request", request, raising=False)
        return response

    return SimpleNamespace(api=api, call=call, env=env)


@pytest.mark.parametrize("session", NON_OWNERS.values(), ids=NON_OWNERS.keys())
def test_only_a_header_web_jwt_is_an_owner_session(api_call, session):
    api_call.call(session)
    assert is_owner_session() is False
    api_call.call(OWNER)
    assert is_owner_session() is True


@pytest.mark.parametrize("session", NON_OWNERS.values(), ids=NON_OWNERS.keys())
@pytest.mark.parametrize("flag", ["true", "1", "yes", "TRUE", True])
def test_secret_bearing_export_requires_an_owner_session(api_call, session, flag):
    response = api_call.call(session)
    result = api_call.api.config_export(include_secrets=flag)
    assert response.status == 403
    assert result["success"] is False and result["error_code"] == "owner_session_required"
    assert "data" not in result
    assert OLD not in json.dumps(result) and SECRET not in json.dumps(result)


@pytest.mark.parametrize("session", NON_OWNERS.values(), ids=NON_OWNERS.keys())
def test_redacted_export_keeps_working_for_existing_callers(api_call, session):
    response = api_call.call(session)
    result = api_call.api.config_export()
    assert response.status == 200 and result["success"] is True
    assert result["data"]["meta"]["includes_secrets"] is False
    security = result["data"]["config"]["repeater"]["security"]
    assert security["admin_password"] == security["jwt_secret"] == "*** REDACTED ***"


@pytest.mark.parametrize("include_secrets", [None, "true"])
def test_exports_never_carry_the_device_local_epoch(api_call, include_secrets):
    _set_password(api_call.env, NEW)
    assert _epoch(api_call.env.config)
    response = api_call.call(OWNER)
    result = api_call.api.config_export(include_secrets=include_secrets)
    assert response.status == 200 and result["success"] is True
    assert CREDENTIAL_EPOCH_KEY not in result["data"]["config"]["repeater"]["security"]
    assert _epoch(api_call.env.config)
    if include_secrets:
        assert result["data"]["config"]["repeater"]["security"]["admin_password"] == NEW


@pytest.mark.parametrize("session", ["api_key", "query_jwt", "header_jwt_with_query_token"])
@pytest.mark.parametrize("command", ["password escalated-pw", "01|password escalated-pw"])
def test_web_cli_password_command_requires_an_owner_session(api_call, session, command):
    cli = SimpleNamespace(handle_command=Mock(return_value="password now: escalated-pw"))
    api_call.api.daemon_instance = SimpleNamespace(text_helper=SimpleNamespace(cli=cli))
    response = api_call.call(NON_OWNERS[session], method="POST", body={"command": command})
    # Bypass the decorator: these synthetic sessions are already authenticated.
    result = APIEndpoints.cli.__wrapped__(api_call.api)
    assert response.status == 403 and result["error_code"] == "owner_session_required"
    cli.handle_command.assert_not_called()


@pytest.mark.parametrize(
    "session,command",
    [("owner", "password rotated-by-owner"), ("api_key", "get name"), ("api_key", "password")],
)
def test_web_cli_keeps_other_commands_and_the_owner_password_change(api_call, session, command):
    cli = SimpleNamespace(handle_command=Mock(return_value="OK"))
    api_call.api.daemon_instance = SimpleNamespace(text_helper=SimpleNamespace(cli=cli))
    chosen = OWNER if session == "owner" else NON_OWNERS[session]
    if session == "owner":
        chosen = {
            **OWNER,
            "headers": {
                "Authorization": "Bearer " + api_call.env.handler.create_jwt("admin", "cli-test")
            },
        }
    response = api_call.call(chosen, method="POST", body={"command": command})
    result = APIEndpoints.cli.__wrapped__(api_call.api)
    assert response.status == 200 and result["success"] is True
    cli.handle_command.assert_called_once()


@pytest.mark.parametrize("hashed", [False, True])
@pytest.mark.parametrize("prefix", ["", "01|"])
def test_queued_cli_password_change_cannot_overwrite_a_new_credential(
    api_call, monkeypatch, hashed, prefix
):
    env = api_call.env
    assert env.manager.update_nested("repeater.security.hash_passwords", hashed, False)["saved"]
    cli = MeshCLI(str(env.path), env.config, env.manager)
    api_call.api.daemon_instance = SimpleNamespace(text_helper=SimpleNamespace(cli=cli))
    token = env.handler.create_jwt("admin", "queued-cli")
    response = api_call.call(
        {"headers": {"Authorization": "Bearer " + token}},
        method="POST",
        body={"command": prefix + "password queued-test"},
    )
    admitted = threading.Event()
    verify = env.handler.verify_jwt

    def observe_admission(value):
        payload = verify(value)
        if payload:
            admitted.set()
        return payload

    monkeypatch.setattr(env.handler, "verify_jwt", observe_admission)
    result, errors = [], []

    def invoke():
        try:
            result.append(api_call.api.cli())
        except BaseException as error:
            errors.append(error)

    thread = threading.Thread(target=invoke)
    try:
        with _CONFIG_WRITE_LOCK:
            thread.start()
            assert admitted.wait(5)
            assert env.manager.update_nested("repeater.security.admin_password", NEW, False)[
                "saved"
            ]
            committed = env.path.read_bytes()
    finally:
        thread.join(5)
    assert not thread.is_alive() and not errors
    assert response.status == 403 and result[0]["error_code"] == "owner_session_required"
    assert env.path.read_bytes() == committed
    assert LocalAuthentication(env.config).authenticate("admin", NEW, "cli-test").authenticated


@pytest.mark.parametrize("hashed", [False, True])
def test_current_owner_cli_password_change_still_commits(api_call, hashed):
    env = api_call.env
    assert env.manager.update_nested("repeater.security.hash_passwords", hashed, False)["saved"]
    cli = MeshCLI(str(env.path), env.config, env.manager)
    api_call.api.daemon_instance = SimpleNamespace(text_helper=SimpleNamespace(cli=cli))
    token = env.handler.create_jwt("admin", "current-cli")
    response = api_call.call(
        {"headers": {"Authorization": "Bearer " + token}},
        method="POST",
        body={"command": "password current-test"},
    )
    result = api_call.api.cli()
    assert response.status == 200 and result["success"]
    assert env.handler.verify_jwt(token) is None
    assert (
        LocalAuthentication(env.saved())
        .authenticate("admin", "current-test", "cli-test")
        .authenticated
    )


def test_setup_wizard_password_write_rotates_the_epoch(api_call, monkeypatch):
    env = api_call.env
    env.config["setup_completed"] = False
    env.config["repeater"]["security"]["admin_password"] = "admin123"
    env.path.write_text(yaml.safe_dump(env.config), encoding="utf-8")
    monkeypatch.setattr(threading.Thread, "start", Mock())
    response = api_call.call(
        NON_OWNERS["anonymous"],
        method="POST",
        body={
            "node_name": "provisioned-node",
            "hardware_key": "kiss",
            "radio_preset": {"frequency": 869.618, "bandwidth": 62.5},
            "admin_password": "wizard-set-pw",
        },
    )
    result = api_call.api.setup_wizard()
    assert result["success"] is True and response.status == 200
    security = env.saved()["repeater"]["security"]
    from repeater.passwords import password_matches

    assert password_matches("wizard-set-pw", security["admin_password"])
    assert type(security[CREDENTIAL_EPOCH_KEY]) is str and len(security[CREDENTIAL_EPOCH_KEY]) == 64
