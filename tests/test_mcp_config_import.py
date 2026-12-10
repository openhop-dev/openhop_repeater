"""Prospective MCP validation and transactional imports through real managers."""

import copy
from types import SimpleNamespace
from unittest.mock import Mock

import cherrypy
import pytest
import yaml

from repeater.config_manager import ConfigManager
from repeater.web.api_endpoints import APIEndpoints


def _mcp(**updates):
    return {
        "enabled": True,
        "public_url": "https://monitor.example/mcp",
        **updates,
    }


def _file(tmp_path, config):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    return path


def test_manager_rejects_prospective_mcp_before_any_persistence(tmp_path, monkeypatch):
    config = {"repeater": {"node_name": "before"}, "mcp": _mcp()}
    path = _file(tmp_path, config)
    before = copy.deepcopy(config)
    disk = path.read_bytes()
    manager = ConfigManager(str(path), config)
    persist = Mock(wraps=manager._persist_config)
    live = Mock()
    monkeypatch.setattr(manager, "_persist_config", persist)
    monkeypatch.setattr(manager, "live_update_daemon", live)
    result = manager.update_and_save({"repeater": {"node_name": "after"}, "mcp": {"port": True}})
    assert result["success"] is False and result["saved"] is False
    assert config == before and path.read_bytes() == disk
    assert result["error_code"] == "invalid_mcp_port"
    persist.assert_not_called()
    live.assert_not_called()


def test_manager_mcp_changes_are_restart_only_and_preserve_other_fields(tmp_path):
    config = {"repeater": {"node_name": "before"}, "mcp": _mcp()}
    path = _file(tmp_path, config)
    daemon = SimpleNamespace(config=copy.deepcopy(config))
    manager = ConfigManager(str(path), config, daemon)
    result = manager.update_and_save({"mcp": {"port": 9001}})
    assert result["success"] and result["saved"]
    assert result.get("restart_required") is True and result["live_updated"] is False
    assert config["mcp"]["public_url"] == "https://monitor.example/mcp"
    assert yaml.safe_load(path.read_text())["mcp"]["port"] == 9001
    assert daemon.config["mcp"] == _mcp()


def test_unrelated_manager_edit_preserves_even_inactive_mcp(tmp_path):
    config = {"repeater": {"node_name": "before"}, "mcp": {"enabled": False, "future_key": [1, 2]}}
    path = _file(tmp_path, config)
    manager = ConfigManager(str(path), config)
    assert manager.update_and_save({"repeater": {"node_name": "after"}}, live_update=False)["saved"]
    assert yaml.safe_load(path.read_text())["mcp"] == config["mcp"]


@pytest.fixture
def import_env(tmp_path, monkeypatch):
    config = {
        "setup_completed": True,
        "repeater": {
            "node_name": "before",
            "security": {"admin_password": "synthetic-import-password"},
        },
        "mcp": _mcp(),
    }
    path = _file(tmp_path, config)
    api = APIEndpoints(config=config, config_path=str(path))
    monkeypatch.setattr(
        cherrypy,
        "request",
        SimpleNamespace(
            method="POST",
            json={},
            # Owner session: a password-derived Web JWT in the Authorization header.
            user={"username": "admin", "auth_type": "jwt"},
            headers={"Authorization": "Bearer synthetic-owner-session"},
            params={},
        ),
    )
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(status=200, headers={}))
    monkeypatch.setattr(api.config_manager, "live_update_daemon", Mock(return_value=False))
    return api, path


@pytest.mark.parametrize(
    "incoming",
    [
        None,
        [],
        {"enabled": "yes"},
        {"port": True},
        {"path": "/new-path"},
        {"public_url": "http://8.8.8.8/mcp"},
        {"auth": {"mode": "none"}},
    ],
)
def test_invalid_import_is_rejected_before_any_shared_state_or_disk_mutation(import_env, incoming):
    api, path = import_env
    before = copy.deepcopy(api.config)
    disk = path.read_bytes()
    shared_section = api.config["repeater"]
    cherrypy.request.json = {"config": {"repeater": {"node_name": "after"}, "mcp": incoming}}
    result = api.config_import()
    assert result["success"] is False
    assert api.config == before and api.config["repeater"] is shared_section
    assert path.read_bytes() == disk
    api.config_manager.live_update_daemon.assert_not_called()


def test_authenticated_mcp_import_validates_merged_config_and_requires_restart(import_env):
    api, path = import_env
    cherrypy.request.json = {"config": {"mcp": {"port": 9001}}}
    result = api.config_import()
    assert result["success"] and result["saved"]
    assert result["sections_updated"] == ["mcp"] and result["restart_required"]
    persisted = yaml.safe_load(path.read_text())
    assert persisted["mcp"] == _mcp(port=9001)
    assert api.config["mcp"] == persisted["mcp"]


def test_legacy_import_without_mcp_preserves_current_mcp(import_env):
    api, path = import_env
    cherrypy.request.json = {"config": {"web": {"cors_enabled": False}}}
    result = api.config_import()
    assert result["success"]
    assert yaml.safe_load(path.read_text())["mcp"] == _mcp()


def test_mcp_import_does_not_expand_anonymous_bootstrap_permissions(import_env):
    api, path = import_env
    api.config["setup_completed"] = False
    api.config["repeater"]["security"]["admin_password"] = "admin123"
    path.write_text(yaml.safe_dump(api.config))
    before = copy.deepcopy(api.config)
    disk = path.read_bytes()
    cherrypy.request.user = None
    cherrypy.request.json = {"config": {"mcp": _mcp()}}
    result = api.config_import()
    assert result["success"] is False and cherrypy.response.status == 403
    assert api.config == before and path.read_bytes() == disk


@pytest.mark.parametrize("failure", ["dump", "fsync", "replace"])
def test_mcp_import_write_failure_keeps_disk_shared_refs_and_auth_unchanged(
    import_env, monkeypatch, failure
):
    from repeater.authentication import get_local_authentication

    api, path = import_env
    before = copy.deepcopy(api.config)
    disk = path.read_bytes()
    section = api.config["repeater"]
    security = section["security"]
    authentication = get_local_authentication(api.config)
    cherrypy.request.json = {
        "config": {
            "repeater": {
                "node_name": "after",
                "security": {"admin_password": "replacement-test-password"},
            },
            "mcp": {"port": 9001},
        }
    }

    def fail(*args, **kwargs):
        if failure == "dump":
            args[1].write("partial: ")
        raise OSError("synthetic persistence failure")

    target = "yaml.safe_dump" if failure == "dump" else f"os.{failure}"
    monkeypatch.setattr(f"repeater.config_manager.{target}", fail)
    result = api.config_import()
    assert result["success"] is False and result["saved"] is False
    assert bool(api.config == before)
    assert api.config["repeater"] is section and section["security"] is security
    assert path.read_bytes() == disk
    assert list(path.parent.iterdir()) == [path]
    assert authentication.authenticate(
        "admin", security["admin_password"], "203.0.113.9"
    ).authenticated
    api.config_manager.live_update_daemon.assert_not_called()


@pytest.mark.parametrize("previous", [None, [], "invalid"])
def test_manager_can_repair_an_existing_malformed_mcp_root(tmp_path, previous):
    config = {"repeater": {"node_name": "before"}, "mcp": previous}
    path = _file(tmp_path, config)
    manager = ConfigManager(str(path), config)
    result = manager.update_and_save({"mcp": _mcp()}, live_update=False)
    assert result["success"] and result["saved"]
    assert yaml.safe_load(path.read_text())["mcp"] == _mcp()


# --- Owner boundary: only a header Web JWT may change MCP or the admin login ----------

API_KEY = {
    "user": {"username": "api_token", "token_id": 7, "auth_type": "api_token"},
    "headers": {"X-API-Key": "synthetic-api-key"},
}
QUERY_JWT = {"user": {"username": "admin", "auth_type": "jwt_query"}, "headers": {}}
NON_OWNERS = {"api_key": API_KEY, "query_jwt": QUERY_JWT}


def _session(session):
    cherrypy.request.user = copy.deepcopy(session["user"])
    cherrypy.request.headers = dict(session["headers"])


def _unchanged(api, path, before, disk):
    assert api.config == before and path.read_bytes() == disk
    api.config_manager.live_update_daemon.assert_not_called()


@pytest.mark.parametrize("session", NON_OWNERS.values(), ids=NON_OWNERS.keys())
@pytest.mark.parametrize(
    "incoming",
    [
        {"port": 9001},
        {"enabled": False},
        {"public_url": "https://attacker.example/mcp"},
        {"permissions": {"monitoring": False}},
        {"new_key": 1},
        None,
    ],
)
def test_non_owner_session_cannot_introduce_or_modify_mcp(import_env, session, incoming):
    api, path = import_env
    before, disk = copy.deepcopy(api.config), path.read_bytes()
    _session(session)
    cherrypy.request.json = {"config": {"web": {"cors_enabled": True}, "mcp": incoming}}
    result = api.config_import()
    assert cherrypy.response.status == 403
    assert result["success"] is False and result["error_code"] == "owner_session_required"
    _unchanged(api, path, before, disk)


@pytest.mark.parametrize("session", NON_OWNERS.values(), ids=NON_OWNERS.keys())
def test_non_owner_session_cannot_introduce_mcp_where_none_is_configured(import_env, session):
    api, path = import_env
    del api.config["mcp"]
    path.write_text(yaml.safe_dump(api.config), encoding="utf-8")
    before, disk = copy.deepcopy(api.config), path.read_bytes()
    _session(session)
    cherrypy.request.json = {"config": {"mcp": {"enabled": False}}}
    result = api.config_import()
    assert cherrypy.response.status == 403 and result["error_code"] == "owner_session_required"
    _unchanged(api, path, before, disk)


def test_credentials_resolved_from_the_request_cannot_cross_the_owner_boundary(
    import_env, monkeypatch
):
    """The real resolver, not a preset user: API key header and query-string JWT."""
    api, path = import_env
    before, disk = copy.deepcopy(api.config), path.read_bytes()
    monkeypatch.setattr(
        cherrypy,
        "config",
        {
            "jwt_handler": SimpleNamespace(
                verify_jwt=lambda token: (
                    {"sub": "admin", "client_id": "c1"} if token == "synthetic-session" else None
                )
            ),
            "token_manager": SimpleNamespace(
                verify_token=lambda key: (
                    {"id": 7, "name": "tok"} if key == "synthetic-api-key" else None
                )
            ),
        },
        raising=False,
    )
    for headers, params in (
        ({"X-API-Key": "synthetic-api-key"}, {}),
        ({}, {"token": "synthetic-session"}),
        ({"Authorization": "Bearer synthetic-session"}, {"token": "synthetic-session"}),
        ({"Authorization": "Bearer invalid", "X-API-Key": "synthetic-api-key"}, {}),
    ):
        cherrypy.request.user = None
        cherrypy.request.headers, cherrypy.request.params = headers, params
        cherrypy.response.status = 200
        cherrypy.request.json = {"config": {"mcp": {"port": 9001}}}
        result = api.config_import()
        assert cherrypy.response.status == 403, headers
        assert result["error_code"] == "owner_session_required"
        _unchanged(api, path, before, disk)

    # The same resolver admits the header session as the owner.
    cherrypy.request.user = None
    cherrypy.request.headers = {"Authorization": "Bearer synthetic-session"}
    cherrypy.request.params = {}
    cherrypy.response.status = 200
    assert api.config_import()["success"] is True
    assert yaml.safe_load(path.read_text())["mcp"]["port"] == 9001


@pytest.mark.parametrize("session", NON_OWNERS.values(), ids=NON_OWNERS.keys())
@pytest.mark.parametrize("incoming", [_mcp(), {"enabled": True}, {}])
def test_non_owner_round_trip_with_an_unchanged_mcp_section_still_imports(
    import_env, session, incoming
):
    api, path = import_env
    _session(session)
    cherrypy.request.json = {"config": {"web": {"cors_enabled": True}, "mcp": incoming}}
    result = api.config_import()
    assert result["success"] is True and result["sections_updated"] == ["web"]
    persisted = yaml.safe_load(path.read_text())
    assert persisted["mcp"] == _mcp() == api.config["mcp"]
    assert persisted["web"] == {"cors_enabled": True}


@pytest.mark.parametrize("session", NON_OWNERS.values(), ids=NON_OWNERS.keys())
@pytest.mark.parametrize(
    "repeater",
    [
        {"security": {"admin_password": "attacker-chosen-password"}},
        {"security": {"admin_password": "*** REDACTED ***", "jwt_secret": "attacker-jwt-secret"}},
        {"security": {}},
        {"security": None},
        None,
    ],
)
def test_non_owner_session_cannot_replace_the_admin_login_secrets(import_env, session, repeater):
    api, path = import_env
    before, disk = copy.deepcopy(api.config), path.read_bytes()
    _session(session)
    cherrypy.request.json = {"config": {"repeater": repeater}}
    result = api.config_import()
    assert cherrypy.response.status == 403
    assert result["success"] is False and result["error_code"] == "owner_session_required"
    _unchanged(api, path, before, disk)


@pytest.mark.parametrize("session", NON_OWNERS.values(), ids=NON_OWNERS.keys())
@pytest.mark.parametrize(
    "repeater",
    [
        {"node_name": "after"},
        {"node_name": "after", "security": {"admin_password": "*** REDACTED ***"}},
        {"node_name": "after", "security": {"admin_password": "synthetic-import-password"}},
    ],
)
def test_non_owner_import_that_keeps_the_admin_login_still_works(import_env, session, repeater):
    api, path = import_env
    _session(session)
    cherrypy.request.json = {"config": {"repeater": repeater}}
    assert api.config_import()["success"] is True
    persisted = yaml.safe_load(path.read_text())["repeater"]
    assert persisted["node_name"] == "after"
    assert persisted["security"]["admin_password"] == "synthetic-import-password"
    assert "credential_epoch" not in persisted["security"]


@pytest.mark.parametrize("with_mcp", [False, True], ids=["legacy_path", "staged_mcp_path"])
def test_owner_import_that_changes_the_password_rotates_a_non_importable_epoch(
    import_env, with_mcp
):
    from repeater.authentication import admin_credential_state

    api, path = import_env
    original = admin_credential_state(api.config)
    states = [original]
    for password in ("replacement-test-password", "synthetic-import-password"):
        imported = {
            "repeater": {
                "security": {"admin_password": password, "credential_epoch": "0" * 64},
            }
        }
        if with_mcp:
            imported["mcp"] = {"port": 9001}
        cherrypy.request.json = {"config": imported}
        assert api.config_import()["success"] is True
        security = yaml.safe_load(path.read_text())["repeater"]["security"]
        assert security["admin_password"] == password
        assert security["credential_epoch"] not in (None, "0" * 64)
        assert (
            api.config["repeater"]["security"]["credential_epoch"] == (security["credential_epoch"])
        )
        states.append(admin_credential_state(api.config))
    # Restoring the original password is still a new credential state.
    assert len(set(states)) == 3

    # An import that keeps the password also keeps, and cannot roll back, the epoch.
    epoch = api.config["repeater"]["security"]["credential_epoch"]
    cherrypy.request.json = {
        "config": {
            "repeater": {
                "security": {
                    "admin_password": "synthetic-import-password",
                    "credential_epoch": "0" * 64,
                }
            }
        }
    }
    assert api.config_import()["success"] is True
    assert yaml.safe_load(path.read_text())["repeater"]["security"]["credential_epoch"] == epoch
    assert api.config["repeater"]["security"]["credential_epoch"] == epoch


# --- First-run setup restores ordinary feat/mcp backups -------------------------------


@pytest.fixture
def first_run(import_env):
    """Unprovisioned device with the auto-provisioned, disabled MCP section."""
    from repeater.mcp.defaults import mcp_defaults

    api, path = import_env
    api.config["setup_completed"] = False
    api.config["repeater"]["security"]["admin_password"] = "admin123"
    api.config["mcp"] = mcp_defaults()
    path.write_text(yaml.safe_dump(api.config), encoding="utf-8")
    cherrypy.request.user = None
    cherrypy.request.headers = {}
    return api, path


def _backup(mcp):
    return {
        "repeater": {
            "node_name": "restored-node",
            "security": {"admin_password": "restored-backup-password"},
        },
        "web": {"cors_enabled": True},
        "mcp": mcp,
    }


def _default_mcp(**changes):
    from repeater.mcp.defaults import mcp_defaults

    return {**mcp_defaults(), **changes}


@pytest.mark.parametrize(
    "incoming",
    [
        _default_mcp(),
        {"enabled": False},
        {"enabled": False, "limits": {"max_rows": 200}, "permissions": {"monitoring": True}},
        {},
    ],
    ids=["full_default_section", "disabled_only", "partial_defaults", "empty"],
)
def test_first_run_setup_restores_a_backup_with_the_default_disabled_mcp(first_run, incoming):
    api, path = first_run
    local_mcp = copy.deepcopy(api.config["mcp"])
    cherrypy.request.json = {"config": _backup(incoming)}
    result = api.config_import()
    assert cherrypy.response.status == 200
    assert result["success"] is True and result["saved"] is True
    assert result["sections_updated"] == ["repeater", "web"]
    persisted = yaml.safe_load(path.read_text())
    assert persisted["repeater"]["node_name"] == "restored-node"
    assert persisted["repeater"]["security"]["admin_password"] == "restored-backup-password"
    assert persisted["setup_completed"] is True
    # The local disabled section is preserved, not replaced by the backup's.
    assert persisted["mcp"] == local_mcp == api.config["mcp"]
    assert persisted["mcp"]["enabled"] is False


def test_first_run_restore_ignores_default_mcp_without_touching_a_local_section(first_run):
    api, path = first_run
    # An operator pre-seeded this device; an anonymous default section must not reset it.
    api.config["mcp"] = _mcp()
    path.write_text(yaml.safe_dump(api.config), encoding="utf-8")
    cherrypy.request.json = {"config": _backup(_default_mcp())}
    assert api.config_import()["success"] is True
    assert yaml.safe_load(path.read_text())["mcp"] == _mcp() == api.config["mcp"]


@pytest.mark.parametrize(
    "incoming",
    [
        _default_mcp(enabled=True),
        {"enabled": True},
        _default_mcp(port=9001),
        _default_mcp(host="127.0.0.1"),
        _default_mcp(public_url="https://monitor.example/mcp"),
        _default_mcp(allowed_origins=["https://app.example"]),
        _default_mcp(additional_lan_cidrs=["203.0.113.0/24"]),
        {"enabled": False, "limits": {"max_agent_tokens": 4096}},
        {"enabled": False, "permissions": {"monitoring": False}},
        {"enabled": False, "auth": {"mode": "none"}},
        {"enabled": False, "unknown_override": "value"},
        {"enabled": 0},
        {"enabled": False, "port": 8001.0},
        {"enabled": None},
        None,
        [],
        "disabled",
    ],
)
def test_first_run_setup_still_rejects_enabled_or_customized_mcp(first_run, incoming):
    api, path = first_run
    before, disk = copy.deepcopy(api.config), path.read_bytes()
    cherrypy.request.json = {"config": _backup(incoming)}
    result = api.config_import()
    assert cherrypy.response.status == 403 and result["success"] is False
    assert "error_code" not in result
    _unchanged(api, path, before, disk)


def test_default_mcp_does_not_reopen_anonymous_restore_after_setup(import_env):
    api, path = import_env
    before, disk = copy.deepcopy(api.config), path.read_bytes()
    cherrypy.request.user = None
    cherrypy.request.headers = {}
    cherrypy.request.json = {"config": _backup(_default_mcp())}
    result = api.config_import()
    assert cherrypy.response.status == 403 and result["success"] is False
    _unchanged(api, path, before, disk)
