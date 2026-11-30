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
        "auth": {"mode": "oauth"},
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
            user={"username": "admin"},
            headers={},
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
        {"public_url": "http://monitor.example/mcp"},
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
