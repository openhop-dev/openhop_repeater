import copy
import json
from types import SimpleNamespace

import cherrypy
import pytest
import yaml

from repeater.config_manager import ConfigManager
from repeater.passwords import password_matches
from repeater.web.api_endpoints import APIEndpoints


@pytest.fixture
def api_env(tmp_path, monkeypatch):
    value = {
        "repeater": {"security": {"hash_passwords": True, "admin_password": "test-admin"}},
        "identities": {
            "room_servers": [
                {
                    "name": "room",
                    "identity_key": "01" * 32,
                    "settings": {"admin_password": "room-admin", "guest_password": "room-guest"},
                }
            ]
        },
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(value))
    manager = ConfigManager(str(path), value)
    assert manager.save_to_file()
    api = APIEndpoints(config=value, config_path=str(path))
    api.daemon_instance = SimpleNamespace(
        identity_manager=SimpleNamespace(list_identities=lambda: [])
    )
    monkeypatch.setattr(
        cherrypy,
        "request",
        SimpleNamespace(
            method="GET", params={}, headers={}, user={"auth_type": "jwt", "username": "admin"}
        ),
    )
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(headers={}, status=200))
    return api, path


def test_room_list_never_exposes_hash_and_unchanged_sentinel_preserves_it(api_env):
    api, path = api_env
    result = api.identities()
    assert "$argon2" not in json.dumps(result)
    assert result["data"]["configured"][0]["settings"]["admin_password"] == "*** REDACTED ***"
    before = copy.deepcopy(api.config["identities"]["room_servers"][0]["settings"])
    api.daemon_instance = None
    cherrypy.request.method = "PUT"
    cherrypy.request.json = {
        "name": "room",
        "settings": {"admin_password": "*** REDACTED ***", "guest_password": "*** REDACTED ***"},
    }
    assert api.update_identity()["success"]
    assert api.config["identities"]["room_servers"][0]["settings"] == before


def test_invalid_new_room_does_not_enter_live_configuration(api_env):
    api, path = api_env
    before = copy.deepcopy(api.config)
    cherrypy.request.method = "POST"
    cherrypy.request.json = {
        "name": "invalid-room",
        "type": "room_server",
        "settings": {"admin_password": "x" * 16},
    }
    assert not api.create_identity()["success"]
    assert api.config == before


def test_external_passwords_never_enter_config_exports_even_full_backup(api_env):
    api, path = api_env
    security = copy.deepcopy(api.config["repeater"]["security"])
    security["credentials_file"] = "passwords.yaml"
    assert api.config_manager.update_and_save(
        {"repeater": {"security": security}}, live_update=False
    )["saved"]
    for full in (None, "true"):
        result = api.config_export(include_secrets=full)
        assert "$argon2" not in json.dumps(result)


def test_redacted_room_export_import_preserves_credentials(api_env):
    api, path = api_env
    from repeater.password_diagnostics import password_storage_status

    original = copy.deepcopy(api.config["identities"]["room_servers"][0]["settings"])
    exported = api.config_export()["data"]
    cherrypy.request.method = "POST"
    cherrypy.request.json = {"config": exported.get("config", exported)}
    assert api.config_import()["success"]
    assert api.config["identities"]["room_servers"][0]["settings"] == original
    assert password_storage_status(api.config)["error"] is None


def test_diagnostic_payload_contains_no_password_or_hash_and_clears_after_repair(api_env):
    from repeater.password_diagnostics import password_storage_status

    api, path = api_env
    result = api.config_manager.update_nested("repeater.security.admin_password", "ü" * 8, False)
    assert not result["success"]
    status = password_storage_status(api.config)
    assert status == {
        "enabled": True,
        "active": True,
        "error": {
            "code": "invalid_password",
            "path": "repeater.security.admin_password",
            "limit": 15,
        },
    }
    assert "$argon2" not in json.dumps(status) and "ü" not in json.dumps(status)
    assert api.config_manager.update_nested(
        "repeater.security.admin_password", "fixed-password", False
    )["saved"]
    assert password_storage_status(api.config)["error"] is None
    assert password_matches("fixed-password", api.config["repeater"]["security"]["admin_password"])


def test_config_validation_explains_wire_limit_without_exposing_value(api_env):
    api, path = api_env
    raw = yaml.safe_load(path.read_text())
    raw["repeater"]["security"]["admin_password"] = "oversize-private-value"
    path.write_text(yaml.safe_dump(raw))
    result = api.validate_config()
    assert any(
        error["path"] == "repeater.security.admin_password" and "15" in error["message"]
        for error in result["data"]["errors"]
    )
    assert "oversize-private-value" not in json.dumps(result)


@pytest.mark.parametrize(
    ("incoming", "field"),
    [
        (
            {
                "repeater": {
                    "node_name": "changed-name",
                    "security": {"admin_password": "oversized-private-value"},
                }
            },
            "repeater.security.admin_password",
        ),
        (
            {
                "identities": {
                    "room_servers": [
                        {
                            "name": "room",
                            "identity_key": "01" * 32,
                            "settings": {"admin_password": "oversized-private-value"},
                        }
                    ]
                }
            },
            "identities.room_servers[0].settings.admin_password",
        ),
    ],
    ids=["admin", "room-server"],
)
def test_config_import_rejects_oversized_password_with_validation_error(api_env, incoming, field):
    api, path = api_env
    before = copy.deepcopy(api.config)
    disk = path.read_bytes()
    cherrypy.request.method = "POST"
    cherrypy.request.headers = {"Authorization": "Bearer synthetic-owner-session"}
    cherrypy.request.json = {"config": incoming}

    result = api.config_import()

    assert cherrypy.response.status == 400
    assert result["success"] is False
    assert result["saved"] is False
    assert result["error_code"] == "invalid_password"
    assert result["field"] == field
    assert "15 UTF-8 bytes" in result["error"]
    assert "oversized-private-value" not in json.dumps(result)
    assert api.config == before
    assert path.read_bytes() == disk
    from repeater.password_diagnostics import password_storage_status

    assert password_storage_status(api.config)["error"] == {
        "code": "invalid_password",
        "path": field,
        "limit": 15,
    }


def test_config_import_keeps_server_error_for_other_persistence_failures(api_env, monkeypatch):
    api, path = api_env
    before = copy.deepcopy(api.config)
    disk = path.read_bytes()
    cherrypy.request.method = "POST"
    cherrypy.request.headers = {"Authorization": "Bearer synthetic-owner-session"}
    cherrypy.request.json = {"config": {"repeater": {"node_name": "changed-name"}}}
    monkeypatch.setattr(api.config_manager, "_persist_config", lambda *args, **kwargs: False)

    result = api.config_import()

    assert cherrypy.response.status == 500
    assert result == {
        "success": False,
        "saved": False,
        "error": "Failed to save config to file",
    }
    assert api.config == before
    assert path.read_bytes() == disk
