"""Connection-only persistence and authoritative readback, using real files."""

import copy
from types import SimpleNamespace

import cherrypy
import pytest
import yaml

from repeater.authentication import admin_credential_state
from repeater.config_manager import ConfigManager
from repeater.mcp.defaults import mcp_defaults, sync_missing_mcp_defaults
from repeater.web.auth.cherrypy_tool import check_auth
from repeater.web.auth.jwt_handler import JWTHandler
from repeater.web.mcp_endpoints import MCPAdminAPI


@pytest.fixture
def owner(tmp_path, monkeypatch):
    monkeypatch.setattr(
        cherrypy,
        "request",
        SimpleNamespace(
            headers={},
            params={},
            method="POST",
            path_info="/api/mcp/settings",
            json={"host": "127.0.0.2", "public_url": ""},
            hooks=cherrypy._cprequest.HookMap(["before_finalize"]),
        ),
    )
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(status=200, headers={}))
    config = {
        "mcp": {**mcp_defaults(), "enabled": True, "host": "127.0.0.1"},
        "repeater": {"security": {"admin_password": "synthetic-owner-password"}},
    }
    handler = JWTHandler(
        "synthetic-owner-signing-key-32-bytes",
        credential_state=lambda: admin_credential_state(config),
    )
    monkeypatch.setitem(cherrypy.config, "jwt_handler", handler)
    monkeypatch.setitem(
        cherrypy.config, "token_manager", SimpleNamespace(verify_token=lambda _: None)
    )
    cherrypy.request.headers["Authorization"] = "Bearer " + handler.create_jwt(
        "admin", "owner-test"
    )
    check_auth()
    path = tmp_path / "synthetic-config.yaml"
    path.write_text(yaml.safe_dump(config))
    manager = ConfigManager(str(path), config)
    api = MCPAdminAPI(config, manager, config_path=str(path))
    return SimpleNamespace(api=api, config=config, path=path)


def changed_paths(before, after, prefix=()):
    if isinstance(before, dict) and isinstance(after, dict):
        result = []
        for key in sorted(before.keys() | after.keys()):
            if key not in before or key not in after:
                result.append(".".join((*prefix, key)))
            else:
                result.extend(changed_paths(before[key], after[key], (*prefix, key)))
        return result
    return [] if before == after else [".".join(prefix)]


def test_control_regular_save_preserves_unrelated_values_and_mode(owner):
    owner.config["operator_extension"] = {"private_fixture": [False, 0, None]}
    owner.path.write_text(yaml.safe_dump(owner.config))
    owner.path.chmod(0o640)
    before = yaml.safe_load(owner.path.read_text())
    response = owner.api.settings()
    after = yaml.safe_load(owner.path.read_text())
    assert response["success"] is True and response["data"]["saved"] is True
    assert changed_paths(before, after) == ["mcp.host"]
    assert owner.path.stat().st_mode & 0o777 == 0o640


def test_control_noop_preserves_file_inode(owner):
    cherrypy.request.json = {"host": owner.config["mcp"]["host"], "public_url": ""}
    before, inode = owner.path.read_bytes(), owner.path.stat().st_ino
    response = owner.api.settings()
    assert response["success"] is True and response["data"]["saved"] is True
    assert owner.path.read_bytes() == before and owner.path.stat().st_ino == inode


def test_connection_save_is_exact_two_field_write_with_legacy_modem_alias(owner):
    owner.config.update(
        {
            "radio_type": "pymc_tcp",
            "pymc_tcp": {"host": "synthetic-modem.invalid", "unknown_transport_key": 7},
        }
    )
    owner.path.write_text(yaml.safe_dump(owner.config))
    before = yaml.safe_load(owner.path.read_text())
    # Model load_config's real legacy normalization, while disk remains legacy.
    from repeater.modem_config import normalize_modem_config

    runtime_config = normalize_modem_config(owner.config, warn=False)
    owner.config.clear()
    owner.config.update(runtime_config)
    assert "pymc_tcp" not in owner.config and "pymc_tcp" in before
    response = owner.api.settings()
    assert response["success"] is True and response["data"]["saved"] is True
    after = yaml.safe_load(owner.path.read_text())
    actual_changes = changed_paths(before, after)
    print("legacy_changed_paths=", actual_changes)
    assert actual_changes == ["mcp.host"], (
        "Saving only MCP connection fields migrated unrelated modem/radio configuration"
    )


def test_complete_mcp_yaml_alias_is_not_mutated_outside_mcp(owner):
    owner.config["operator_template"] = owner.config["mcp"]
    owner.path.write_text(yaml.safe_dump(owner.config))
    # This is a real supported post-startup state: complete defaults need no edit.
    assert sync_missing_mcp_defaults(str(owner.path), owner.config) is False
    before = copy.deepcopy(owner.config["operator_template"])
    response = owner.api.settings()
    assert response["success"] is True
    after = yaml.safe_load(owner.path.read_text())
    print(
        "alias_changed_paths=",
        changed_paths(
            {"operator_template": before}, {"operator_template": after["operator_template"]}
        ),
    )
    assert after["operator_template"] == before, (
        "MCP connection edit changed an unrelated YAML-aliased mapping on disk"
    )
    assert owner.config["operator_template"] == before


def test_readback_does_not_confirm_superseded_mcp_config(owner, monkeypatch):
    read = owner.api._read_saved_config
    calls = []

    def superseded():
        calls.append(True)
        if len(calls) == 2:
            external = yaml.safe_load(owner.path.read_text())
            external["mcp"]["port"] = 8123
            owner.path.write_text(yaml.safe_dump(external))
        return read()

    monkeypatch.setattr(owner.api, "_read_saved_config", superseded)
    response = owner.api.settings()
    actual = yaml.safe_load(owner.path.read_text())
    print(
        "superseded_response=",
        {
            "success": response["success"],
            "response_port": response["data"]["settings"]["port"],
            "disk_port": actual["mcp"]["port"],
        },
    )
    assert (
        response["success"] is False
        or response["data"]["settings"]["port"] == actual["mcp"]["port"]
    ), "Readback observed different MCP settings but confirmed stale desired settings as success"
    assert response["data"]["saved"] is True


def test_refresh_reconciles_unconfirmed_save_before_reporting_current_settings(owner, monkeypatch):
    read = owner.api._read_saved_config
    calls = []

    def unconfirmed():
        calls.append(True)
        if len(calls) == 2:
            external = yaml.safe_load(owner.path.read_text())
            external["mcp"]["host"] = "127.0.0.3"
            owner.path.write_text(yaml.safe_dump(external))
            raise OSError("synthetic readback unavailable")
        return read()

    monkeypatch.setattr(owner.api, "_read_saved_config", unconfirmed)
    first = owner.api.settings()
    assert first["success"] is False and first["error_code"] == "save_unconfirmed"
    assert first["data"]["saved"] is True
    cherrypy.request.method = "GET"
    second = owner.api.settings()
    actual = yaml.safe_load(owner.path.read_text())
    print(
        "refresh_response=",
        {
            "success": second["success"],
            "response_host": second["data"]["settings"]["host"],
            "disk_host": actual["mcp"]["host"],
            "disk_read_calls": len(calls),
        },
    )
    assert (
        second["success"] is False or second["data"]["settings"]["host"] == actual["mcp"]["host"]
    ), "Recommended refresh cleared uncertainty without reading authoritative disk"
