"""Owner-facing MCP management through real CherryPy HTTP dispatch."""

import json
import threading
from http.client import HTTPConnection
from types import SimpleNamespace
from wsgiref.simple_server import WSGIRequestHandler, make_server

import cherrypy
import pytest
import yaml

from repeater.mcp import OptionalMCPService
from repeater.web.api_endpoints import APIEndpoints
from repeater.web.auth.cherrypy_tool import register_require_auth_tool


class QuietHandler(WSGIRequestHandler):
    def log_message(self, format, *args):
        pass


@pytest.fixture
def admin_http(tmp_path, monkeypatch):
    monkeypatch.setattr(cherrypy, "request", cherrypy._ThreadLocalProxy("request"))
    monkeypatch.setattr(cherrypy, "response", cherrypy._ThreadLocalProxy("response"))
    register_require_auth_tool()
    monkeypatch.setitem(
        cherrypy.config,
        "jwt_handler",
        SimpleNamespace(
            verify_jwt=lambda token: (
                {"sub": "admin", "client_id": "synthetic-owner"}
                if token == "synthetic-owner-session"
                else None
            )
        ),
    )
    monkeypatch.setitem(
        cherrypy.config,
        "token_manager",
        SimpleNamespace(
            verify_token=lambda token: (
                {"id": "synthetic-api-id", "name": "API fixture"}
                if token == "synthetic-api-key"
                else None
            )
        ),
    )
    config = {
        "setup_completed": True,
        "repeater": {
            "node_name": "MCP management fixture",
            "security": {"admin_password": "synthetic-only-password"},
        },
        "storage": {"storage_dir": str(tmp_path / "state")},
        "mcp": {"enabled": False},
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config))
    daemon = SimpleNamespace(config=config, config_path=str(path), _stop_requested=False)
    daemon.mcp_service = OptionalMCPService(daemon)
    api = APIEndpoints(config=config, config_path=str(path), daemon_instance=daemon)
    app = cherrypy.Application(
        SimpleNamespace(api=api), config={"/api": {"tools.require_auth.on": True}}
    )
    with make_server("127.0.0.1", 0, app, handler_class=QuietHandler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def request(endpoint="settings", method="GET", body=None, auth="owner", query=""):
            headers = {}
            if auth == "owner":
                headers["Authorization"] = "Bearer synthetic-owner-session"
            elif auth == "api":
                headers["X-API-Key"] = "synthetic-api-key"
            elif auth:
                headers["Authorization"] = "Bearer " + auth
            encoded = None
            if body is not None:
                headers["Content-Type"] = "application/json"
                encoded = json.dumps(body).encode()
            connection = HTTPConnection("127.0.0.1", server.server_port, timeout=8)
            try:
                connection.request(
                    method, "/api/mcp/" + endpoint + query, body=encoded, headers=headers
                )
                response = connection.getresponse()
                raw = response.read()
                try:
                    data = json.loads(raw)
                except ValueError:
                    data = None
                return response.status, dict(response.getheaders()), data
            finally:
                connection.close()

        try:
            yield SimpleNamespace(request=request, api=api, config=config, path=path, daemon=daemon)
        finally:
            server.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()


def test_owner_reads_disabled_settings_without_initializing_mcp_state(admin_http):
    status, headers, response = admin_http.request()
    assert status == 200
    assert response["success"] is True
    assert response["data"]["settings"]["enabled"] is False
    assert response["data"]["runtime"]["state"] == "disabled"
    assert response["data"]["runtime"]["effective_endpoint"] is None
    assert response["data"]["runtime"]["restart_required"] is False
    assert headers["Cache-Control"] == "no-store"
    assert not (admin_http.path.parent / "state" / "mcp").exists()


@pytest.mark.parametrize(
    "auth,query,expected",
    [
        (None, "", 401),
        ("bad-session", "", 401),
        ("api", "", 403),
        (None, "?token=synthetic-owner-session", 403),
    ],
)
def test_management_requires_header_web_session(admin_http, auth, query, expected):
    status, _, response = admin_http.request(auth=auth, query=query)
    assert status == expected
    assert response is not None and response["success"] is False


def test_settings_snapshot_excludes_unknown_secret_fields(admin_http):
    admin_http.config["mcp"].update(
        {
            "agent_token": "synthetic-secret-that-must-not-leak",
            "auth": {"mode": "oauth", "client_secret": "synthetic-secret-that-must-not-leak"},
        }
    )
    status, _, response = admin_http.request()
    assert status == 200
    assert "synthetic-secret-that-must-not-leak" not in json.dumps(response)
    assert "agent_token" not in response["data"]["settings"]
    assert "client_secret" not in response["data"]["settings"]["auth"]


@pytest.mark.parametrize(
    "mode,explicit_host,expected_host,resource",
    [
        ("oauth", None, "127.0.0.1", "https://mcp.example.test/mcp"),
        ("oauth", "0.0.0.0", "0.0.0.0", "https://mcp.example.test/mcp"),
        ("token", None, "0.0.0.0", "http://192.168.1.50:8001/mcp"),
    ],
)
def test_settings_roundtrip_preserves_profile_bind_defaults(
    admin_http, mode, explicit_host, expected_host, resource
):
    from repeater.mcp.config import parse_settings

    section = {"enabled": True, "public_url": resource, "auth": {"mode": mode}}
    if explicit_host is not None:
        section["host"] = explicit_host
    admin_http.config["mcp"] = section
    original = parse_settings(admin_http.config)
    admin_http.daemon.mcp_service = SimpleNamespace(
        service=SimpleNamespace(settings=original),
        health=lambda **kwargs: {
            "state": "running",
            "reason": "ready",
            "effective_endpoint": resource,
        },
    )
    assert original.host == expected_host
    status, _, response = admin_http.request()
    assert status == 200
    assert response["data"]["runtime"]["restart_required"] is False
    desired = response["data"]["settings"]
    assert desired["host"] == expected_host
    status, _, saved = admin_http.request(method="POST", body=desired)
    assert status == 200, saved
    assert saved["data"]["saved"] is True
    persisted = yaml.safe_load(admin_http.path.read_text())
    assert parse_settings(persisted) == original
    assert admin_http.config["repeater"]["node_name"] == "MCP management fixture"


def test_settings_snapshot_excludes_credentials_embedded_in_invalid_url(admin_http):
    admin_http.config["mcp"]["public_url"] = (
        "http://account:synthetic-url-secret@192.168.1.50:8001/mcp"
    )
    status, _, response = admin_http.request()
    assert status == 200
    assert response["data"]["settings"]["public_url"] == ""
    assert "synthetic-url-secret" not in json.dumps(response)


def test_owner_saves_settings_through_real_manager_with_restart_required(admin_http):
    before_name = admin_http.config["repeater"]["node_name"]
    status, _, response = admin_http.request(
        method="POST",
        body={
            "enabled": True,
            "host": "127.0.0.1",
            "port": 18001,
            "public_url": "https://mcp.example.test/mcp",
            "auth": {"mode": "oauth"},
        },
    )
    assert status == 200, response
    assert response["success"] is True
    assert response["data"]["saved"] is True
    assert response["data"]["restart_required"] is True
    assert response["data"]["runtime"]["effective_endpoint"] is None
    assert response["data"]["runtime"]["state"] == "disabled"
    assert response["data"]["runtime"]["restart_required"] is True
    persisted = yaml.safe_load(admin_http.path.read_text())
    assert persisted["mcp"]["port"] == 18001
    assert persisted["repeater"]["node_name"] == before_name
    assert admin_http.config["mcp"]["auth"]["mode"] == "oauth"


@pytest.mark.parametrize(
    "body",
    [
        {"port": True},
        {"agent_token": "synthetic-secret"},
        {"auth": {"client_secret": "synthetic-secret"}},
        ["not", "settings"],
    ],
)
def test_invalid_settings_are_rejected_without_writes(admin_http, body):
    before = admin_http.path.read_bytes()
    status, _, response = admin_http.request(method="POST", body=body)
    assert status == 400
    assert response["success"] is False
    assert admin_http.path.read_bytes() == before
    assert admin_http.config["mcp"] == {"enabled": False}


def test_settings_write_failure_keeps_memory_and_disk_unchanged(admin_http, monkeypatch):
    import repeater.config_manager as config_module

    before = admin_http.path.read_bytes()
    real_replace = config_module.os.replace

    def fail_config_replace(source, target):
        if str(target) == str(admin_http.path):
            raise OSError("synthetic atomic replace failure")
        return real_replace(source, target)

    monkeypatch.setattr(config_module.os, "replace", fail_config_replace)
    status, _, response = admin_http.request(method="POST", body={"port": 18002})
    assert status == 500
    assert response["success"] is False
    assert response["error_code"] == "save_failed"
    assert admin_http.path.read_bytes() == before
    assert admin_http.config["mcp"] == {"enabled": False}


def test_empty_token_list_does_not_create_state(admin_http):
    status, headers, response = admin_http.request("tokens")
    assert status == 200
    assert response == {"success": True, "data": {"tokens": []}}
    assert headers["Cache-Control"] == "no-store"
    assert not (admin_http.path.parent / "state" / "mcp").exists()


def test_create_requires_running_effective_token_profile(admin_http):
    status, _, response = admin_http.request(
        "create_token", "POST", {"name": "Agent", "expires_days": 365, "access": "read_only"}
    )
    assert status == 409
    assert response["error_code"] == "mcp_not_ready"
    assert "token" not in response
    assert not (admin_http.path.parent / "state" / "mcp").exists()


def test_revoke_absent_token_is_idempotent_without_creating_state(admin_http):
    status, _, response = admin_http.request("revoke_token", "POST", {"id": "nonexistent-token-id"})
    assert status == 200
    assert response == {"success": True, "data": {"revoked": False}}
    assert not (admin_http.path.parent / "state" / "mcp").exists()


@pytest.mark.parametrize(
    "endpoint,method,body",
    [
        ("tokens", "GET", None),
        ("create_token", "POST", {"name": "Agent", "access": "read_only"}),
        ("revoke_token", "POST", {"id": "id"}),
    ],
)
def test_token_management_rejects_api_credentials(admin_http, endpoint, method, body):
    status, _, response = admin_http.request(endpoint, method, body, auth="api")
    assert status == 403
    assert response["error_code"] == "owner_session_required"


@pytest.mark.parametrize(
    "endpoint,body",
    [
        ("create_token", {"name": "Agent", "expires_days": True, "access": "read_only"}),
        ("create_token", {"name": "Agent", "expires_days": 366, "access": "read_only"}),
        ("create_token", {"name": "", "access": "read_only"}),
        ("create_token", {"name": "Agent", "scope": "admin", "access": "read_only"}),
        ("revoke_token", {"id": ""}),
        ("revoke_token", {"id": "id", "token": "synthetic-unaccepted-secret"}),
    ],
)
def test_token_management_rejects_invalid_requests_before_state_access(admin_http, endpoint, body):
    status, _, response = admin_http.request(endpoint, "POST", body)
    assert status == 400
    assert response["success"] is False
    assert not (admin_http.path.parent / "state" / "mcp").exists()


def test_mcp_management_openapi_covers_routes_and_secret_boundaries():
    from pathlib import Path
    import runpy

    root = Path(__file__).resolve().parents[1]
    spec = yaml.safe_load((root / "repeater/web/openapi.yaml").read_text())
    expected = {
        "/mcp/settings": {"get", "post"},
        "/mcp/tokens": {"get"},
        "/mcp/create_token": {"post"},
        "/mcp/revoke_token": {"post"},
    }
    for path, methods in expected.items():
        assert path in spec["paths"]
        assert methods.issubset(spec["paths"][path])
    schemas = spec["components"]["schemas"]
    metadata = schemas["MCPAgentToken"]
    assert set(metadata["properties"]) == {
        "id",
        "name",
        "access",
        "scope",
        "created_at",
        "expires_at",
        "last_used_at",
    }
    assert "access" in metadata["required"]
    assert metadata["properties"]["access"]["enum"] == ["read_only", "read_write"]
    assert metadata["properties"]["scope"]["enum"] == ["openhop:read", "openhop:read openhop:write"]
    create = spec["paths"]["/mcp/create_token"]["post"]["requestBody"]["content"][
        "application/json"
    ]["schema"]
    assert "access" in create["required"]
    assert create["properties"]["access"]["enum"] == ["read_only", "read_write"]
    assert "default" not in create["properties"]["access"]
    assert metadata["properties"]["created_at"]["type"] == "number"
    assert metadata["properties"]["last_used_at"]["nullable"] is True
    checker = runpy.run_path(str(root / "scripts/check_openapi_contract.py"))
    routes = checker["_collect_routes"]()
    assert set(expected).issubset(routes)


def test_mcp_settings_schema_matches_import_schema_and_runtime_fields():
    from dataclasses import fields
    from pathlib import Path
    from repeater.mcp.config import MCPAuthSettings, MCPSettings

    root = Path(__file__).resolve().parents[1]
    schemas = yaml.safe_load((root / "repeater/web/openapi.yaml").read_text())["components"][
        "schemas"
    ]

    def resolve(schema):
        while "$ref" in schema:
            schema = schemas[schema["$ref"].rsplit("/", 1)[1]]
        return schema

    expected = {field.name for field in fields(MCPSettings)} - {"issuer"}
    for name in ("MCPSettings", "MCPConfig"):
        schema = resolve(schemas[name])
        assert set(schema["properties"]) == expected
        auth = resolve(schema["properties"]["auth"])
        assert set(auth["properties"]["mode"]["enum"]) == {"token", "oauth"}
        assert auth["properties"]["mode"]["default"] == MCPAuthSettings().mode
        assert schema["properties"]["host"]["default"] == MCPSettings().host


@pytest.fixture
def running_token_service(admin_http):
    from repeater.mcp.config import parse_settings
    from repeater.mcp.tokens import MCPTokenStore

    profile = {
        "enabled": True,
        "host": "127.0.0.1",
        "port": 18001,
        "public_url": "http://127.0.0.1:18001/mcp",
        "auth": {"mode": "token"},
    }
    admin_http.config["mcp"] = profile
    admin_http.path.write_text(yaml.safe_dump(admin_http.config))
    settings = parse_settings(admin_http.config)
    store = MCPTokenStore(
        admin_http.path.parent / "state" / "mcp",
        lambda: admin_http.config["repeater"]["security"]["admin_password"],
        max_tokens=16,
    )
    admin_http.daemon.mcp_service.service = SimpleNamespace(
        settings=settings, store=store, health=lambda: {"state": "running", "reason": "ready"}
    )
    try:
        yield store, settings
    finally:
        store.close()
        admin_http.daemon.mcp_service.service = None


@pytest.mark.parametrize("access", ["read_only", "read_write"])
def test_owner_selects_required_access_and_reads_back_actual_scope(
    admin_http, running_token_service, access
):
    store, settings = running_token_service
    status, _, response = admin_http.request(
        "create_token", "POST", {"name": "Agent", "expires_days": 1, "access": access}
    )
    assert status == 200, response
    issued = response["data"]
    scopes = ["openhop:read"] + (["openhop:write"] if access == "read_write" else [])
    assert issued["token_info"]["access"] == access
    assert issued["token_info"]["scope"] == " ".join(scopes)
    assert store.verify(issued["token"], settings.public_url)["scopes"] == scopes
    metadata = admin_http.request("tokens")[2]["data"]["tokens"][0]
    assert metadata["access"] == access
    assert metadata["scope"] == " ".join(scopes)
    assert issued["token"] not in json.dumps(metadata)


@pytest.mark.parametrize(
    "access", [None, "read", "write", "READ_ONLY", "read-write", "", True, [], {}]
)
def test_owner_rejects_invalid_access_before_issuing(admin_http, running_token_service, access):
    store, _ = running_token_service
    status, _, response = admin_http.request(
        "create_token", "POST", {"name": "Agent", "access": access}
    )
    assert status == 400
    assert response["error_code"] == "invalid_request"
    assert store.list_tokens() == []


def test_owner_rejects_missing_access_before_issuing(admin_http, running_token_service):
    store, _ = running_token_service
    status, _, response = admin_http.request("create_token", "POST", {"name": "Agent"})
    assert status == 400
    assert response["error_code"] == "invalid_request"
    assert store.list_tokens() == []


def test_owner_created_token_is_usable_hash_only_and_independently_revocable(
    admin_http, running_token_service
):
    store, settings = running_token_service
    created = []
    for name in ("First agent", "Second agent"):
        status, headers, response = admin_http.request(
            "create_token", "POST", {"name": name, "expires_days": 365, "access": "read_only"}
        )
        assert status == 200
        assert headers["Cache-Control"] == "no-store"
        assert set(response["data"]) == {"token", "token_info"}
        created.append(response["data"])
    first, second = created
    assert store.verify(first["token"], settings.public_url) is not None
    assert store.verify(second["token"], settings.public_url) is not None
    assert store.verify(first["token"], settings.public_url + "/wrong-resource") is None
    status, _, listed = admin_http.request("tokens")
    assert status == 200
    assert {item["name"] for item in listed["data"]["tokens"]} == {"First agent", "Second agent"}
    metadata = json.dumps(listed)
    leaked = any(item["token"] in metadata for item in created)
    assert not leaked
    assert "token_hash" not in metadata
    assert all(item["last_used_at"] is not None for item in listed["data"]["tokens"])
    database = (store.directory / store.DB_NAME).read_bytes()
    leaked_on_disk = any(item["token"].encode() in database for item in created)
    assert not leaked_on_disk
    assert admin_http.request("settings", auth=first["token"])[0] == 401
    identifier = first["token_info"]["id"]
    status, _, revoked = admin_http.request("revoke_token", "POST", {"id": identifier})
    assert status == 200 and revoked["data"]["revoked"] is True
    assert store.verify(first["token"], settings.public_url) is None
    assert store.verify(second["token"], settings.public_url) is not None
    assert (
        admin_http.request("revoke_token", "POST", {"id": identifier})[2]["data"]["revoked"]
        is False
    )
    assert {item["id"] for item in admin_http.request("tokens")[2]["data"]["tokens"]} == {
        second["token_info"]["id"]
    }


def test_owner_creation_respects_configured_runtime_quota_above_default(
    admin_http, running_token_service
):
    from repeater.mcp.config import parse_settings
    from repeater.mcp.tokens import MCPTokenStore

    previous, _ = running_token_service
    previous.close()
    admin_http.config["mcp"]["limits"] = {"max_active_grants": 256}
    settings = parse_settings(admin_http.config)
    store = MCPTokenStore(
        previous.directory,
        lambda: admin_http.config["repeater"]["security"]["admin_password"],
        max_tokens=256,
    )
    admin_http.daemon.mcp_service.service = SimpleNamespace(
        settings=settings, store=store, health=lambda: {"state": "running", "reason": "ready"}
    )
    try:
        for index in range(128):
            store.issue(f"Synthetic quota fixture {index}", settings.public_url, access="read_only")
        status, _, _ = admin_http.request(
            "create_token",
            "POST",
            {"name": "Beyond default, within selected quota", "access": "read_only"},
        )
        assert status == 200
    finally:
        store.close()


def test_no_token_issuance_for_disabled_monitoring(admin_http, running_token_service):
    from dataclasses import replace
    from repeater.mcp.config import MCPPermissions

    _, settings = running_token_service
    admin_http.config["mcp"]["permissions"] = {"monitoring": False}
    admin_http.daemon.mcp_service.service.settings = replace(
        settings, permissions=MCPPermissions(False)
    )
    status, _, response = admin_http.request(
        "create_token", "POST", {"name": "Agent", "access": "read_only"}
    )
    assert status == 409
    assert response["error_code"] == "mcp_not_ready"


def test_token_names_with_unicode_controls_are_input_errors(admin_http, running_token_service):
    status, _, response = admin_http.request(
        "create_token", "POST", {"name": "Invisible\u200bname", "access": "read_only"}
    )
    assert status == 400
    assert response["error_code"] == "invalid_request"


def test_missing_initialized_token_database_is_not_reported_as_an_empty_list(
    admin_http, running_token_service
):
    store, _ = running_token_service
    (store.directory / store.DB_NAME).unlink()
    status, _, response = admin_http.request("tokens")
    assert status == 503
    assert response["error_code"] == "mcp_state_unavailable"
