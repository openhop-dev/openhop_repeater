"""Token-only public contract; retired settings cannot reactivate an OAuth server."""

import copy
from dataclasses import asdict
from pathlib import Path

import pytest
import yaml

from repeater.mcp.config import ConfigError, parse_settings
from tests.test_mcp_admin_endpoints import admin_http as admin_http


@pytest.mark.parametrize(
    "field,value",
    [
        ("auth", {"mode": "oauth"}),
        ("auth", {"mode": "token"}),
        ("allow_insecure_loopback", True),
        ("trusted_proxy_cidrs", ["127.0.0.0/8"]),
        ("origin", "http://127.0.0.1:8001"),
    ],
)
def test_removed_configuration_is_rejected(field, value):
    root = {"enabled": True, "public_url": "http://127.0.0.1:8001/mcp", field: value}
    with pytest.raises(ConfigError):
        parse_settings({"mcp": root})


@pytest.mark.parametrize(
    "name",
    [
        "oauth_request_timeout_seconds",
        "max_active_grants",
        "max_pending_authorizations",
        "max_registered_clients",
    ],
)
def test_removed_limits_are_rejected(name):
    with pytest.raises(ConfigError):
        parse_settings(
            {
                "mcp": {
                    "enabled": True,
                    "public_url": "http://127.0.0.1:8001/mcp",
                    "limits": {name: 8},
                }
            }
        )


def test_settings_http_rejects_non_connection_edits_without_changing_disk_or_memory(admin_http):
    before_bytes = admin_http.path.read_bytes()
    before = copy.deepcopy(admin_http.config)
    status, _, response = admin_http.request(method="POST", body={"port": 18002})
    assert status == 400
    assert response["success"] is False
    assert admin_http.config == before
    assert admin_http.path.read_bytes() == before_bytes


def test_settings_http_exposes_only_token_configuration_and_runtime(admin_http):
    status, _, response = admin_http.request()
    assert status == 200
    settings = response["data"]["settings"]
    assert (
        not {"auth", "issuer", "origin", "allow_insecure_loopback", "trusted_proxy_cidrs"}
        & settings.keys()
    )
    assert set(response["data"]["runtime"]) == {
        "state",
        "reason",
        "effective_endpoint",
        "restart_required",
    }


def test_token_store_has_no_oauth_flow_operations(tmp_path):
    from repeater.mcp.tokens import MCPTokenStore

    store = MCPTokenStore(tmp_path / "mcp", lambda: "synthetic-owner")
    try:
        for name in (
            "register_client",
            "create_pending",
            "complete_pending",
            "exchange_code",
            "refresh",
            "list_grants",
            "revoke_grant",
            "revoke_all",
        ):
            assert not hasattr(store, name), name
    finally:
        store.close()


def test_computed_origin_and_token_limits():
    settings = parse_settings(
        {
            "mcp": {
                "enabled": True,
                "public_url": "http://127.0.0.1:8001/mcp",
                "limits": {"max_agent_tokens": 9, "auth_request_timeout_seconds": 3},
            }
        }
    )
    assert settings.origin == "http://127.0.0.1:8001"
    assert settings.limits.max_agent_tokens == 9
    assert settings.limits.auth_request_timeout_seconds == 3
    assert "auth" not in asdict(settings)


def test_status_schema_and_narrow_connection_save_contract_are_separate():
    spec = yaml.safe_load((Path(__file__).parents[1] / "repeater/web/openapi.yaml").read_text())
    assert set(spec["paths"]["/mcp/settings"]) == {"get", "post"}
    data = spec["components"]["schemas"]["MCPSettingsResponse"]["properties"]["data"]
    assert set(data["properties"]) == {"settings", "runtime"}
    body = spec["paths"]["/mcp/settings"]["post"]["requestBody"]["content"]["application/json"][
        "schema"
    ]
    assert set(body["properties"]) == set(body["required"]) == {"host", "public_url"}
    assert body["additionalProperties"] is False
