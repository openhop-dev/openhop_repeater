"""Configured MCP opt-in is distinct from runtime readiness and SDK loading."""

from types import SimpleNamespace

import pytest

from repeater.mcp import OptionalMCPService


@pytest.mark.parametrize(
    "config, enabled",
    [
        ({}, False),
        ({"mcp": {}}, False),
        ({"mcp": None}, False),
        ({"mcp": {"enabled": False}}, False),
        ({"mcp": {"enabled": "true"}}, False),
        ({"mcp": {"enabled": 1}}, False),
        ({"mcp": {"enabled": True}}, True),
    ],
)
@pytest.mark.parametrize("state", ["disabled", "starting", "running", "failed", "stopped"])
def test_detailed_health_reports_only_explicit_yaml_opt_in(config, enabled, state):
    wrapper = OptionalMCPService(SimpleNamespace(config=config))
    wrapper._health = {"state": state, "reason": "synthetic-state"}
    # No listener or SDK initialization is needed to expose this safe flag.
    health = wrapper.health(details=True)
    assert health["enabled"] is enabled
    assert health["state"] == state
    assert health["effective_endpoint"] is None
    assert health["capability_groups"] == []
    # The concise health contract feeds a two-argument startup log; preserve it.
    assert wrapper.health() == {"state": state, "reason": "synthetic-state"}


def test_health_schema_names_yaml_opt_in_separately_from_runtime_state():
    from pathlib import Path

    import yaml

    spec = yaml.safe_load((Path(__file__).parents[1] / "repeater/web/openapi.yaml").read_text())
    schema = spec["components"]["schemas"]["MCPHealth"]
    assert schema["properties"]["enabled"]["type"] == "boolean"
    assert schema["properties"]["enabled"]["default"] is False
    assert "enabled" in schema["required"]
    assert "resource_close_failed" in schema["properties"]["reason"]["enum"]


def test_opt_in_flag_does_not_depend_on_monitoring_permission_or_success():
    daemon = SimpleNamespace(
        config={"mcp": {"enabled": True, "permissions": {"monitoring": False}}}
    )
    wrapper = OptionalMCPService(daemon)
    wrapper._health = {"state": "failed", "reason": "bind_failed"}
    assert wrapper.health(details=True)["enabled"] is True
    daemon.config["mcp"]["enabled"] = False
    assert wrapper.health(details=True)["enabled"] is False
