"""Pure optional MCP configuration; no framework/SDK/runtime initialization."""

import importlib
from dataclasses import FrozenInstanceError

import pytest


def test_absent_and_disabled_return_immutable_safe_defaults():
    settings = importlib.import_module("repeater.mcp.config").parse_settings({})
    assert settings.enabled is False
    assert (settings.host, settings.port, settings.path, settings.public_url, settings.issuer) == (
        "0.0.0.0",
        8001,
        "/mcp",
        "",
        "",
    )
    assert settings.auth.mode == "token"
    assert settings.allowed_origins == settings.trusted_proxy_cidrs == ()
    with pytest.raises(FrozenInstanceError):
        settings.enabled = True


@pytest.mark.parametrize("root", [None, [], "disabled", 0, False])
def test_malformed_mcp_root_is_rejected_even_when_inactive(root):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings({"mcp": root})


@pytest.mark.parametrize("enabled", [None, 0, 1, "true", "false", [], {}])
def test_enabled_requires_a_real_boolean(enabled):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings({"mcp": {"enabled": enabled}})


def test_disabled_skips_all_inactive_field_validation_without_mutation():
    from repeater.mcp.config import parse_settings

    config = {"mcp": {"enabled": False, "port": "ignored", "auth": [], "public_url": object()}}
    before = config["mcp"].copy()
    assert not parse_settings(config).enabled
    assert config["mcp"] == before


def _enabled(**updates):
    return {
        "mcp": {
            "enabled": True,
            "public_url": "https://monitor.example/mcp",
            "auth": {"mode": "oauth"},
            **updates,
        }
    }


def test_enabled_public_resource_and_root_issuer_are_normalized():
    from repeater.mcp.config import parse_settings

    settings = parse_settings(_enabled(host="0.0.0.0", port=9001))
    assert settings.enabled
    assert settings.host == "0.0.0.0" and settings.port == 9001
    assert settings.public_url == "https://monitor.example/mcp"
    assert settings.issuer == "https://monitor.example"


@pytest.mark.parametrize("port", [True, False, 0, 65536, "8001", 1.0, None])
def test_bind_port_is_a_bounded_real_integer(port):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(port=port))


@pytest.mark.parametrize(
    "host", ["", None, "http://localhost", "[::1]", "::1%lo", "bad host", "a/b"]
)
def test_bind_host_must_be_valid_literal_or_hostname(host):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(host=host))


@pytest.mark.parametrize(
    "path",
    [
        "",
        "mcp",
        "/",
        "//mcp",
        "/a/../mcp",
        "/./mcp",
        "/mcp/",
        "/mcp?x=1",
        "/mcp#fragment",
        "/mcp%2fadmin",
        "/a\\b",
        "/authorize",
        "/token/x",
        "/consent",
        "/register",
        "/revoke",
        "/.well-known",
        "/.well-known/x",
    ],
)
def test_noncanonical_or_reserved_resource_paths_are_rejected(path):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(path=path, public_url=f"https://monitor.example{path}"))


@pytest.mark.parametrize(
    "url",
    [
        "",
        None,
        "monitor.example/mcp",
        "ftp://monitor.example/mcp",
        "https://person:private@monitor.example/mcp",
        "https://monitor.example/mcp?x=1",
        "https://monitor.example/mcp#x",
        "https://monitor.example/other",
        "https://monitor.example/mcp/",
        "https://MONITOR.example/mcp",
        "https://monitor.example:443/mcp",
        "https://monitor.example:/mcp",
        "https://monitor.example./mcp",
        "https://monitor.example/%6dcp",
        "https://monitor.example//mcp",
        "https://monitor.example:0/mcp",
        "https://monitor.example:65536/mcp",
    ],
)
def test_public_url_must_exactly_identify_canonical_resource(url):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError) as caught:
        parse_settings(_enabled(public_url=url))
    assert "private" not in str(caught.value)
    assert caught.value.code


@pytest.mark.parametrize(
    "bind,public", [("127.0.0.1", "http://127.0.0.1:8001/mcp"), ("::1", "http://[::1]:8001/mcp")]
)
def test_plain_http_requires_explicit_literal_loopback_exception(bind, public):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(host=bind, public_url=public))
    settings = parse_settings(_enabled(host=bind, public_url=public, allow_insecure_loopback=True))
    assert settings.issuer == public.removesuffix("/mcp")


@pytest.mark.parametrize(
    "bind,public",
    [
        ("0.0.0.0", "http://127.0.0.1:8001/mcp"),
        ("127.0.0.1", "http://localhost:8001/mcp"),
        ("localhost", "http://127.0.0.1:8001/mcp"),
        ("192.168.1.2", "http://192.168.1.2:8001/mcp"),
        ("127.0.0.1", "http://monitor.example/mcp"),
    ],
)
def test_no_plaintext_lan_or_hostname_exception(bind, public):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(host=bind, public_url=public, allow_insecure_loopback=True))


def test_exact_origins_and_canonical_proxy_cidrs_are_immutable():
    from repeater.mcp.config import parse_settings

    settings = parse_settings(
        _enabled(
            allowed_origins=["https://ui.example", "https://ui.example:8443"],
            trusted_proxy_cidrs=["192.0.2.0/24", "2001:db8::/32"],
        )
    )
    assert settings.allowed_origins == ("https://ui.example", "https://ui.example:8443")
    assert settings.trusted_proxy_cidrs == ("192.0.2.0/24", "2001:db8::/32")


@pytest.mark.parametrize(
    "origins",
    [
        "*",
        ["*"],
        ["null"],
        ["https://ui.example/"],
        ["https://*.example"],
        ["https://user:private@ui.example"],
        ["https://ui.example/path"],
        ["https://ui.example?x=1"],
        ["HTTPS://ui.example"],
        ["http://ui.example"],
        [None],
        None,
    ],
)
def test_origins_must_be_exact_canonical_secure_origins(origins):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(allowed_origins=origins))


@pytest.mark.parametrize(
    "cidrs",
    [
        None,
        "127.0.0.1/32",
        ["bad"],
        ["192.0.2.0/99"],
        [True],
        ["http://proxy.example"],
        ["192.0.2.1"],
    ],
)
def test_proxy_trust_requires_valid_cidr_list(cidrs):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(trusted_proxy_cidrs=cidrs))


def test_plaintext_loopback_must_not_trust_proxies():
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(
            _enabled(
                public_url="http://127.0.0.1:8001/mcp",
                allow_insecure_loopback=True,
                trusted_proxy_cidrs=["127.0.0.0/8"],
            )
        )


@pytest.mark.parametrize(
    "http_host,mcp_host",
    [
        ("0.0.0.0", "127.0.0.1"),
        ("127.0.0.1", "127.0.0.1"),
        ("::", "::1"),
        ("localhost", "127.0.0.1"),
        ("127.0.0.1", "localhost"),
    ],
)
def test_enabled_web_listener_collision_is_rejected(http_host, mcp_host):
    from repeater.mcp.config import ConfigError, parse_settings

    config = _enabled(host=mcp_host)
    config["http"] = {"enabled": True, "host": http_host, "port": 8001}
    with pytest.raises(ConfigError):
        parse_settings(config)
    config["http"]["enabled"] = False
    assert parse_settings(config).enabled


_LIMIT_DEFAULTS = {
    "max_concurrent_calls": 4,
    "max_pending_calls": 4,
    "request_timeout_seconds": 15,
    "oauth_request_timeout_seconds": 8,
    "max_concurrent_auth_requests": 4,
    "max_pending_authorizations": 64,
    "max_registered_clients": 128,
    "max_active_grants": 128,
    "max_rows": 200,
    "max_history_hours": 168,
    "max_request_bytes": 65536,
    "max_response_bytes": 65536,
}


def test_all_auth_permission_and_limit_keys_are_effective_and_frozen():
    from repeater.mcp.config import parse_settings

    defaults = parse_settings(_enabled())
    for key, value in _LIMIT_DEFAULTS.items():
        assert getattr(defaults.limits, key) == value
    overrides = {
        key: value - 1 if key in {"max_rows", "max_history_hours"} else value + 1
        for key, value in _LIMIT_DEFAULTS.items()
    }
    settings = parse_settings(
        _enabled(
            auth={
                "mode": "oauth",
                "access_token_minutes": 12,
                "refresh_token_days": 7,
                "authorization_code_seconds": 90,
                "allow_dynamic_registration": False,
            },
            permissions={"monitoring": False},
            limits=overrides,
        )
    )
    assert settings.auth.access_token_minutes == 12
    assert settings.auth.refresh_token_days == 7
    assert settings.auth.authorization_code_seconds == 90
    assert settings.auth.allow_dynamic_registration is False
    assert settings.permissions.monitoring is False
    for key, value in overrides.items():
        assert getattr(settings.limits, key) == value
    with pytest.raises(FrozenInstanceError):
        settings.auth.mode = "none"
    with pytest.raises(FrozenInstanceError):
        settings.permissions.monitoring = True
    with pytest.raises(FrozenInstanceError):
        settings.limits.max_rows = 1


@pytest.mark.parametrize("section", ["auth", "permissions", "limits"])
@pytest.mark.parametrize("value", [None, [], "invalid", False])
def test_active_nested_sections_require_mappings(section, value):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(**{section: value}))


@pytest.mark.parametrize("mode", ["none", "token", "password", "OAUTH", "", None, False])
def test_authentication_modes_are_explicit_and_bounded(mode):
    from repeater.mcp.config import ConfigError, parse_settings

    if mode == "token":
        assert parse_settings(_enabled(auth={"mode": mode})).auth.mode == "token"
    else:
        with pytest.raises(ConfigError):
            parse_settings(_enabled(auth={"mode": mode}))


@pytest.mark.parametrize("field", list(_LIMIT_DEFAULTS))
@pytest.mark.parametrize(
    "value", [None, True, False, -1, 1.5, "4", float("nan"), float("inf"), 10**20]
)
def test_limits_are_strict_finite_bounded_integers(field, value):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(limits={field: value}))


@pytest.mark.parametrize(
    "field", ["access_token_minutes", "refresh_token_days", "authorization_code_seconds"]
)
@pytest.mark.parametrize("value", [None, True, 0, -1, 1.5, "15", float("inf"), 10**20])
def test_token_lifetimes_are_bounded_real_integers(field, value):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(auth={field: value}))


@pytest.mark.parametrize("value", [None, 0, 1, "true", [], {}])
@pytest.mark.parametrize(
    "section,field",
    [
        (None, "allow_insecure_loopback"),
        ("auth", "allow_dynamic_registration"),
        ("permissions", "monitoring"),
    ],
)
def test_active_flags_require_real_booleans(section, field, value):
    from repeater.mcp.config import ConfigError, parse_settings

    updates = {field: value} if section is None else {section: {field: value}}
    with pytest.raises(ConfigError):
        parse_settings(_enabled(**updates))


@pytest.mark.parametrize(
    "updates",
    [
        {"unknown": True},
        {"auth": {"unknown": True}},
        {"permissions": {"write": True}},
        {"limits": {"unbounded": True}},
    ],
)
def test_unknown_active_keys_fail_safely_without_echoing_input(updates):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError) as caught:
        parse_settings(_enabled(**updates))
    assert "unknown" not in str(caught.value) and "unbounded" not in str(caught.value)


def test_example_documents_every_supported_operator_key_and_default():
    from dataclasses import fields
    from pathlib import Path

    import yaml
    from repeater.mcp.config import MCPSettings, parse_settings

    example = yaml.safe_load(
        (Path(__file__).resolve().parents[1] / "config.yaml.example").read_text()
    )
    documented = example["mcp"]
    assert set(documented) == {f.name for f in fields(MCPSettings)} - {"issuer"}
    for section in ("auth", "permissions", "limits"):
        assert set(documented[section]) == {f.name for f in fields(getattr(MCPSettings(), section))}
    documented["enabled"] = True
    documented["public_url"] = "https://monitor.example/mcp"
    settings = parse_settings(example)
    assert settings.auth.mode == "token"
    assert settings.auth == MCPSettings().auth
    assert settings.permissions == MCPSettings().permissions
    assert settings.limits == MCPSettings().limits


@pytest.mark.parametrize("key", ["allowed_origins", "trusted_proxy_cidrs"])
def test_retained_trust_configuration_has_bounded_entry_count(key):
    from repeater.mcp.config import ConfigError, parse_settings

    entry = "https://ui.example" if key == "allowed_origins" else "127.0.0.1/32"
    with pytest.raises(ConfigError):
        parse_settings(_enabled(**{key: [entry] * 65}))


def test_nested_resource_path_and_nondefault_port_keep_root_issuer():
    from repeater.mcp.config import parse_settings

    settings = parse_settings(
        _enabled(path="/api/v1/mcp", public_url="https://[::1]:8443/api/v1/mcp")
    )
    assert settings.issuer == "https://[::1]:8443"
    assert settings.path == "/api/v1/mcp"


@pytest.mark.parametrize("host", ["0.0.0.0", "127.0.0.1", "192.0.2.2"])
@pytest.mark.parametrize("public", ["https://monitor.example/mcp", "https://127.0.0.1:8001/mcp"])
def test_loopback_exception_cannot_disable_https_on_an_https_profile(host, public):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(host=host, public_url=public, allow_insecure_loopback=True))


@pytest.mark.parametrize("field,value", [("max_rows", 201), ("max_history_hours", 169)])
def test_monitoring_bounds_cannot_exceed_agreed_release_ceilings(field, value):
    from repeater.mcp.config import ConfigError, parse_settings

    with pytest.raises(ConfigError):
        parse_settings(_enabled(limits={field: value}))
