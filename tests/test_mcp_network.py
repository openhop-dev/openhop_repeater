"""Automatic LAN endpoint selection, without public-IP services or DNS."""

import socket
from types import SimpleNamespace

import pytest

from repeater.mcp.config import parse_settings


def test_automatic_endpoint_uses_local_outbound_source_not_public_address(monkeypatch):
    from repeater.mcp import network

    probes = []

    def route(family):
        probes.append(family)
        return "192.168.1.23"

    monkeypatch.setattr(network, "_route_source", route)
    desired = parse_settings({"mcp": {"enabled": True}})
    effective = network.resolve_settings(desired)
    assert effective.host == "0.0.0.0"
    assert effective.public_url == ""
    assert effective.endpoint == "http://192.168.1.23:8001/mcp"
    assert effective.resource == desired.resource
    assert desired.origin == ""
    assert probes == [socket.AF_INET]


def test_explicit_url_does_not_probe_network(monkeypatch):
    from repeater.mcp import network

    def forbidden(*args):
        raise AssertionError("explicit URL must not trigger automatic discovery")

    monkeypatch.setattr(network, "_route_source", forbidden)
    settings = parse_settings(
        {"mcp": {"enabled": True, "public_url": "http://repeater.lan:8001/mcp"}}
    )
    assert network.resolve_settings(settings) is settings


@pytest.mark.parametrize("source", [None, "8.8.8.8", "127.0.0.1", "0.0.0.0"])
def test_offline_or_non_lan_route_uses_the_only_up_lan_interface(monkeypatch, source):
    import psutil
    from repeater.mcp import network

    monkeypatch.setattr(network, "_route_source", lambda family: source)
    monkeypatch.setattr(
        psutil,
        "net_if_addrs",
        lambda: {
            "lo": [SimpleNamespace(family=socket.AF_INET, address="127.0.0.1")],
            "eth0": [SimpleNamespace(family=socket.AF_INET, address="192.168.1.24")],
            "down": [SimpleNamespace(family=socket.AF_INET, address="10.1.1.2")],
        },
    )
    monkeypatch.setattr(
        psutil,
        "net_if_stats",
        lambda: {name: SimpleNamespace(isup=name != "down") for name in ("lo", "eth0", "down")},
    )
    effective = network.resolve_settings(parse_settings({"mcp": {"enabled": True}}))
    assert effective.endpoint == "http://192.168.1.24:8001/mcp"


@pytest.mark.parametrize(
    "host,port,path,expected",
    [
        ("192.168.1.25", 8001, "/mcp", "http://192.168.1.25:8001/mcp"),
        ("repeater.lan", 8001, "/mcp", "http://repeater.lan:8001/mcp"),
        ("fd12::25", 80, "/agent/mcp", "http://[fd12::25]/agent/mcp"),
    ],
)
def test_explicit_bind_is_its_own_automatic_connection_address(
    monkeypatch, host, port, path, expected
):
    from repeater.mcp import network

    monkeypatch.setattr(
        network, "_route_source", lambda family: pytest.fail("unexpected route probe")
    )
    settings = parse_settings({"mcp": {"enabled": True, "host": host, "port": port, "path": path}})
    assert network.resolve_settings(settings).endpoint == expected


def test_route_probe_uses_udp_getsockname_without_send_or_dns(monkeypatch):
    from repeater.mcp import network

    seen = []

    class Probe:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            seen.append("closed")

        def settimeout(self, timeout):
            assert 0 < timeout <= 0.25

        def connect(self, destination):
            seen.append(destination)

        def getsockname(self):
            return ("192.168.1.26", 12345)

    def make_socket(family, kind):
        assert (family, kind) == (socket.AF_INET, socket.SOCK_DGRAM)
        return Probe()

    monkeypatch.setattr(network.socket, "socket", make_socket)
    monkeypatch.setattr(network.socket, "getaddrinfo", lambda *args: pytest.fail("unexpected DNS"))
    assert network._route_source(socket.AF_INET) == "192.168.1.26"
    assert seen == [("192.0.2.1", 9), "closed"]


@pytest.mark.parametrize(
    "host,address,expected",
    [
        ("0.0.0.0", None, "http://127.0.0.1:8001/mcp"),
        ("::", "fd12::27", "http://[fd12::27]:8001/mcp"),
    ],
)
def test_family_and_safe_loopback_fallback(monkeypatch, host, address, expected):
    from repeater.mcp import network

    monkeypatch.setattr(network, "_route_source", lambda family: address)
    monkeypatch.setattr(network, "_interface_source", lambda family, cidrs: None)
    effective = network.resolve_settings(parse_settings({"mcp": {"enabled": True, "host": host}}))
    assert effective.endpoint == expected


def test_offline_multiple_interfaces_are_not_arbitrarily_advertised(monkeypatch):
    import psutil
    from repeater.mcp import network

    monkeypatch.setattr(network, "_route_source", lambda family: None)
    monkeypatch.setattr(
        psutil,
        "net_if_addrs",
        lambda: {
            "eth0": [SimpleNamespace(family=socket.AF_INET, address="192.168.1.2")],
            "eth1": [SimpleNamespace(family=socket.AF_INET, address="10.1.1.2")],
        },
    )
    monkeypatch.setattr(
        psutil,
        "net_if_stats",
        lambda: {name: SimpleNamespace(isup=True) for name in ("eth0", "eth1")},
    )
    assert (
        network.resolve_settings(parse_settings({"mcp": {"enabled": True}})).endpoint
        == "http://127.0.0.1:8001/mcp"
    )


def test_disabled_settings_never_discover_a_network(monkeypatch):
    from repeater.mcp import network

    monkeypatch.setattr(network, "_route_source", lambda family: pytest.fail("disabled discovery"))
    desired = parse_settings({})
    assert network.resolve_settings(desired) is desired
