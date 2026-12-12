"""MeshCore 1.19: a TRANSPORT_FLOOD with transport code 0 is the wildcard scope."""

from unittest.mock import patch

import pytest
from openhop_core.protocol.region_map import REGION_DENY_FLOOD, capture_recv_region

from repeater.region_map_builder import build_region_map

from .test_engine import _make_transport_flood_packet, handler  # noqa: F401


@pytest.mark.parametrize("allow", [True, False])
def test_scope_zero_follows_the_unscoped_policy(handler, allow):  # noqa: F811
    handler.config["mesh"]["unscoped_flood_allow"] = allow
    pkt = _make_transport_flood_packet(transport_codes=(0, 0x5678))
    with patch.object(handler, "_check_transport_codes") as check:
        result = handler.flood_forward(pkt)
    check.assert_not_called()  # no key yields code 0: not a region check
    assert (result is not None) is allow
    if allow:
        assert result.transport_codes[0] == 0  # transport header kept on relay
        assert result.transport_codes[1] == 0x5678


def test_scope_zero_is_allowed_by_default(handler):  # noqa: F811
    handler.config["mesh"].pop("unscoped_flood_allow", None)
    handler.config["mesh"].pop("global_flood_allow", None)
    assert handler.flood_forward(_make_transport_flood_packet(transport_codes=(0, 1))) is not None


def test_legacy_global_flood_allow_false_denies_scope_zero(handler):  # noqa: F811
    handler.config["mesh"].pop("unscoped_flood_allow", None)
    handler.config["mesh"]["global_flood_allow"] = False
    assert handler.flood_forward(_make_transport_flood_packet(transport_codes=(0, 1))) is None


def test_non_zero_code_still_needs_a_region(handler):  # noqa: F811
    handler.config["mesh"]["unscoped_flood_allow"] = True
    with patch.object(handler, "_check_transport_codes", return_value=(False, "x")) as check:
        assert handler.flood_forward(_make_transport_flood_packet()) is None
    check.assert_called_once()


@pytest.mark.parametrize("allow", [True, False])
def test_receive_map_wildcard_follows_the_policy(allow):
    region_map = build_region_map({"mesh": {"unscoped_flood_allow": allow}}, None)
    assert bool(region_map.wildcard.flags & REGION_DENY_FLOOD) is (not allow)

    pkt = _make_transport_flood_packet(transport_codes=(0, 0))
    capture_recv_region(region_map, pkt)
    assert pkt._recv_region_unscoped is allow


def test_receive_map_reads_the_legacy_key():
    region_map = build_region_map({"mesh": {"global_flood_allow": False}}, None)
    assert region_map.wildcard.flags & REGION_DENY_FLOOD

    region_map = build_region_map({}, None)
    assert not region_map.wildcard.flags & REGION_DENY_FLOOD


def test_mesh_live_update_rebuilds_the_region_map():
    from types import SimpleNamespace
    from unittest.mock import MagicMock

    from repeater.config_manager import ConfigManager

    config = {"mesh": {"unscoped_flood_allow": False}}
    daemon = SimpleNamespace(
        config=config,
        dispatcher=MagicMock(),
        refresh_region_map=MagicMock(),
        refresh_default_flood_scope=MagicMock(),
    )
    manager = ConfigManager("/tmp/config.yaml", config, daemon)
    manager.live_update_daemon(["mesh"])
    daemon.refresh_region_map.assert_called_once()
