import time
from unittest.mock import Mock

import pytest
from openhop_core.protocol import LocalIdentity
from openhop_core.protocol.packet_builder import PacketBuilder
from repeater.handler_helpers.advert import AdvertHelper
from repeater.observer_polling.schedule import Schedule
from repeater.observer_polling import settings, control

KEY = "cc" * 32


@pytest.mark.asyncio
async def test_only_verified_direct_repeater_adverts_reach_observer():
    local = LocalIdentity()
    remote = LocalIdentity()
    helper = AdvertHelper(local, None)
    observed = helper.polling_observer = Mock()
    for origin, flags, path in (
        (local, 2, b""),
        (remote, 1, b""),
        (remote, 2, b"h"),
        (remote, 2, b""),
    ):
        packet = PacketBuilder.create_advert(origin, "synthetic", flags=flags)
        packet.path = bytearray(path)
        packet._rx_radio_id = "north"
        await helper.process_advert_packet(packet, -70, 4)
    observed.assert_called_once_with(remote.get_public_key().hex(), "north", 4)


def test_dropping_an_assignment_then_reoffering_does_not_reset_airtime_limit():
    start = time.time()
    cfg = settings.parse({"requests": True, "url": "https://analyzer.example"})
    s = Schedule(cfg, start)
    plan = control.Plan(nodes={KEY: control.Owner(requested=True)})
    s.heard(KEY, "", start, 4)
    s.refresh(plan, start)
    s.claimed(start)
    s.refresh(plan, start + 1)
    s.begin(KEY, start + 2)
    s.finish(KEY, "ok", start + 4, {"battery_mv": 4000})
    s.refresh(control.Plan(), start + 600)
    assert not s.targets
    s.refresh(plan, start + 1200)
    assert s.pick(start + 1201) is None


def test_owners_password_material_for_unselected_targets_is_discarded():
    start = time.time()
    s = Schedule(settings.parse({"url": "https://test.example"}), start)
    s.refresh(
        control.Plan(
            nodes={KEY: control.Owner(requested=True, has_password=True, envelope={"ver": 2})}
        ),
        start,
    )
    assert not s.plan.nodes
