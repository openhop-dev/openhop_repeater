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


@pytest.mark.asyncio
@pytest.mark.parametrize("dedupe", [False, True])
async def test_same_verified_advert_retains_each_ingress_despite_dispatcher_dedupe(dedupe):
    from openhop_core.node.dispatcher import Dispatcher
    from repeater.main import RepeaterDaemon

    remote = LocalIdentity()
    daemon = RepeaterDaemon({"repeater": {}}, radio=Mock(spec=["set_rx_callback"]))
    dispatcher = daemon.dispatcher = Dispatcher(daemon.radio, dedupe_enabled=dedupe)
    daemon.repeater_handler = Mock()
    helper = daemon.advert_helper = AdvertHelper(LocalIdentity(), None)
    helper._dedupe_advert_packet_hash = Mock(return_value=True)
    s = Schedule(settings.parse({"targets": [remote.get_public_key().hex()]}), time.time())
    helper.polling_observer = lambda key, rid, snr: s.heard(key, rid, time.time(), snr)
    daemon._register_duplicate_logging_hook(dedupe)

    async def deliver(pkt):
        await helper.process_advert_packet(pkt, pkt._rssi, pkt._snr)

    dispatcher.register_fallback_handler(deliver)
    packet = PacketBuilder.create_advert(remote, "test", flags=2)
    raw = bytes(packet.write_to())
    for rid, snr in [("west", 2), ("east", 6)]:
        await dispatcher._process_received_packet(raw, -91, snr, rx_radio_id=rid)
    key = remote.get_public_key().hex()
    assert s.direct(key, time.time(), "west")
    assert s.radio_for(key, time.time()) == "east"
    packet.path = bytearray([34])
    packet.path_len = 1
    await dispatcher._process_received_packet(
        bytes(packet.write_to()), -55, 25, rx_radio_id="south"
    )
    assert not s.direct(key, time.time(), "south")
    if dedupe:
        assert daemon.repeater_handler.record_duplicate.call_count == 2
        assert helper._dedupe_advert_packet_hash.call_count == 1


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
