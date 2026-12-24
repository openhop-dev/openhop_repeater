"""Fan-out over more than two radios: every packet leaves on every radio once."""

import asyncio
from unittest.mock import patch

import pytest
from openhop_core.node.dispatcher import Dispatcher
from openhop_core.protocol.packet_filter import PacketFilter
from openhop_core.rf_fabric import FabricRadio
from tests.test_fabric_fanout import LOCAL_HASH, _Air, _config, _FakeRadio, _flood, _rx

from repeater.config import _apply_fabric_tx_mode
from repeater.engine import RepeaterHandler

IDS = ["radio0", "radio1", "radio2", "radio3"]


class _Rig4:
    def __init__(self, fabric=None, **repeater):
        base = {"default_radio": "radio0", "repeat_on_ingress": True, "origin_tx": "all"}
        cfg = _config({**base, **(fabric or {})}, repeater)
        self.air = _Air()
        self.radios = {r: _FakeRadio(r, self.air) for r in IDS}
        radio = FabricRadio(radios=[(self.radios[r], r) for r in IDS], default_radio_id="radio0")
        _apply_fabric_tx_mode(radio.fabric, "bridge")
        self.dispatcher = Dispatcher(radio=radio, packet_filter=PacketFilter())
        with (
            patch("repeater.engine.StorageCollector"),
            patch("repeater.engine.RepeaterHandler._start_background_tasks"),
        ):
            self.handler = RepeaterHandler(
                cfg, self.dispatcher, LOCAL_HASH, local_hash_bytes=bytes([LOCAL_HASH])
            )
        self.handler._calculate_tx_delay = lambda packet, snr=0.0: 0.0

    def records(self):
        return [c.args[0] for c in self.handler.storage.record_packet.call_args_list]


@pytest.mark.asyncio
@pytest.mark.parametrize("ingress", IDS)
async def test_relay_leaves_on_every_radio_ingress_last(ingress):
    rig = _Rig4()
    for r in rig.radios.values():
        r.airtime_s = 0.01
    assert await rig.handler(_flood(path=b"\x11", rx=ingress), _rx(ingress)) is True
    expected = [r for r in IDS if r != ingress] + [ingress]
    assert rig.air.order == expected
    assert len({data for _, data in rig.air.frames}) == 1
    assert rig.air.overlapped is False
    assert rig.records()[-1]["tx_radio_ids"] == expected
    assert rig.handler.forwarded_count == 1


@pytest.mark.asyncio
async def test_originated_packet_leaves_on_every_radio_default_first():
    rig = _Rig4()
    await rig.handler(_flood(), {}, local_transmission=True)
    assert rig.air.order == IDS


@pytest.mark.asyncio
async def test_same_packet_heard_by_every_radio_at_once_is_sent_once_per_radio():
    rig = _Rig4()
    results = await asyncio.gather(*(rig.handler(_flood(path=b"\x11", rx=r), _rx(r)) for r in IDS))
    assert results.count(True) == 1
    assert sorted(rig.air.order) == IDS


@pytest.mark.asyncio
async def test_own_transmissions_and_neighbour_copies_are_not_repeated():
    rig = _Rig4()
    assert await rig.handler(_flood(path=b"\x11", rx="radio0"), _rx("radio0"))
    for tail in ([], [0x33]):
        for r in IDS:
            echo = _flood(path=bytes([0x11, LOCAL_HASH, *tail]), rx=r)
            assert await rig.handler(echo, _rx(r)) is False
    assert len(rig.air.frames) == 4


@pytest.mark.asyncio
async def test_one_failed_radio_does_not_stop_the_others():
    rig = _Rig4()
    rig.radios["radio1"].fail = True
    assert await rig.handler(_flood(rx="radio3"), _rx("radio3")) is True
    assert rig.air.order == ["radio0", "radio2", "radio3"]


@pytest.mark.asyncio
@pytest.mark.parametrize("mode, local", [("no_tx", False), ("no_tx", True), ("monitor", False)])
async def test_receive_only_modes_still_send_nothing(mode, local):
    rig = _Rig4(mode=mode)
    pkt, meta = (_flood(), {}) if local else (_flood(rx="radio0"), _rx("radio0"))
    await rig.handler(pkt, meta, local_transmission=local)
    assert rig.air.frames == []
