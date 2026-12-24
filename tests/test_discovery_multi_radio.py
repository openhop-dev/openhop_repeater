import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from openhop_core.protocol import LocalIdentity, Packet, PacketBuilder

from repeater.handler_helpers.discovery import DiscoveryHelper
from repeater.packet_router import PacketRouter

CHANNEL = {"frequency": 910525000, "bandwidth": 62500, "spreading_factor": 7}


def a_node(**radios):
    radios = radios or {"a": CHANNEL, "b": CHANNEL}
    daemon = MagicMock()
    daemon.radio.fabric.radios = {rid: SimpleNamespace(**cfg) for rid, cfg in radios.items()}
    del daemon.radio._radio
    daemon.repeater_handler = AsyncMock()
    daemon.repeater_handler.record_packet_only = MagicMock()
    daemon.companion_bridges = {}
    daemon.deliver_control_data = AsyncMock()
    router = PacketRouter(daemon)
    injector = AsyncMock(return_value=True)
    daemon.discovery_helper = DiscoveryHelper(
        local_identity=LocalIdentity(), packet_injector=injector, response_jitter_ms=0
    )
    return router, injector


def a_request(tag=0x40A9A07E):
    return PacketBuilder.create_discovery_request(tag=tag, filter_mask=0x04)


def received(packet, radio_id, snr=12.0):
    copy = Packet()
    copy.read_from(packet.write_to())
    copy._rx_radio_id = radio_id
    copy._snr = snr
    copy._rssi = -60
    return copy


async def hear(router, injector, *packets):
    await asyncio.gather(*(router._route_packet(packet) for packet in packets))
    await asyncio.gather(*router.daemon.discovery_helper._pending_tasks)
    return injector.await_count


@pytest.mark.asyncio
async def test_two_radios_on_one_channel_answer_a_request_once():
    router, injector = a_node()
    request = a_request()

    sent = await hear(router, injector, received(request, "a", 12.0), received(request, "b", 12.5))

    assert sent == 1
    assert router.daemon.deliver_control_data.await_count == 2
    assert router.daemon.repeater_handler.await_count == 2


@pytest.mark.asyncio
async def test_requests_with_different_tags_are_each_answered():
    router, injector = a_node()

    sent = await hear(router, injector, received(a_request(1), "a"), received(a_request(2), "b"))

    assert sent == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "setting, value",
    [("frequency", 869525000), ("bandwidth", 250000), ("spreading_factor", 11)],
)
async def test_radios_on_different_channels_each_answer(setting, value):
    router, injector = a_node(a=CHANNEL, b={**CHANNEL, setting: value})
    request = a_request()

    sent = await hear(router, injector, received(request, "a"), received(request, "b"))

    assert sent == 2


@pytest.mark.asyncio
async def test_channel_is_read_from_radio_config_when_the_radio_has_no_attributes():
    router, injector = a_node(a={"radio_config": CHANNEL}, b=CHANNEL)
    request = a_request()

    sent = await hear(router, injector, received(request, "a"), received(request, "b"))

    assert sent == 1


@pytest.mark.asyncio
async def test_a_repeat_on_the_same_radio_is_still_answered():
    router, injector = a_node()
    request = a_request()

    sent = await hear(router, injector, received(request, "a"), received(request, "a"))

    assert sent == 2


@pytest.mark.asyncio
async def test_a_request_is_answered_again_once_the_copy_window_has_passed():
    router, injector = a_node()
    now = [1000.0]
    router._clock = lambda: now[0]
    request = a_request()

    await hear(router, injector, received(request, "a"))
    now[0] += 59.0
    assert await hear(router, injector, received(request, "b")) == 1
    now[0] += 1.0
    assert await hear(router, injector, received(request, "b")) == 2


@pytest.mark.asyncio
async def test_remembered_requests_are_bounded():
    router, injector = a_node()

    await hear(router, injector, *(received(a_request(tag), "a") for tag in range(300)))

    assert len(router._discovery_requests) == 256
