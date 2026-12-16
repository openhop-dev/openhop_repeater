import asyncio
import time
import pytest
from repeater.observer_polling import control

A, B, C, D = (c * 64 for c in "abcd")


def test_owners_priority_and_fail_closed():
    policy = {
        "reading_format": "telemetry",
        "direct_s": 1,
        "mqtt_hosts": ["mqtt.example.org"],
        "excluded_nodes": [C],
        "node_windows": {A: 7200},
    }
    plan = control.parse(
        {
            "policy": policy,
            "nodes": {
                B: {"role": "standby", "requested": True, "standby_rank": 2},
                A: {"role": "polling", "requested": True},
                C: {"requested": True, "role": "excluded"},
            },
        }
    )
    assert plan.window(B) == 1800 and plan.window(A) == 7200
    assert plan.targets([D], 2, True) == [D, A]
    assert plan.targets([], 3, True) == [A, B, C]
    assert plan.targets([D], 2, False) == [D]
    assert plan.role(C) == "excluded" and plan.role(D) == "polling"
    assert not plan.blocked(time.time())
    for k, v in [("paused", True), ("observer_blocked", True), ("version_ok", False)]:
        assert control.parse({"policy": {**policy, k: v}, "nodes": {}}).blocked(time.time())
    for bad in [
        {},
        {"reading_format": "encrypted"},
        {**policy, "paused": "false"},
        {**policy, "direct_s": False},
    ]:
        with pytest.raises(ValueError):
            control.parse({"policy": bad, "nodes": {}})
    with pytest.raises(ValueError):
        control.parse({"policy": policy, "nodes": {A: {"role": "standby", "requested": 1}}})


@pytest.mark.asyncio
async def test_transport_framing_and_size():
    async def receive(body):
        reader = asyncio.StreamReader()
        reader.feed_data(b"HTTP/1.1 200 OK\r\n" + body)
        reader.feed_eof()
        return await control.response(reader)

    assert await receive(b"Content-Length: 2\r\n\r\n{}") == {}
    assert await receive(b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n") == {}
    # Normal HTTPS edges may attach Report-To headers longer than MCU buffers.
    assert await receive(b"Report-To: " + b"x" * 295 + b"\r\nContent-Length: 2\r\n\r\n{}") == {}
    for bad in [
        b"Report-To: " + b"x" * 8192 + b"\r\n\r\n{}",
        b"Content-Length: 6145\r\n\r\n",
        b'\r\n{"a":0,"a":1}',
        b'\r\n{"a":NaN}',
        b"Transfer-Encoding: chunked\r\n\r\nFFFF\r\n",
    ]:
        with pytest.raises(ValueError):
            await receive(bad)
