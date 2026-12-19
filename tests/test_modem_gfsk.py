import asyncio
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import cherrypy
import pytest

from repeater import radio_handover as rh
from repeater.web.api_endpoints import RadioLeaseAPIEndpoints
from repeater.web.radio_lease import RadioLeaseEngine, RadioLeaseError

CFG = {
    "radio_type": "modem_tcp",
    "modem_tcp": {"token": "private-test", "host": "example.invalid"},
    "radio": {"frequency": 910525000},
}


def test_allowlisted():
    assert rh.leasable(CFG)[0]
    data = rh.hardware_block(CFG)
    assert data["gfsk_rx"] == {"preset": 3, "frequency_hz": 915000000}
    assert "private-test" not in json.dumps(data) and "example.invalid" not in json.dumps(data)
    assert not rh.leasable(dict(CFG, radios=[{}]))[0]
    assert not rh.leasable(dict(CFG, radio_type="modem_usb"))[0]


class Radio:
    def __init__(self):
        self.closed = False

    async def open_gfsk_rx(self):
        return self

    async def receive(self, timeout):
        return b"sample", -31.5

    async def close(self):
        self.closed = True


class Daemon:
    radio_status = "ok"
    config = CFG

    async def suspend_radio(self, holder, **kwargs):
        await rh.suspend_radio(self, holder, **kwargs)

    async def resume_radio(self):
        return await rh.resume_radio(self)


def test_reuse_socket_and_principal():
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    daemon = Daemon()
    original = daemon.radio = Radio()
    engine = RadioLeaseEngine(daemon, loop, validate_holder=lambda h: True)
    owner = ("api_token", 17)
    try:
        view = engine.acquire("gdfu.updater", 120, True, owner)
        key = view["lease_id"]
        assert daemon.radio is not original
        with pytest.raises(RadioLeaseError):
            engine.gfsk_rx(key, ("api_token", 19))
        with pytest.raises(RadioLeaseError):
            engine.gfsk_rx("other", owner)
        assert engine.gfsk_rx(key, owner) == {"packet": "73616d706c65", "rssi": -31.5}
        assert engine.release(key, owner=owner)["released"]
        assert daemon.radio is original and original.closed and daemon.radio_status == "ok"
        with pytest.raises(RadioLeaseError):
            engine.gfsk_rx(key, owner)
    finally:
        engine.shutdown()
        loop.call_soon_threadsafe(loop.stop)
        thread.join(2)
        loop.close()


class Duplex(Radio):
    def __init__(self):
        super().__init__()
        self.duplex = False
        self.writes = []
        self.waiting = threading.Event()
        self.go = threading.Event()
        self.go.set()

    async def open_gfsk_duplex(self):
        self.duplex = True
        return self

    async def transmit(self, packet, *, tag, permitted):
        self.waiting.set()
        await asyncio.to_thread(self.go.wait, 2)
        if not permitted():
            raise RuntimeError("expired")
        if self.writes and tag <= self.writes[-1][0]:
            raise ValueError("old tag")
        self.writes.append((tag, packet))
        return SimpleNamespace(tag=tag, status=0, rearm_us=707)


OWNER = ("api_token", 11)


@pytest.fixture
def bench():
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    daemon = Daemon()
    radio = daemon.radio = Duplex()
    daemon.config = {**CFG, "repeater": {"mode": "monitor"}}
    clock = [100.0]
    engine = RadioLeaseEngine(
        daemon,
        loop,
        watchdog_interval=999,
        validate_holder=lambda h: h == "gdfu.updater",
        stop_holder=lambda h: True,
        monotonic_clock=lambda: clock[0],
    )
    try:
        yield engine, radio, daemon, clock
    finally:
        radio.go.set()
        engine.shutdown()
        loop.call_soon_threadsafe(loop.stop)
        thread.join(3)
        loop.close()


def borrow(e, **kw):
    return e.acquire("gdfu.updater", 120, True, OWNER, **kw)


def test_tx_lease_explicit_and_owner_only(bench):
    e, radio, d, _ = bench
    key = borrow(e)["lease_id"]
    with pytest.raises(RadioLeaseError) as err:
        e.gfsk_tx(key, OWNER, 1, "01")
    assert err.value.status == 403 and not radio.writes
    e.release(key, owner=OWNER)
    lease = borrow(e, gfsk_tx=True)
    key = lease["lease_id"]
    assert (
        lease["gfsk_tx"] is True and radio.duplex and e.renew(key, owner=OWNER)["gfsk_tx"] is True
    )
    assert "lease_id" not in e.status(("api_token", 8))
    for owner in [("api_token", 9), ("jwt", "u", "c"), None]:
        with pytest.raises(RadioLeaseError):
            e.gfsk_tx(key, owner, 1, "aa")
    with pytest.raises(RadioLeaseError):
        e.gfsk_tx("stale", OWNER, 1, "aa")
    for tag, raw in [
        (0, "00"),
        (True, "00"),
        (1.0, "00"),
        (65536, "00"),
        (1, ""),
        (1, "00" * 256),
        (1, "zz"),
        (1, "01  02"),
        (1, "0"),
        (1, {}),
        (1, None),
    ]:
        with pytest.raises(RadioLeaseError) as err:
            e.gfsk_tx(key, OWNER, tag, raw)
        assert err.value.status == 400
    assert not radio.writes
    assert e.gfsk_tx(key, OWNER, 1, "ab" * 255) == {"tag": 1, "status": 0, "rearm_us": 707}
    with pytest.raises(RadioLeaseError) as err:
        e.gfsk_tx(key, OWNER, 1, "FF")
    assert err.value.code == "gfsk_tag_reused"
    assert e.gfsk_rx(key, OWNER)["packet"] == "73616d706c65"
    d.config["repeater"]["mode"] = "no_tx"
    with pytest.raises(RadioLeaseError):
        e.gfsk_tx(key, OWNER, 2, "cc")
    assert radio.writes == [(1, b"\xab" * 255)]
    assert e.release(key, owner=OWNER)["released"] and d.radio is radio
    with pytest.raises(RadioLeaseError):
        e.gfsk_tx(key, OWNER, 2, "cc")


def test_denied_duplex_does_not_stop_rx(bench):
    e, radio, d, _ = bench
    for v in [1, "true", None, []]:
        with pytest.raises(RadioLeaseError):
            borrow(e, gfsk_tx=v)
    d.config["repeater"]["mode"] = "no_tx"
    with pytest.raises(RadioLeaseError):
        borrow(e, gfsk_tx=True)
    assert e.state == "idle" and d.radio is radio and not radio.duplex
    d.config["repeater"]["mode"] = "forward"
    d.config["modem_tcp"] = {}
    with pytest.raises(RadioLeaseError):
        borrow(e, gfsk_tx=True)
    d.config["modem_tcp"] = CFG["modem_tcp"]
    d.radio = Radio()
    with pytest.raises(RadioLeaseError):
        borrow(e, gfsk_tx=True)
    d.config = {"radio_type": "sx1262"}
    with pytest.raises(RadioLeaseError):
        borrow(e, gfsk_tx=True)


@pytest.mark.parametrize("action", ["release", "expire", "no_tx"])
def test_pending_write_fenced(bench, action):
    engine, radio, d, clock = bench
    key = borrow(engine, gfsk_tx=True)["lease_id"]
    radio.go.clear()
    with ThreadPoolExecutor() as pool:
        job = pool.submit(engine.gfsk_tx, key, OWNER, 1, "a1")
        assert radio.waiting.wait(1)
        with pytest.raises(RadioLeaseError) as busy:
            engine.gfsk_tx(key, OWNER, 2, "22")
        assert busy.value.code == "lease_busy"
        if action == "release":
            engine.release(key, owner=OWNER)
        elif action == "expire":
            clock[0] += 121
        else:
            d.config["repeater"]["mode"] = "no_tx"
        radio.go.set()
        with pytest.raises(RadioLeaseError):
            job.result(timeout=2)
        assert not radio.writes


def test_api_explicit_duplex_and_principal(bench, monkeypatch):
    engine, radio, _, _ = bench
    req = SimpleNamespace(
        method="POST",
        user={"auth_type": "api_token", "token_id": 11},
        json={
            "protocol_version": 2,
            "holder": "gdfu.updater",
            "confirm_mesh_suspend": True,
            "gfsk_tx": True,
        },
    )
    resp = SimpleNamespace(status=200, headers={})
    monkeypatch.setattr(cherrypy, "request", req)
    monkeypatch.setattr(cherrypy, "response", resp)
    endpoint = RadioLeaseAPIEndpoints(engine)
    key = endpoint.acquire()["data"]["lease_id"]
    try:
        assert radio.duplex
        req.json = {"lease_id": key, "tag": 1, "packet": "0102"}
        req.user["token_id"] = 13
        assert endpoint.gfsk_tx()["error_code"] == "lease_owner_mismatch" and resp.status == 403
        req.user["token_id"] = 11
        req.method = "GET"
        with pytest.raises(cherrypy.HTTPError):
            endpoint.gfsk_tx()
        req.method = "POST"
        assert endpoint.gfsk_tx()["data"] == {"tag": 1, "status": 0, "rearm_us": 707}
        assert radio.writes == [(1, b"\x01\x02")]
        req.json = {"lease_id": key}
        assert endpoint.gfsk_rx()["data"]["packet"] == "73616d706c65"
    finally:
        engine.release(key, owner=OWNER)
