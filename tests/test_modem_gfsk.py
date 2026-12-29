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


USB = {
    "radio_type": "modem_usb",
    "modem_usb": {"port": "/dev/test-only", "baudrate": 921600},
    "radio": CFG["radio"],
}


def test_allowlisted():
    assert rh.leasable(CFG)[0]
    data = rh.hardware_block(CFG)
    assert data["gfsk_rx"] == {"preset": 3, "frequency_hz": 915000000}
    assert "private-test" not in json.dumps(data) and "example.invalid" not in json.dumps(data)
    assert not rh.leasable(dict(CFG, radios=[{}]))[0]
    assert not rh.leasable(dict(CFG, radio_type="kiss"))[0]
    assert not rh.leasable(dict(USB, fabric={"use_fabric": True}))[0]
    assert not rh.leasable(dict(USB, radios=[{}]))[0]
    assert rh.leasable(USB)[0]
    assert rh.hardware_block(USB) == {**data, "radio_type": "modem_usb"}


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


@pytest.fixture(params=[CFG, USB], ids=["tcp", "usb"])
def bench(request):
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    daemon = Daemon()
    radio = daemon.radio = Duplex()
    daemon.config = {**request.param, "repeater": {"mode": "monitor"}}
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


@pytest.mark.parametrize("preset,duplex", [(1, False), (2, True)])
def test_preset_lease(bench, monkeypatch, preset, duplex):
    from openhop_core.hardware import gfsk

    presets = {1: 433175000, 2: 864100000, 3: 915000000}
    monkeypatch.setattr(gfsk, "GFSK_PRESETS", presets, raising=False)
    engine, radio, _, _ = bench

    async def open_session(*, preset, permitted):
        assert permitted()
        radio.preset = preset
        radio.duplex = duplex
        return radio

    monkeypatch.setattr(radio, "open_gfsk_duplex" if duplex else "open_gfsk_rx", open_session)
    idle = engine.status()["hardware"]
    assert idle["gfsk_presets"] == [{"preset": i, "frequency_hz": hz} for i, hz in presets.items()]
    grant = borrow(engine, gfsk_tx=duplex, gfsk_preset=preset)
    assert radio.preset == preset
    key = grant["lease_id"]
    for view in (grant, engine.status(), engine.renew(key, owner=OWNER)):
        assert view["hardware"]["gfsk_rx"] == {"preset": preset, "frequency_hz": presets[preset]}
    engine.release(key, owner=OWNER)
    assert engine.status()["hardware"] == idle


def test_legacy_presets(bench, monkeypatch):
    from openhop_core.hardware import gfsk

    monkeypatch.delattr(gfsk, "GFSK_PRESETS", raising=False)
    engine, radio, daemon, _ = bench
    hardware = engine.status()["hardware"]
    assert hardware["gfsk_presets"] == [hardware["gfsk_rx"]]
    for bad in (True, None, 3.0, "3", 0, 1, 2, 4, []):
        with pytest.raises(RadioLeaseError) as error:
            borrow(engine, gfsk_preset=bad)
        assert error.value.status == 400
        assert daemon.radio is radio and not radio.closed
    assert borrow(engine, gfsk_preset=3)["hardware"] == hardware


def test_wrong_session_preset_is_restored_not_retried(bench, monkeypatch):
    from openhop_core.hardware import gfsk

    monkeypatch.setattr(gfsk, "GFSK_PRESETS", {1: 433175000, 3: 915000000}, raising=False)
    engine, radio, daemon, _ = bench
    calls = []

    async def wrong_session(*, preset):
        calls.append(preset)
        radio.preset = 3
        return radio

    monkeypatch.setattr(radio, "open_gfsk_rx", wrong_session)
    with pytest.raises(RadioLeaseError) as error:
        borrow(engine, gfsk_preset=1)
    assert error.value.code == "suspend_failed"
    assert calls == [1] and radio.closed and daemon.radio is radio
    assert engine.status()["state"] == "idle"


def test_tx_lease_explicit_and_owner_only(bench):
    e, radio, d, _ = bench
    assert e.status(OWNER)["gfsk_tx_allowed"]
    assert e.status(OWNER)["hardware"]["radio_type"] == d.config["radio_type"]
    assert "/dev/test-only" not in json.dumps(e.status(OWNER))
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
    transport = d.config["radio_type"]
    saved = d.config[transport]
    d.config[transport] = {}
    with pytest.raises(RadioLeaseError):
        borrow(e, gfsk_tx=True)
    d.config[transport] = saved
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


def test_modem_principal_required_for_discovery_too(bench):
    engine, radio, d, _ = bench
    for holder, owner in [
        ("gdfu.updater", None),
        ("gdfu.updater", ("jwt", "user", "c")),
        ("other", OWNER),
    ]:
        with pytest.raises(RadioLeaseError) as err:
            engine.acquire(holder, 120, True, owner)
        assert err.value.status == 403
    d.config["repeater"]["mode"] = "no_tx"
    assert engine.status(OWNER)["gfsk_tx_allowed"] is False
    key = borrow(engine)["lease_id"]
    assert engine.gfsk_rx(key, OWNER)["rssi"] == -31.5
    engine.release(key, owner=OWNER)
    assert d.radio is radio and radio.closed


@pytest.mark.parametrize("kind", ["sx1262", "sx1262_ch341"])
def test_native_hardware_stays_on_direct_path(bench, kind):
    e, radio, d, _ = bench
    d.config = {
        "radio_type": kind,
        "sx1262": {"reset_pin": 16, "gdfu_max_tx_dbm": 10},
        "ch341": {"vid": 0x1A86, "pid": 0x5512, "bus": 3, "address": 5, "unknown": "private"},
    }
    status = e.status(OWNER)
    assert status["supported"] and "gfsk_tx" not in status and "gfsk_rx" not in status["hardware"]
    assert status["hardware"]["sx1262"] == d.config["sx1262"]
    if kind == "sx1262_ch341":
        assert status["hardware"]["ch341"] == {"vid": 0x1A86, "pid": 0x5512, "bus": 3, "address": 5}
    else:
        assert "ch341" not in status["hardware"]
    with pytest.raises(RadioLeaseError):
        borrow(e, gfsk_tx=True)
    assert d.radio is radio and not radio.duplex


def test_disconnected_usb_is_not_lendable(bench):
    engine, radio, d, _ = bench
    d.config = USB
    radio._connected_event = threading.Event()
    assert engine.status(OWNER)["supported"] is False
    with pytest.raises(RadioLeaseError):
        borrow(engine, gfsk_tx=True)
    assert d.radio is radio and not radio.duplex
    radio._connected_event.set()
    assert engine.status(OWNER)["supported"] is True


def _refusal(code=14, command=0xA0, restored=True):
    from openhop_core.hardware.gfsk import GfskCommandRejected

    error = GfskCommandRejected(command, code, 7)
    error.restored = restored
    return error


@pytest.mark.parametrize("code", [14, 9, 3, 6])
def test_rejected_enter_restores_same_modem_without_factory(bench, monkeypatch, code):
    engine, radio, d, _ = bench
    radio._rf_generation = 7
    radio._sock = object()
    radio._connected_event = threading.Event()
    radio._connected_event.set()
    changes = []
    d.dispatcher = SimpleNamespace(
        radio=radio,
        _arm_rx=lambda: changes.append("armed"),
        _disarm_rx=lambda: changes.append("disarmed"),
    )

    async def refused(*, permitted):
        raise _refusal(code)

    def no_reopen(*a, **kw):
        changes.append("factory")
        raise RuntimeError("unexpected modem open")

    monkeypatch.setattr(rh, "get_radio_for_board", no_reopen)
    radio.open_gfsk_duplex = refused
    req = SimpleNamespace(
        method="POST",
        user={"auth_type": "api_token", "token_id": 11},
        json={
            "protocol_version": 2,
            "holder": "gdfu.updater",
            "gfsk_tx": True,
            "confirm_mesh_suspend": True,
        },
    )
    resp = SimpleNamespace(status=200, headers={})
    monkeypatch.setattr(cherrypy, "request", req)
    monkeypatch.setattr(cherrypy, "response", resp)
    result = RadioLeaseAPIEndpoints(engine, lambda: None).acquire()
    assert not result["success"]
    if code == 14:
        assert (resp.status, result["error_code"]) == (409, "radio_busy")
        assert "retry" in result["error"].lower()
    else:
        assert result["error_code"] != "radio_busy"
    assert changes == ["disarmed", "armed"]
    assert d.radio is d.dispatcher.radio is radio and d.radio_status == "ok"
    assert engine.status()["state"] == "idle" and not engine.active and not radio.closed


@pytest.mark.parametrize("bad", ["unconfirmed", "generation_changed", "restore_failed"])
def test_busy_never_masks_failed_restoration(bench, monkeypatch, bad):
    e, radio, d, _ = bench
    radio._rf_generation = 8 if bad == "generation_changed" else 7

    async def refused(*, permitted):
        raise _refusal(restored=bad != "unconfirmed")

    async def broken():
        return "degraded"

    def cannot_reopen(*a, **kwargs):
        raise RuntimeError("recovery failed")

    radio.open_gfsk_rx = refused
    monkeypatch.setattr(rh, "get_radio_for_board", cannot_reopen)
    if bad == "restore_failed":
        d.resume_radio = broken
    with pytest.raises(RadioLeaseError) as err:
        borrow(e)
    assert (err.value.status, err.value.code) == (503, "restore_failed")
    assert e.status()["state"] == "restore_failed" and e.active


def test_owner_stop_revokes_permission_during_enter_wait(bench):
    e, radio, d, _ = bench
    started = threading.Event()

    async def waiting(*, permitted):
        assert permitted()
        started.set()
        await asyncio.to_thread(radio.go.wait, 2)
        radio.after_stop = permitted()
        raise _refusal()

    radio.go.clear()
    radio.open_gfsk_duplex = waiting
    radio._rf_generation = 7
    with ThreadPoolExecutor() as pool:
        job = pool.submit(borrow, e, gfsk_tx=True)
        assert started.wait(1)
        assert e.release_holder("gdfu.updater")
        radio.go.set()
        with pytest.raises(RadioLeaseError) as err:
            job.result(timeout=3)
    assert not radio.after_stop and err.value.code == "lease_cancelled"
    assert e.status()["state"] == "idle" and d.radio is radio
