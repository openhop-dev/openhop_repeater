"""Public radio selection and handover against the actual Core RF Fabric."""

import asyncio
import json
import threading
from types import SimpleNamespace

import cherrypy
import pytest

from repeater import config
from repeater import radio_handover as rh
from repeater.web.api_endpoints import RadioLeaseAPIEndpoints
from repeater.web.radio_lease import RadioLeaseEngine, RadioLeaseError

OWNER = ("api_token", 27)


class Link:
    def __init__(self, kind):
        self.kind = kind
        self.sent = []
        self.closed = False
        self.packets = []
        self._rf_caps = 0x30
        self._sock = object()
        self._connected_event = threading.Event()
        self._connected_event.set()

    def cached_gfsk_caps(self):
        return self._rf_caps

    def set_rx_callback(self, cb):
        self.callback = cb

    async def send(self, data):
        self.sent.append(data)
        return {}

    async def open_gfsk_rx(self):
        self.duplex = False
        return self

    async def open_gfsk_duplex(self, *, preset=3):
        self.preset = preset
        self.duplex = True
        return self

    async def receive(self, timeout):
        return b"ok", -52.5

    async def transmit(self, packet, *, tag, permitted):
        assert permitted()
        self.packets.append((tag, packet))
        return SimpleNamespace(tag=tag, status=0, rearm_us=712)

    async def close(self):
        self.closed = True

    def cleanup(self):
        self.closed = True


class Node:
    radio_status = "ok"

    async def suspend_radio(self, **kwargs):
        await rh.suspend_radio(self, reopen_delay=0, **kwargs)

    async def resume_radio(self):
        return await rh.resume_radio(self)


@pytest.fixture
def rig(monkeypatch):
    monkeypatch.setattr(config, "get_radio_for_board", lambda board: Link(board["radio_type"]))
    loop = asyncio.new_event_loop()
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    nodes = []

    def create(entries, **options):
        d = Node()
        d.config = {
            "repeater": {"mode": "forward"},
            "radio_type": "modem_tcp",
            "radio": {"frequency": 910525000},
            "modem_tcp": {"host": "example.invalid", "token": "do-not-leak"},
            "radios": entries,
            "fabric": options,
        }
        d.radio, d.radio_stack_meta = config.build_radio_stack(d.config)
        d.dispatcher = SimpleNamespace(radio=d.radio)
        e = RadioLeaseEngine(
            d,
            loop,
            validate_holder=lambda h: h == "gdfu.updater",
            stop_holder=lambda h: True,
            watchdog_interval=3600,
        )
        nodes.append(e)
        return d, e, d.radio.fabric.radios

    yield create
    for e in nodes:
        e.shutdown()
    loop.call_soon_threadsafe(loop.stop)
    t.join(3)
    loop.close()


MIXED = [
    {"id": "roof"},
    {
        "id": "bench",
        "radio_type": "modem_usb",
        "modem_usb": {"port": "/dev/test-only"},
        "radio": {"frequency": 915000000},
    },
    {"id": "other", "radio_type": "kiss"},
]


def take(e, **kw):
    return e.acquire("gdfu.updater", 120, True, OWNER, **kw)


def test_list_actual_inventory_without_device_credentials(rig):
    d, e, links = rig(MIXED, default_radio="bench")
    s = e.status(OWNER)
    assert s["supported"] and s["requires_radio_id"]
    assert "hardware" not in s and s["radio_type"] == "fabric"
    inventory = {r["radio_id"]: r for r in s["radios"]}
    assert list(inventory) == ["roof", "bench", "other"]
    assert inventory["roof"]["gfsk_tx_allowed"] and inventory["bench"]["is_default"]
    assert inventory["bench"]["frequency_hz"] == 915000000
    assert inventory["bench"]["radio_type"] == "modem_usb"
    assert not inventory["other"]["supported"]
    assert not any(
        secret in json.dumps(s) for secret in ("example.invalid", "do-not-leak", "/dev/")
    )
    links["bench"]._connected_event.clear()
    assert not e.status()["radios"][1]["supported"] and e.status()["supported"]
    links["roof"]._rf_caps = 0x10
    assert e.status()["radios"][0]["gfsk_tx_capable"] is False
    d.config["radios"] = [{"id": "stale"}]
    assert [item["radio_id"] for item in e.status()["radios"]] == list(links)


def invoke(e, coro):
    return asyncio.run_coroutine_threadsafe(coro, e.event_loop).result(timeout=4)


@pytest.mark.parametrize("all_radios", [False, True])
@pytest.mark.parametrize("chosen", ["bench", "roof"])
def test_http_lease_stays_on_selected_link(rig, monkeypatch, all_radios, chosen):
    d, e, links = rig(MIXED[:2], default_radio="roof", tx_mode="sticky")
    from openhop_core.hardware import gfsk

    monkeypatch.setattr(gfsk, "GFSK_PRESETS", {2: 864100000, 3: 915000000}, raising=False)
    profile = {"preset": 2, "frequency_hz": 864100000}
    assert profile in e.status()["radios"][0]["hardware"]["gfsk_presets"]
    mesh = d.radio
    peer = "roof" if chosen == "bench" else "bench"
    got = []
    mesh.set_rx_callback(lambda data: got.append(data))
    req = SimpleNamespace(
        method="POST",
        user={"auth_type": "api_token", "token_id": 27},
        json={
            "protocol_version": 2,
            "holder": "gdfu.updater",
            "confirm_mesh_suspend": True,
            "radio_id": chosen,
            "pause_all": all_radios,
            "gfsk_preset": 2,
            "gfsk_tx": True,
        },
    )
    monkeypatch.setattr(cherrypy, "request", req)
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(status=200, headers={}))
    endpoint = RadioLeaseAPIEndpoints(e)
    result = endpoint.acquire()
    assert result["success"], result.get("error_code")
    x = result["data"]
    key = x["lease_id"]
    assert x["gfsk_tx"] and x["radio_id"] == chosen and x["pause_all"] is all_radios
    assert x["hardware"]["radio_type"] == links[chosen].kind
    assert links[chosen].preset == 2 and x["hardware"]["gfsk_rx"] == profile
    assert d.radio is mesh and e.status()["radio_id"] == chosen and "lease_id" not in e.status()
    assert d.radio_lease["radio_id"] == chosen and d.radio_lease["pause_all"] is all_radios
    assert e.renew(key, owner=OWNER)["radio_id"] == chosen
    assert invoke(e, mesh.send(b"blocked", rx_radio_id=chosen)) is None
    assert not links[chosen].sent and links[chosen].callback is None
    if all_radios:
        assert invoke(e, mesh.send(b"peer", radio_id=peer)) is None and links[peer].callback is None
    else:
        links[peer].callback(b"live")
        assert got == [b"live"]
        assert invoke(e, mesh.send(b"peer", rx_radio_id=peer))["radio_id"] == peer
    assert e.gfsk_tx(key, OWNER, 1, "abcd")["status"] == 0
    assert links[chosen].packets == [(1, bytes.fromhex("abcd"))] and not links[peer].packets
    assert e.gfsk_rx(key, OWNER)["packet"] == "6f6b"
    with pytest.raises(RadioLeaseError):
        take(e, radio_id=peer)
    assert (
        e.release(key, owner=OWNER)["released"] and links[chosen].closed and not links[peer].closed
    )
    assert mesh.fabric.default_radio_id == "roof" and e.status()["state"] == "idle"
    assert invoke(e, mesh.send(b"back", radio_id=chosen))["radio_id"] == chosen
    assert not any(t in json.dumps(x) for t in ["do-not-leak", "example.invalid", "/dev/"])


def test_no_implicit_selection_or_authority_change(rig):
    _, e, links = rig(MIXED)
    for opts, code in [
        ({}, "radio_id_required"),
        ({"radio_id": "unknown"}, "unknown_radio"),
        ({"radio_id": "other"}, "unsupported_radio"),
        ({"radio_id": True}, "invalid_radio_id"),
        ({"radio_id": "roof", "pause_all": 1}, "invalid_pause_all"),
    ]:
        with pytest.raises(RadioLeaseError) as err:
            take(e, **opts)
        assert err.value.code == code
    for bad in [None, ("jwt", "bb", "cc")]:
        with pytest.raises(RadioLeaseError) as err:
            e.acquire("gdfu.updater", 120, True, bad, radio_id="roof")
        assert err.value.status == 403
    assert all(callable(p.callback) and not p.closed for p in links.values())
    links["bench"]._rf_caps = 0x10
    with pytest.raises(RadioLeaseError):
        take(e, radio_id="bench", gfsk_tx=True)
    x = take(e, radio_id="bench")
    assert not x["pause_all"] and not x["gfsk_tx"]
    assert e.release(x["lease_id"], owner=OWNER)["released"]


@pytest.mark.parametrize("kind", ["sx1262", "sx1262_ch341"])
def test_native_rebuild_only_selected_and_no_global_ch341_reset(rig, monkeypatch, kind):
    entries = [
        {
            "id": rid,
            "radio_type": kind,
            "sx1262": {"reset_pin": pin, "gdfu_max_tx_dbm": 10},
            "ch341": {"bus": 2, "address": addr},
        }
        for rid, pin, addr in [("a", 17, 7), ("b", 18, 9)]
    ]
    d, e, links = rig(entries, tx_mode="bridge")
    closed = []
    for rid, physical in links.items():
        bridge = SimpleNamespace(close=lambda rid=rid: closed.append(rid))
        physical._spi_transport = SimpleNamespace(_ch341=bridge)
    created = []

    def factory(cfg, *, initialize_native):
        assert (
            not initialize_native
            and cfg["sx1262"]["reset_pin"] == 18
            and cfg["_ch341_per_instance"]
        )
        created.append(Link(kind))
        return created[-1]

    monkeypatch.setattr(rh, "get_radio_for_board", factory)
    mesh = d.radio
    x = take(e, radio_id="b")
    assert links["b"].closed and not links["a"].closed
    assert closed == (["b"] if kind == "sx1262_ch341" else [])
    assert x["hardware"]["sx1262"]["reset_pin"] == 18 and "gfsk_tx" not in x
    if kind == "sx1262_ch341":
        assert x["hardware"]["ch341"]["address"] == 9
    assert invoke(e, mesh.send(b"blocked", rx_radio_id="a")) is None
    assert invoke(e, mesh.send(b"alive", rx_radio_id="b"))["radio_id"] == "a"
    assert e.release(x["lease_id"], owner=OWNER)["released"]
    assert d.radio is mesh and mesh.fabric.get_radio("b") is created[0]
    assert mesh.fabric.get_radio("a") is links["a"] and callable(created[0].callback)
    assert invoke(e, mesh.send(b"restored", rx_radio_id="a"))["radio_id"] == "b"


def test_shared_ch341_handle_is_never_lent(rig):
    entries = [
        {"id": k, "radio_type": "sx1262_ch341", "ch341": {"bus": 1, "address": 4}}
        for k in ("a", "b")
    ]
    _, e, links = rig(entries)
    bridge = SimpleNamespace(close=lambda: pytest.fail("shared adapter closed"))
    for dev in links.values():
        dev._spi_transport = SimpleNamespace(_ch341=bridge)
    assert e.status()["radios"][0]["reason"] == "shared_bridge"
    with pytest.raises(RadioLeaseError):
        take(e, radio_id="a")
    assert not any(dev.closed for dev in links.values())


def test_failed_return_keeps_target_fenced_then_rebuilds_only_that_id(rig, monkeypatch):
    d, e, links = rig(MIXED[:2])
    mesh = d.radio
    key = take(e, radio_id="bench")["lease_id"]

    async def broken():
        raise RuntimeError("restore failed")

    links["bench"].close = broken
    with pytest.raises(RadioLeaseError) as err:
        e.release(key, owner=OWNER)
    assert err.value.code == "restore_failed" and e.status()["radio_id"] == "bench"
    assert invoke(e, mesh.send(b"blocked", radio_id="bench")) is None
    assert invoke(e, mesh.send(b"alive"))["radio_id"] == "roof"
    new = Link("modem_usb")

    def factory(board, *, initialize_native):
        assert board["modem_usb"]["port"] == "/dev/test-only"
        return new

    monkeypatch.setattr(rh, "get_radio_for_board", factory)
    assert e.release(key, owner=OWNER)["released"]
    assert mesh.fabric.get_radio("bench") is new and not links["roof"].closed


def test_expiry_fences_writes_and_stops_holder_before_handback(rig):
    d, e, links = rig(MIXED[:2])
    freed = []

    def stop(holder):
        assert not links["bench"].closed and links["bench"].callback is None
        freed.append(holder)
        return True

    e._stop_holder = stop
    e._monotonic = lambda: 10
    key = take(e, radio_id="bench", gfsk_tx=True)["lease_id"]
    d.config["repeater"]["mode"] = "no_tx"
    with pytest.raises(RadioLeaseError) as err:
        e.gfsk_tx(key, OWNER, 1, "55")
    assert err.value.status == 403 and not links["bench"].packets
    e._monotonic = lambda: 200
    assert e.check_expiry() and freed == ["gdfu.updater"]
    assert links["bench"].closed and not links["roof"].closed
    assert invoke(e, d.radio.send(b"restored", radio_id="bench"))
    with pytest.raises(RadioLeaseError):
        e.gfsk_rx(key, OWNER)


def test_one_entry_fabric_requires_its_exact_id(rig):
    d, e, _ = rig([{"id": "radio"}], default_radio="radio")
    assert e.status()["requires_radio_id"]
    with pytest.raises(RadioLeaseError):
        take(e)
    x = take(e, radio_id="radio")
    assert x["pause_all"] and d.radio_status == "leased"
    assert e.release(x["lease_id"], owner=OWNER)["released"] and d.radio_status == "ok"


def test_failed_open_does_not_swap_or_close_healthy_fabric(rig):
    d, e, links = rig(MIXED[:2])
    mesh = d.radio

    async def rejected():
        raise RuntimeError("unsupported")

    links["bench"].open_gfsk_rx = rejected
    with pytest.raises(RadioLeaseError):
        take(e, radio_id="bench", pause_all=True)
    assert d.radio is mesh and d.radio_status == "ok" and e.status()["state"] == "idle"
    assert all(callable(p.callback) and not p.closed for p in links.values())


@pytest.mark.parametrize("rid,other", [("roof", "bench"), ("bench", "roof")])
@pytest.mark.parametrize("full", [False, True])
def test_busy_fabric_handback_retains_selected_and_peer(rig, rid, other, full):
    from openhop_core.hardware.gfsk import GfskCommandRejected

    d, e, links = rig(MIXED[:2])
    mesh = d.radio
    selected, peer = links[rid], links[other]
    selected._rf_generation = 5

    async def busy(*, permitted):
        assert permitted()
        assert selected.callback is None
        assert (peer.callback is None) is full
        error = GfskCommandRejected(0xA0, 14, 5)
        error.restored = True
        raise error

    selected.open_gfsk_duplex = busy
    with pytest.raises(RadioLeaseError) as err:
        take(e, radio_id=rid, pause_all=full, gfsk_tx=True)
    assert (err.value.status, err.value.code) == (409, "radio_busy")
    assert e.status()["state"] == "idle" and d.radio is mesh and d.radio_status == "ok"
    assert all(callable(link.callback) and not link.closed for link in links.values())
    assert not peer.packets and not selected.packets
    assert invoke(e, mesh.send(b"back", radio_id=rid))["radio_id"] == rid


def test_cancelled_fabric_open_cannot_leave_mesh_suspended(rig):
    import concurrent.futures

    d, e, links = rig(MIXED[:2])

    async def cancelled(*, permitted):
        assert permitted()
        raise asyncio.CancelledError

    links["bench"].open_gfsk_rx = cancelled
    with pytest.raises(concurrent.futures.CancelledError):
        take(e, radio_id="bench", pause_all=True)
    assert e.status()["state"] == "idle" and d.radio_status == "ok"
    assert all(callable(link.callback) and not link.closed for link in links.values())
