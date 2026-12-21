"""Offline peer: raw synthetic MeshCore replies, never a hardware transport."""

import asyncio
import hashlib
import hmac
import os
import struct
from datetime import datetime, timezone
from itertools import count
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from Crypto.Cipher import AES
from openhop_core.node.dispatcher import Dispatcher
from openhop_core.protocol.identity import LocalIdentity
from openhop_core.rf_fabric import FabricRadio

from repeater.engine import RepeaterHandler
from repeater.observer_polling import exchange
from repeater.packet_router import PacketRouter


class Peer:
    def __init__(self):
        self.device = LocalIdentity()
        self.remote = LocalIdentity()
        self.target = self.remote.get_public_key().hex()
        self.secret = self.device.calc_shared_secret(self.remote.get_private_key())
        self.tags = count(1763834649)
        self.stops = []
        self.frames = []
        self.inbound = []
        self.receipts = []
        self.open = True

    def set_rx_callback(self, callback):
        self.rx = callback

    def setup(self, radio=None, **settings):
        config = {"repeater": {"mode": "forward"}, **settings}
        dispatcher = self.dispatcher = Dispatcher(radio or self)
        node = dispatcher.local_identity = LocalIdentity()
        local_hash = node.get_public_key()[0]
        with (
            patch("repeater.engine.StorageCollector"),
            patch("repeater.engine.RepeaterHandler._start_background_tasks"),
        ):
            self.handler = RepeaterHandler(config, dispatcher, local_hash)
        self.daemon = SimpleNamespace(
            local_identity=node,
            local_hash=local_hash,
            dispatcher=dispatcher,
            config=config,
            repeater_handler=self.handler,
            path_helper=None,
            companion_bridges={},
        )
        self.router = PacketRouter(self.daemon)
        dispatcher.register_fallback_handler(self.router._route_packet)
        dispatcher.add_raw_packet_subscriber(lambda packet, data: self.inbound.append(packet))
        dispatcher.set_packet_sent_callback(self.receipts.append)
        self.exchange = exchange.Exchange(
            self.daemon,
            self.device,
            self.tags.__next__,
            lambda target, radio: self.open and target == self.target,
            self.stops.append,
        )
        self.exchange.start()
        return self

    def poll(self, method="telemetry", password=None, radio=""):
        return self.exchange.poll(self.target, radio, method, password)

    async def send(self, raw):
        self.frames.append(bytes(raw))
        await self.respond(raw)
        return {"ok": True}

    def plaintext(self, raw):
        # Decode without the production builders or MAC helper as an oracle.
        start = 35 if raw[0] >> 2 == 7 else 4
        mac, ciphertext = raw[start : start + 2], raw[start + 2 :]
        assert hmac.digest(self.secret, ciphertext, "sha256")[:2] == mac
        return AES.new(self.secret[:16], AES.MODE_ECB).decrypt(ciphertext)

    def frame(self, data, *, kind=1, route=2, path=b""):
        payload = self.device.get_public_key()[:1] + self.remote.get_public_key()[:1]
        ciphertext = AES.new(self.secret[:16], AES.MODE_ECB).encrypt(data + bytes(-len(data) % 16))
        payload += hmac.digest(self.secret, ciphertext, "sha256")[:2] + ciphertext
        return bytes([kind << 2 | route, len(path)]) + path + payload

    def login(self, flag=0, acl=0):
        return struct.pack("<IBBBB4sB", 1763834649, 0, 0, flag, acl, os.urandom(4), 7)

    async def receive(self, raw, radio=None):
        await self.dispatcher._process_received_packet(raw, -92, 9.25, rx_radio_id=radio)

    async def respond(self, raw):
        if raw[0] >> 2 == 7:
            await self.receive(self.frame(self.login()))
        elif raw[0] >> 2 == 0:
            await self.receive(
                self.frame(self.plaintext(raw)[:4] + bytes.fromhex("017401a60167ff83"))
            )


@pytest.mark.asyncio
async def test_guest_poll_uses_separate_identity_zero_hop_route_and_real_airtime():
    peer = Peer().setup()
    peer.exchange.start()
    try:
        status, sample = await asyncio.wait_for(peer.poll(), 3)
        assert status == "ok"
        login, teach, request = peer.frames
        assert [frame[:2] for frame in peer.frames] == [b"\x1e\0", b"\x22\0", b"\x02\0"]
        assert all(frame[2:3] == peer.remote.get_public_key()[:1] for frame in peer.frames)
        assert login[3:35] == peer.device.get_public_key()
        assert teach[3:4] == request[3:4] == peer.device.get_public_key()[:1]
        assert peer.plaintext(login) == struct.pack("<I12x", 1763834649)
        assert peer.plaintext(teach)[:2] == b"\x00\xff"
        assert peer.plaintext(teach)[6:] == bytes(10)
        assert peer.plaintext(request)[:9] == struct.pack("<IB4x", 1763834650, 3)
        assert peer.plaintext(request)[13:] == bytes(3)
        assert len(peer.receipts) == len(peer.handler.airtime_mgr.tx_history) == 3
        assert peer.handler.sent_direct_count == 3
        assert peer.dispatcher.local_identity is peer.daemon.local_identity
        assert all(packet.is_marked_do_not_retransmit() for packet in peer.inbound)
        response = bytes([1]) + bytes(peer.inbound[-1].payload)
        assert datetime.fromisoformat(sample.pop("sampled_at")).tzinfo == timezone.utc
        assert sample == {
            "method": "telemetry",
            "tag": 1763834650,
            "packet_hash": hashlib.sha256(response).hexdigest()[:16].upper(),
            "battery_mv": 4220,
            "temperature_c": -12.5,
            "lpp": "017401a60167ff83",
            "access": "guest",
            "key": "own",
            "reply_hops": 0,
            "snr": 9.2,
            "rssi": -92,
        }
    finally:
        peer.exchange.close()
        peer.exchange.close()
    assert len(peer.dispatcher._raw_packet_subscribers) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("flag,acl", [(1, 0), (0, 3), (1, 0x83)])
async def test_admin_stops_synchronously_before_any_other_packet(monkeypatch, flag, acl):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_LOGIN_SECONDS", 0.03)
    recorded = []

    async def grant(raw):
        await peer.receive(peer.frame(peer.login(flag, acl)))
        recorded.append(peer.stops[:])

    peer.respond = grant
    assert await peer.poll() == ("admin_stop", None)
    assert recorded == [[peer.target]]
    assert len(peer.frames) == 1


@pytest.mark.asyncio
async def test_late_admin_latches_even_after_cancelled_login():
    peer = Peer().setup()
    sent = asyncio.Event()

    async def silent(raw):
        sent.set()

    peer.respond = silent
    poll = asyncio.create_task(peer.poll())
    await asyncio.wait_for(sent.wait(), 1)
    await asyncio.sleep(0.01)
    poll.cancel()
    with pytest.raises(asyncio.CancelledError):
        await poll
    await peer.receive(peer.frame(peer.login(1, 3)))
    assert peer.stops == [peer.target]
    assert len(peer.frames) == 1
    assert peer.inbound[-1].is_marked_do_not_retransmit()


@pytest.mark.asyncio
@pytest.mark.parametrize("reenable", [False, True])
async def test_late_privilege_reply_survives_service_reconfiguration(tmp_path, reenable):
    import yaml
    from unittest.mock import Mock
    from repeater.config_manager import ConfigManager
    from repeater.observer_polling.service import PollingService
    from repeater.observer_polling.state import State

    peer = Peer().setup()
    peer.exchange.close()
    d = peer.daemon
    d.config["storage"] = {"storage_dir": str(tmp_path)}
    d.config_path = str(tmp_path / "config.yaml")
    (tmp_path / "config.yaml").write_text(yaml.safe_dump(d.config))
    d.config_manager = ConfigManager(d.config_path, d.config)
    d.identity_manager = SimpleNamespace(has_identity=lambda _: False)
    d.advert_helper = SimpleNamespace()
    d.radio_status = "ok"
    slot = SimpleNamespace(broker={"name": "lab"}, is_connected=lambda: True)
    hub = SimpleNamespace(
        polling_slots=lambda: [slot], polling_slot=lambda *_: slot, publish_polling=Mock()
    )
    d.repeater_handler.storage = SimpleNamespace(
        mqtt_handler=hub, record_packet=Mock(), close=Mock()
    )
    service = PollingService(d)
    service.start()
    sent = asyncio.Event()

    async def silent(raw):
        sent.set()

    peer.respond = silent
    off = service.snapshot()
    enabled = dict(off["settings"], enabled=True, broker="lab", targets=[peer.target])
    initial_handlers = len(d.dispatcher._raw_packet_subscribers)
    try:
        active = await service.update(off["revision"], enabled)
        peer.device = service.store.device
        peer.secret = peer.device.calc_shared_secret(peer.remote.get_private_key())
        service.on_advert(peer.target, "", 5)
        await asyncio.wait_for(sent.wait(), 2)
        changed = dict(enabled, gps=True) if reenable else off["settings"]
        await service.update(active["revision"], changed)
        await asyncio.sleep(0)
        await peer.receive(peer.frame(peer.login(1, 3)))
        assert peer.target in State(tmp_path, lambda _: False).stopped
        assert not service.allowed(peer.target, "")
        assert len(peer.frames) == 1 and not hub.publish_polling.called
        assert len(d.dispatcher._raw_packet_subscribers) <= initial_handlers + 1
    finally:
        await service.stop()
    assert len(d.dispatcher._raw_packet_subscribers) == initial_handlers


@pytest.mark.asyncio
async def test_close_reopen_revokes_in_flight_poll_promptly(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0.15)
    taught = asyncio.Event()
    reply = peer.respond

    async def observe(raw):
        await reply(raw)
        if raw[0] >> 2 == 8:
            taught.set()

    peer.respond = observe
    task = asyncio.create_task(peer.poll())
    await asyncio.wait_for(taught.wait(), 1)
    assert await peer.poll() == ("send_failed", None)
    peer.exchange.close()
    peer.exchange.start()
    assert await asyncio.wait_for(task, 0.1) == ("send_failed", None)
    assert len(peer.frames) == 2


@pytest.mark.asyncio
async def test_no_retries_or_fallback_for_missing_login_or_missing_data(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    monkeypatch.setattr(exchange, "_LOGIN_SECONDS", 0.02)
    monkeypatch.setattr(exchange, "_response_seconds", lambda *_: 0.02, raising=False)
    supplied = os.urandom(6).hex().encode()

    async def selective(raw):
        if len(peer.frames) == 2:
            await peer.receive(peer.frame(peer.login()))

    peer.respond = selective
    assert await peer.poll(password=supplied) == ("login_timeout", None)
    assert len(peer.frames) == 1
    assert await asyncio.wait_for(peer.poll(password=supplied), 0.5) == ("no_reply", None)
    assert [r[0] >> 2 for r in peer.frames] == [7, 7, 8, 0]
    assert all(peer.plaintext(r)[4:] == supplied for r in peer.frames[:2])


@pytest.mark.asyncio
async def test_hard_send_timeout_does_not_wait_for_driver_cleanup(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_SEND_SECONDS", 0.02)
    release = asyncio.Event()
    done = asyncio.Event()

    async def stalled(raw):
        try:
            await release.wait()
        except asyncio.CancelledError:
            await release.wait()
        finally:
            done.set()

    peer.respond = stalled
    try:
        assert await asyncio.wait_for(peer.poll(), 0.2) == ("send_failed", None)
    finally:
        release.set()
        await asyncio.wait_for(done.wait(), 1)
    assert len(peer.frames) == len(peer.handler.airtime_mgr.tx_history) == 1
    assert not peer.dispatcher._tx_lock.locked() and not peer.handler._tx_lock.locked()


@pytest.mark.asyncio
async def test_disallow_while_receiving_never_returns_a_reading(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    reply = peer.respond

    async def end(raw):
        await reply(raw)
        if raw[0] >> 2 == 0:
            peer.open = False

    peer.respond = end
    assert await peer.poll() == ("not_direct", None)


@pytest.mark.asyncio
async def test_unusable_identity_and_tag_store_fail_closed_without_handoff():
    peer = Peer().setup()
    allowed = peer.exchange._allowed
    peer.exchange._allowed = lambda *_: True
    for target in (
        "not hex",
        "00" * 32,
        peer.device.get_public_key().hex(),
        peer.daemon.local_identity.get_public_key().hex(),
    ):
        assert await peer.exchange.poll(target, "", "status", None) == ("not_direct", None)
    peer.exchange._allowed = allowed

    def unavailable():
        raise OSError("storage unavailable")

    peer.exchange._next_tag = unavailable
    assert await peer.poll() == ("send_failed", None)
    assert not peer.frames


@pytest.mark.asyncio
async def test_matching_login_clock_is_not_a_status_when_replayed(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    grant = struct.pack("<I", 1763834650) + peer.login()[4:]

    async def answer(raw):
        if raw[0] >> 2 == 7:
            await peer.receive(peer.frame(grant))
        elif raw[0] >> 2 == 0:
            await peer.receive(peer.frame(grant))
            await peer.receive(peer.frame(peer.plaintext(raw)[:4] + struct.pack("<H", 4200)))

    peer.respond = answer
    status, sample = await peer.poll("status")
    assert status == "ok" and sample["battery_mv"] == 4200


@pytest.mark.asyncio
async def test_real_fabric_callbacks_and_router_queue_keep_replies_local(monkeypatch):
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    peer = two_radios()
    recorded = asyncio.Event()

    def record(*args, **kwargs):
        if peer.handler.rx_count >= 2:
            recorded.set()

    peer.handler.storage.record_packet.side_effect = record
    await peer.router.start()
    peer.dispatcher.register_fallback_handler(peer.router.enqueue)
    try:

        async def respond(raw):
            if raw[0] >> 2 == 7:
                peer.right.rx(peer.frame(peer.login()), -84, 3.0)
            if raw[0] >> 2 == 0:
                response = peer.frame(
                    peer.plaintext(raw)[:4] + bytes.fromhex("017401a6"), route=1, path=b"\x01"
                )
                peer.right.rx(response, -88, 7.25)
                peer.left.rx(response, -112, -1.5)

        peer.respond = respond
        status, sample = await asyncio.wait_for(peer.poll(radio="right"), 1)
        assert status == "ok"
        assert (sample["rssi"], sample["snr"], sample["reply_hops"]) == (-88, 7.2, 1)
        assert sample["flooded"] is True
        await asyncio.wait_for(recorded.wait(), 1)
    finally:
        await peer.router.stop()
    assert len(peer.right.sent) == 3 and not peer.left.sent
    assert peer.handler.rx_count >= 2
    assert all(p.is_marked_do_not_retransmit() for p in peer.inbound)


@pytest.mark.asyncio
@pytest.mark.parametrize("barrier", ["cancel", "timeout"])
async def test_waiting_for_egress_cannot_send_after_abandonment(monkeypatch, barrier):
    peer = two_radios()
    async with peer.dispatcher._tx_lock:
        if barrier == "timeout":
            monkeypatch.setattr(exchange, "_SEND_SECONDS", 0.02)
        task = asyncio.create_task(peer.poll(radio="right"))
        await asyncio.sleep(0.005)
        assert peer.handler._tx_lock.locked()
        if barrier == "cancel":
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            assert await asyncio.wait_for(task, 1) == ("send_failed", None)
    await asyncio.sleep(0.01)
    assert not peer.right.sent and not peer.left.sent
    assert not peer.handler._tx_lock.locked()
    assert not peer.handler.airtime_budgets.for_radio("right").tx_history


@pytest.mark.asyncio
@pytest.mark.parametrize("confirmation", [{"ok": False}, {"radio_id": "left"}])
async def test_bad_egress_receipt_never_leads_to_a_followup(monkeypatch, confirmation):
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    monkeypatch.setattr(exchange, "_response_seconds", lambda *_: 0.02)
    peer = two_radios()

    async def failed(raw):
        await peer.receive(peer.frame(peer.login()), "right")
        return confirmation.copy()

    peer.right.handler = failed
    assert await peer.poll(radio="right") == ("send_failed", None)
    assert len(peer.right.sent) == 1 and not peer.left.sent


@pytest.mark.asyncio
async def test_egress_must_be_metered_on_its_own_profile():
    peer = two_radios()
    meter = peer.handler.airtime_budgets.for_radio("right")
    meter.record_tx(meter.max_airtime_per_minute)
    assert await peer.poll(radio="right") == ("send_failed", None)
    assert not peer.right.sent and not peer.left.sent
    assert not peer.handler.airtime_budgets.for_radio("left").tx_history


@pytest.mark.asyncio
async def test_malformed_or_unrelated_login_never_authorizes_a_request(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_LOGIN_SECONDS", 0.02)
    wrong = Peer()

    async def respond(raw):
        valid = peer.frame(peer.login())
        for index in (2, 3, 4):
            invalid = bytearray(valid)
            invalid[index] ^= 1
            await peer.receive(bytes(invalid))
        await peer.receive(valid[:-1])
        # A peer with both matching one-byte hashes but another shared key.
        unrelated = wrong.frame(wrong.login())
        # 16-bit MACs can collide. Avoid a probabilistic fixture failure.
        while unrelated[4:6] == hmac.digest(peer.secret, unrelated[6:], "sha256")[:2]:
            unrelated = wrong.frame(wrong.login())
        await peer.receive(valid[:4] + unrelated[4:])
        await peer.receive(peer.frame(peer.login(4)))

    peer.respond = respond
    assert await peer.poll() == ("login_timeout", None)
    assert not any(p.is_marked_do_not_retransmit() for p in peer.inbound[:5])
    assert len(peer.frames) == 1 and not peer.stops


@pytest.mark.asyncio
async def test_cancel_after_lock_wakeup_but_before_handoff_is_final():
    peer = two_radios()
    await peer.dispatcher._tx_lock.acquire()
    task = asyncio.create_task(peer.poll(radio="right"))
    await asyncio.sleep(0.01)
    assert peer.handler._tx_lock.locked()
    peer.dispatcher._tx_lock.release()
    # The child has been woken but hasn't run. The caller cancels in this turn.
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not peer.right.sent and not peer.left.sent


class Port:
    def __init__(self, handler=None):
        self.handler = handler
        self.sent = []

    def set_rx_callback(self, callback):
        self.rx = callback

    async def send(self, data):
        self.sent.append(bytes(data))
        return await self.handler(data) if self.handler else {"ok": True}


def two_radios():
    peer = Peer()
    peer.left, peer.right = Port(), Port(peer.send)
    radio = FabricRadio(
        radios=[(peer.left, "left"), (peer.right, "right")], default_radio_id="left"
    )
    radio.fabric.set_tx_selector(lambda _: "left")
    return peer.setup(
        radio,
        radios=[
            {"id": name, "radio_type": "sx1262", "radio": {"frequency": frequency}}
            for name, frequency in [("left", 864200000), ("right", 869618000)]
        ],
        fabric={"default_radio": "left", "origin_tx": "all"},
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "preference,change,expected",
    [
        ("", "offline", "left"),
        ("", "degraded", "left"),
        ("", "removed", "left"),
        ("right", "removed", "left"),
        ("left", "stronger", "left"),
        ("", "stronger", "right"),
        ("", "mid_login", "right"),
    ],
)
async def test_worker_uses_one_physical_egress_even_with_fanout(
    tmp_path, monkeypatch, preference, change, expected
):
    from unittest.mock import Mock
    from repeater.observer_polling.service import PollingService

    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    peer = two_radios()
    peer.exchange.close()
    peer.left.handler = peer.send
    d = peer.daemon
    d.radio_stack_meta = {"radio_ids": ["left", "right"], "fabric": True}
    d.radio_status = "ok"
    d.identity_manager = SimpleNamespace(has_identity=lambda _: False)
    d.advert_helper = SimpleNamespace()
    d.config_path = str(tmp_path / "config.yaml")
    d.config["storage"] = {"storage_dir": str(tmp_path)}
    d.config["mqtt_brokers"] = {
        "polling": dict(enabled=True, broker="lab", radio=preference, targets=[peer.target])
    }
    slot = SimpleNamespace(broker={"name": "lab"}, is_connected=lambda: True)
    publish = Mock(return_value=True)
    peer.handler.storage.mqtt_handler = SimpleNamespace(
        polling_slots=lambda: [slot], polling_slot=lambda *_: slot, publish_polling=publish
    )
    svc = PollingService(d)
    fabric = peer.dispatcher.radio.fabric

    async def answer(raw):
        if raw[0] >> 2 == 7:
            # A fresher, stronger advert cannot divert an in-progress exchange.
            svc.on_advert(peer.target, "left", 26)
            await peer.receive(peer.frame(peer.login()), expected)
            if change == "mid_login":
                fabric.unregister_radio("right")
        elif raw[0] >> 2 == 0:
            await peer.receive(
                peer.frame(peer.plaintext(raw)[:4] + struct.pack("<H", 4200)), expected
            )

    peer.respond = answer
    svc.start()
    try:
        assert svc.store is not None
        peer.device = svc.store.device
        peer.secret = peer.device.calc_shared_secret(peer.remote.get_private_key())
        svc.on_advert(peer.target, "left", -1)
        svc.on_advert(peer.target, "right", 9)
        if change in ("offline", "degraded"):
            peer.right.is_connected = change != "offline"
            peer.right.is_degraded = change == "degraded"
        elif change == "removed":
            fabric.unregister_radio("right")
        assert svc.schedule.radio_for(peer.target, svc.schedule.started + 1) == expected
        for _ in range(100):
            if svc.history:
                break
            await asyncio.sleep(0.01)
        (row,) = svc.snapshot()["history"]
        assert row["radio"] == expected
        assert not (peer.left.sent if expected == "right" else peer.right.sent)
        if change == "mid_login":
            assert len(peer.right.sent) == 1 and not publish.called
            assert row["state"] != "ok"
            assert svc.schedule.pick(row["at"] + 61) is None
            assert svc.schedule.radio_for(peer.target, row["at"] + 3601) == "left"
        else:
            assert row["state"] == "ok" and row["battery_mv"] == 4200
            assert [r._tx_metadata["radio_id"] for r in peer.receipts] == [expected] * 3
            assert publish.call_count == 1
            assert "radio" not in publish.call_args.args[2]["readings"][0]
    finally:
        await svc.stop()


def test_auto_and_manual_link_loss_are_different():
    from repeater.observer_polling.service import PollingService

    peer = two_radios()
    svc = PollingService(peer.daemon)
    try:
        peer.right.is_connected = False
        assert svc.available_radios() == ["left"]
        svc.options["radio"] = "right"
        assert not svc.available_radios()
        peer.right.is_connected = True
        assert svc.available_radios() == ["right"]
        peer.dispatcher.radio.fabric.unregister_radio("right")
        assert svc.available_radios() == ["left"]
        peer.dispatcher.radio.fabric.unregister_radio("left")
        assert not svc.available_radios()
    finally:
        peer.exchange.close()


@pytest.mark.asyncio
async def test_fabric_pins_tx_rx_and_metering_even_when_default_is_elsewhere(monkeypatch):
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    peer = two_radios()

    async def answer(raw):
        if raw[0] >> 2 == 7:
            await peer.receive(peer.frame(peer.login()), "right")
        if raw[0] >> 2 == 0:
            tag = peer.plaintext(raw)[:4]
            for rid in (None, "left"):
                await peer.receive(peer.frame(tag + bytes.fromhex("01740100")), rid)
            await peer.receive(peer.frame(tag + bytes.fromhex("017401a6")), "right")

    peer.respond = answer
    status, sample = await asyncio.wait_for(peer.poll(radio="right"), 1)
    assert status == "ok"
    assert sample["battery_mv"] == 4220
    assert not peer.left.sent
    assert len(peer.right.sent) == len(peer.receipts) == 3
    assert all(p._tx_metadata["radio_id"] == "right" for p in peer.receipts)
    assert peer.dispatcher._direct_tx == peer.handler.sent_direct_count == 3
    assert len(peer.handler.airtime_budgets.for_radio("right").tx_history) == 3
    assert not peer.handler.airtime_budgets.for_radio("left").tx_history


@pytest.mark.asyncio
async def test_fabric_rejects_unknown_or_absent_pin_and_cannot_retry_on_typeerror():
    peer = two_radios()
    for pin in ("", "missing"):
        assert await peer.poll(radio=pin) == ("not_direct", None)
    assert not peer.left.sent and not peer.right.sent

    async def fail(_):
        raise TypeError("backend error during send, not a signature mismatch")

    peer.right.handler = fail
    assert await peer.poll(radio="right") == ("send_failed", None)
    assert len(peer.right.sent) == 1
    assert not peer.left.sent and not peer.receipts


@pytest.mark.asyncio
@pytest.mark.parametrize("gate", ["no_tx", "airtime", "neighbour", "policy"])
async def test_gates_rechecked_at_handoff_after_dispatcher_lock(gate):
    peer = Peer().setup()
    async with peer.dispatcher._tx_lock:
        poll = asyncio.create_task(peer.poll())
        await asyncio.sleep(0.01)
        if gate == "no_tx":
            peer.daemon.config["repeater"]["mode"] = "no_tx"
        elif gate == "neighbour":
            peer.open = False
        elif gate == "policy":
            peer.handler.policy_engine.enabled = True
            peer.handler.policy_engine.rules = [
                {"if": {"field": "local_transmission", "value": True}, "action": "drop"}
            ]
        else:
            peer.handler.airtime_mgr.record_tx(peer.handler.airtime_mgr.max_airtime_per_minute)
    assert await poll == ("not_direct" if gate == "neighbour" else "send_failed", None)
    assert not peer.frames


@pytest.mark.asyncio
async def test_authorized_login_and_flooded_path_status_are_consumed_not_relayed(monkeypatch):
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    monkeypatch.setattr(exchange, "_FLOOD_SECONDS", 0, raising=False)
    peer = Peer().setup()
    password = os.urandom(7).hex().encode()
    stats = struct.pack(
        "<HHhhIIIIIIIIHhHHII",
        4097,
        2,
        -109,
        -95,
        20,
        21,
        22,
        23,
        24,
        25,
        26,
        27,
        28,
        -9,
        30,
        31,
        32,
        33,
    )

    async def respond(raw):
        if raw[0] >> 2 == 7:
            await peer.receive(peer.frame(peer.login(0, 0x41), route=1))
        elif raw[0] >> 2 == 0:
            # Two two-byte hashes, response low nibble, and the tagged body.
            inner = bytes.fromhex("42ab12cd34f1") + peer.plaintext(raw)[:4] + stats
            await peer.receive(peer.frame(inner, kind=8, route=1))

    peer.respond = respond
    status, sample = await asyncio.wait_for(peer.poll("status", password), 1)
    assert status == "ok"
    assert len(peer.frames) == 3
    assert peer.plaintext(peer.frames[0])[4:] == password + bytes(14)
    assert peer.plaintext(peer.frames[-1])[4:9] == bytes.fromhex("0100000000")
    assert sample["access"] == "read_only" and sample["key"] == "password"
    assert sample["method"] == "status" and "lpp" not in sample
    assert sample["flooded"] is True and sample["reply_hops"] == 0
    assert sample["battery_mv"] == 4097
    assert sample["stats"] == {
        "tx_queue": 2,
        "noise_floor": -109,
        "last_rssi": -95,
        "packets_recv": 20,
        "packets_sent": 21,
        "tx_air_secs": 22,
        "uptime_secs": 23,
        "sent_flood": 24,
        "sent_direct": 25,
        "recv_flood": 26,
        "recv_direct": 27,
        "err_events": 28,
        "last_snr": -2.25,
        "direct_dups": 30,
        "flood_dups": 31,
        "rx_air_secs": 32,
        "recv_errors": 33,
    }
    response = b"\x08" + bytes(peer.inbound[-1].payload)
    assert sample["packet_hash"] == hashlib.sha256(response).hexdigest()[:16].upper()
    assert peer.handler.sent_flood_count == 0
    assert all(packet.is_marked_do_not_retransmit() for packet in peer.inbound)


@pytest.mark.asyncio
async def test_path_login_rejects_corruption_and_wrong_tag_before_accepting_short_status(
    monkeypatch,
):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)

    async def respond(raw):
        if raw[0] >> 2 == 7:
            grant = peer.login(1, 3)
            await peer.receive(peer.frame(b"\x00\x04" + grant, kind=8))
            await peer.receive(peer.frame(b"\xc0\x01" + grant, kind=8))
            bad = bytearray(peer.frame(grant))
            bad[4] ^= 1
            await peer.receive(bytes(bad))
            await peer.receive(peer.frame(b"\x00\x01" + peer.login(0, 2), kind=8))
        elif raw[0] >> 2 == 0:
            expected = peer.plaintext(raw)[:4] + b"\x00\x00"
            await peer.receive(peer.frame(b"\x01\x02\x03\x04\x99\x99"))
            await peer.receive(peer.frame(expected))
            await peer.receive(peer.frame(expected[:4] + b"\x99\x99"))

    peer.respond = respond
    status, sample = await asyncio.wait_for(peer.poll("status"), 1)
    assert status == "ok" and sample["battery_mv"] == 0
    assert sample["access"] == "read_write" and not peer.stops
    assert "uptime_secs" not in sample["stats"]
    assert not peer.inbound[2].is_marked_do_not_retransmit()


@pytest.mark.asyncio
@pytest.mark.parametrize("gps", [False, True])
async def test_telemetry_walks_whole_records_stops_at_unknown_and_suppresses_location(
    monkeypatch, gps
):
    peer = Peer().setup(mqtt_brokers={"polling": {"gps": gps}})
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    aux = "02688502740305"  # One-byte humidity, other channel's voltage
    location = "0188010203040506070809"
    sensors = "016705000174019001740170"  # out-of-range temperature, first voltage wins
    invalid = "01fe010188ffeeddccbbaa998877"

    async def respond(raw):
        if raw[0] >> 2 == 7:
            await peer.receive(peer.frame(peer.login()))
        if raw[0] >> 2 == 0:
            tag = peer.plaintext(raw)[:4]
            data = bytes.fromhex(aux + location + sensors + invalid)
            await peer.dispatcher._process_received_packet(peer.frame(tag + data), -74, -35)

    peer.respond = respond
    result = await asyncio.wait_for(peer.poll(), 0.5)
    assert result[0] == "ok"
    sample = result[1]
    assert sample["snr"] == -30 and sample["rssi"] == -74
    assert sample["lpp"] == aux + (location if gps else "") + sensors
    assert sample["battery_mv"] == 4000
    assert "temperature_c" not in sample


@pytest.mark.asyncio
async def test_temperature_only_telemetry_and_no_partial_record_over_cap(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    lpp = bytes.fromhex("0167fda8" + "026885" * 52)

    async def respond(raw):
        if raw[0] >> 2 == 7:
            await peer.receive(peer.frame(peer.login()))
        elif raw[0] >> 2 == 0:
            await peer.receive(
                peer.frame(peer.plaintext(raw)[:4] + lpp + bytes.fromhex("01740190"))
            )

    peer.respond = respond
    result, sample = await asyncio.wait_for(peer.poll(), 0.5)
    assert result == "ok"
    assert "battery_mv" not in sample
    assert sample["temperature_c"] == -60
    assert sample["lpp"] == lpp.hex()


@pytest.mark.asyncio
async def test_login_fingerprint_and_recent_data_tags_cannot_authorize_another_poll(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    monkeypatch.setattr(exchange, "_LOGIN_SECONDS", 0.03)
    grant = peer.login()
    old_reply = None

    async def replies(raw):
        nonlocal old_reply
        if raw[0] >> 2 == 7:
            if old_reply is None:
                await peer.receive(peer.frame(grant))
            else:
                # Different outer packet/hash. Neither is a fresh login.
                await peer.receive(peer.frame(b"\0\x01" + grant, kind=8))
                await peer.receive(old_reply)
        if raw[0] >> 2 == 0:
            # Battery and queue are zero, so this legitimately looks like a login.
            old_reply = peer.frame(peer.plaintext(raw)[:4] + bytes(12))
            await peer.receive(old_reply)

    peer.respond = replies
    assert (await peer.poll("status"))[0] == "ok"
    assert await peer.poll("status") == ("login_timeout", None)
    assert len(peer.frames) == 4


@pytest.mark.asyncio
async def test_reject_transit_reply_and_early_tag_before_request_handoff(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_SETTLE_SECONDS", 0)
    teaching = asyncio.Event()
    injected = asyncio.Event()

    async def respond(raw):
        if raw[0] >> 2 == 7:
            await peer.receive(peer.frame(peer.login()))
        elif raw[0] >> 2 == 8:
            teaching.set()
            await injected.wait()
        else:
            tag = peer.plaintext(raw)[:4]
            await peer.receive(peer.frame(tag + bytes.fromhex("01740002"), path=b"\x71"))
            await peer.receive(peer.frame(tag + bytes.fromhex("01740003")))

    peer.respond = respond
    task = asyncio.create_task(peer.poll())
    await asyncio.wait_for(teaching.wait(), 1)
    waiter = asyncio.create_task(peer.dispatcher._tx_lock.acquire())
    injected.set()
    await asyncio.wait_for(waiter, 1)
    try:
        await asyncio.sleep(0.02)
        predicted = struct.pack("<I", 1763834650) + bytes.fromhex("01740001")
        await peer.receive(peer.frame(predicted))
    finally:
        peer.dispatcher._tx_lock.release()
    status, sample = await asyncio.wait_for(task, 1)
    assert status == "ok" and sample["battery_mv"] == 30
    assert all(p.is_marked_do_not_retransmit() for p in peer.inbound)


@pytest.mark.asyncio
async def test_permission_grant_blocks_later_sends_even_on_stop_io_error(monkeypatch):
    peer = Peer().setup()
    monkeypatch.setattr(exchange, "_LOGIN_SECONDS", 0.03)

    def persistence_error(target):
        peer.stops.append(target)
        raise OSError("durability unavailable")

    peer.exchange._on_admin = persistence_error

    async def grant(raw):
        await peer.receive(peer.frame(peer.login(1, 3)))

    peer.respond = grant
    assert await peer.poll() == ("admin_stop", None)
    assert await peer.poll() == ("admin_stop", None)
    assert peer.stops == [peer.target]
    assert len(peer.frames) == 1
