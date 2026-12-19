import asyncio
import json
import time
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, Mock

import pytest
import yaml
from openhop_core.protocol import LocalIdentity
from openhop_core.rf_fabric import FabricRadio
from repeater.config_manager import ConfigManager
from repeater.observer_polling import settings, control
from repeater.observer_polling.service import PollingService

KEY = "ab" * 32


def station(tmp_path):
    config = {"repeater": {"node_name": "Test"}, "storage": {"storage_dir": str(tmp_path)}}
    f = tmp_path / "config.yaml"
    f.write_text(yaml.safe_dump(config))
    slot = NS(broker={"name": "Boston"}, is_connected=lambda: True)
    hub = NS(
        polling_slots=lambda: [slot],
        polling_slot=lambda name, hosts: slot,
        publish_polling=Mock(return_value=True),
    )
    return NS(
        config=config,
        config_path=str(f),
        config_manager=ConfigManager(str(f), config),
        radio_stack_meta={"radio_ids": ["east", "west"], "fabric": True},
        dispatcher=NS(radio=FabricRadio(radios=[(Mock(), "east"), (Mock(), "west")])),
        radio_status="ok",
        local_identity=LocalIdentity(),
        identity_manager=NS(has_identity=lambda x: False),
        advert_helper=NS(),
        repeater_handler=NS(_radio_link_down=lambda _: False, storage=NS(mqtt_handler=hub)),
    )


@pytest.mark.asyncio
async def test_idle_lifecycle_and_owner_update(tmp_path):
    d = station(tmp_path)
    svc = PollingService(d)
    svc.start()
    old = svc.snapshot()
    assert not old["settings"]["enabled"] and not svc.task
    assert not (tmp_path / "observer-polling").exists()
    new = dict(old["settings"], enabled=True, broker="Boston", targets=[KEY])
    with pytest.raises(ValueError):
        await svc.update(old["revision"], dict(new, radio="unknown"))
    d.config["repeater"]["mode"] = "no_tx"
    try:
        auto = await svc.update(old["revision"], new)
        assert auto["settings"]["radio"] == ""
        assert (
            yaml.safe_load((tmp_path / "config.yaml").read_text())["mqtt_brokers"]["polling"] == new
        )
        new["radio"] = "east"
        result = await svc.update(auto["revision"], new)
        assert result["settings"] == new and result["revision"] != old["revision"]
        assert len(result["poll_key"]) == 64 and svc.task
        with pytest.raises(settings.Conflict):
            await svc.update(old["revision"], new)
        svc.on_advert(KEY, "west", 3)
        assert svc.snapshot()["targets"][0]["state"] == "not_direct"
        svc.on_advert(KEY, "east", 3)
        assert svc.snapshot()["targets"][0]["state"] == "pending"
        assert not svc.allowed(KEY, "east")
        svc.admin_stop(KEY)
        assert svc.snapshot()["targets"][0]["state"] == "admin_stop"
        svc.reset(result["revision"], KEY)
        assert svc.snapshot()["targets"][0]["state"] != "admin_stop"
        svc.schedule.begin(KEY, time.time())
        updated = await svc.update(result["revision"], dict(new, gps=True))
        assert KEY in svc.schedule.cooldowns
        disabled = await svc.update(updated["revision"], old["settings"])
        assert not svc.task and not disabled["settings"]["enabled"]
        assert (
            yaml.safe_load((tmp_path / "config.yaml").read_text())["mqtt_brokers"]["polling"]
            == old["settings"]
        )
        assert not d.repeater_handler.storage.mqtt_handler.publish_polling.called
    finally:
        await svc.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["readback", "superseded"])
async def test_committed_disable_never_resumes_the_old_worker(tmp_path, monkeypatch, failure):
    from repeater import radio_pending

    d = station(tmp_path)
    svc = PollingService(d)
    svc.make_exchange = Mock
    svc.start()
    initial = svc.snapshot()
    active = await svc.update(
        initial["revision"],
        dict(initial["settings"], enabled=True, broker="Boston", radio="east", targets=[KEY]),
    )
    task = svc.task
    original = radio_pending.read_pending_saved_config
    file = tmp_path / "config.yaml"
    reads = 0

    def interrupt(path):
        nonlocal reads
        reads += 1
        if reads == 2:
            disk = original(path)
            assert not disk["mqtt_brokers"]["polling"]["enabled"]
            if failure == "readback":
                raise ValueError("configuration_unavailable")
            disk["mqtt_brokers"]["polling"]["interval_minutes"] = 120
            file.write_text(yaml.safe_dump(disk))
        return original(path)

    try:
        with monkeypatch.context() as m:
            m.setattr(radio_pending, "read_pending_saved_config", interrupt)
            with pytest.raises((ValueError, OSError, settings.Conflict)):
                await svc.update(active["revision"], initial["settings"])
        assert reads == 2 and task.done() and svc.task is None
        assert svc.inhibited() and not svc.allowed(KEY, "east") and svc.state == "error"
        assert not d.config["mqtt_brokers"]["polling"]["enabled"]
        refreshed = await svc.refresh()
        assert refreshed["settings"] == original(file)["mqtt_brokers"]["polling"]
        assert refreshed["state"] == "disabled" and svc.task is None
        newer = dict(refreshed["settings"], limit=4)
        assert (await svc.update(refreshed["revision"], newer))["settings"] == newer
    finally:
        await svc.stop()


@pytest.mark.asyncio
async def test_auto_sends_one_poll_per_target_on_its_own_direct_radio(tmp_path):
    d = station(tmp_path)
    other = "bc" * 32
    svc = PollingService(d)
    svc.start()
    old = svc.snapshot()
    calls = []
    finished = asyncio.Event()

    async def poll(key, radio, method, password):
        calls.append((key, radio))
        finished.set()
        return "no_reply", None

    svc.make_exchange = lambda: Mock(poll=poll)
    try:
        result = await svc.update(
            old["revision"],
            dict(old["settings"], enabled=True, broker="Boston", targets=[KEY, other]),
        )
        assert not result["settings"]["radio"] and not svc.inhibited()
        for unknown in (None, "", "missing"):
            svc.on_advert(KEY, unknown, 25)
        assert not svc.schedule.direct(KEY, time.time())
        svc.on_advert(KEY, "west", 8)
        svc.on_advert(KEY, "east", -2)
        svc.on_advert(other, "east", 4)
        assert svc.schedule.claim_nodes(time.time())[0]["snr"] == 8
        await asyncio.wait_for(finished.wait(), 2)
        # The exchange returns no_reply; check selection after it finishes,
        # not in the gap between the radio callback and the worker tick.
        for _ in range(100):
            if svc.history:
                break
            await asyncio.sleep(0.01)
        assert svc.history[0]["radio"] == "west"
        assert calls == [(KEY, "west")]
        assert svc.schedule.pick(time.time() + 61) == other
        assert svc.schedule.radio_for(other, time.time()) == "east"
        assert not svc.allowed(other, "west")
        assert not svc.allowed(KEY, "")
        assert svc.schedule.claim_nodes(time.time())[0]["snr"] == -2
    finally:
        await svc.stop()


@pytest.mark.asyncio
async def test_saved_radio_removed_and_returned_does_not_rewrite_preference(tmp_path):
    d = station(tmp_path)
    svc = PollingService(d)
    svc.make_exchange = Mock
    d.config["repeater"]["mode"] = "no_tx"
    svc.start()
    initial = svc.snapshot()
    opts = dict(initial["settings"], enabled=True, broker="Boston", radio="east", targets=[KEY])
    try:
        active = await svc.update(initial["revision"], opts)
        svc.on_advert(KEY, "west", 9)
        svc.on_advert(KEY, "east", -1)
        assert svc.schedule.radio_for(KEY, time.time()) == "east"
        d.radio_stack_meta["radio_ids"].remove("east")
        assert svc.schedule.radio_for(KEY, time.time()) == "west"
        assert (await svc.refresh())["settings"] == opts
        updated = await svc.update(active["revision"], dict(opts, limit=1))
        assert updated["settings"]["radio"] == "east"
        assert (
            yaml.safe_load((tmp_path / "config.yaml").read_text())["mqtt_brokers"]["polling"][
                "radio"
            ]
            == "east"
        )
        svc.on_advert(KEY, None, 22)  # even a one-radio Fabric must identify its ingress
        assert not svc.schedule.direct(KEY, time.time())
        svc.on_advert(KEY, "west", 4)
        d.radio_stack_meta["radio_ids"].append("east")
        assert not svc.schedule.direct(KEY, time.time())
        svc.on_advert(KEY, "east", -2)
        assert svc.schedule.radio_for(KEY, time.time()) == "east"
    finally:
        await svc.stop()


def test_no_dispatcher_is_not_a_usable_radio_even_with_old_stack_metadata(tmp_path):
    d = station(tmp_path)
    d.dispatcher = None
    svc = PollingService(d)
    assert not svc.available_radios()


@pytest.mark.asyncio
async def test_role_and_lifecycle_cancellation(tmp_path):
    d = station(tmp_path)
    svc = PollingService(d)
    svc.start()
    initial = svc.snapshot()
    opts = dict(initial["settings"], enabled=True, broker="Boston", radio="east", targets=[KEY])
    started = asyncio.Event()

    async def poll(*args):
        started.set()
        await asyncio.Event().wait()

    exchange = Mock(poll=AsyncMock(side_effect=poll))
    svc.make_exchange = lambda: exchange
    try:
        response = await svc.update(initial["revision"], opts)
        d.advert_helper.polling_observer(KEY, "east", 4)
        svc.wake.set()
        await asyncio.wait_for(started.wait(), 2)
        assert svc.allowed(KEY, "east") and not svc.allowed(KEY, "west")
        await svc.update(response["revision"], initial["settings"])
        assert not svc.allowed(KEY, "east") and exchange.close.called
        assert not d.repeater_handler.storage.mqtt_handler.publish_polling.called
    finally:
        await svc.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("in_flight", [False, True])
async def test_reset_waits_for_fresh_assignment(tmp_path, monkeypatch, in_flight):
    from repeater.observer_polling.schedule import Schedule
    from repeater.observer_polling.worker import Worker

    s = PollingService(station(tmp_path))
    s.options = settings.parse(
        dict(enabled=True, url="https://example.org", radio="east", requests=True)
    )
    s._ensure_store()
    now = time.time()
    sch = s.schedule = Schedule(s.options, now - 900)
    sch.heard(KEY, "east", now - 30, 4)
    sch.claimed(now - 800)
    s.admin_stop(KEY)
    sch.refresh(
        control.Plan(
            nodes={KEY: control.Owner(requested=True, has_password=True, envelope={"ver": 7})}
        ),
        now - 600,
    )
    assert sch.plan.nodes[KEY].envelope is None
    worker = Worker(s)
    s.exchange = NS(poll=AsyncMock(return_value=("no_reply", None)))
    started, release = asyncio.Event(), asyncio.Event()

    async def previous_answer(*_):
        started.set()
        await release.wait()
        return control.Plan(nodes={KEY: control.Owner(requested=True)})

    monkeypatch.setattr(control, "fetch", previous_answer)
    if in_flight:
        task = asyncio.create_task(worker.tick())
        await asyncio.wait_for(started.wait(), 1)
    else:
        s.next_control = time.monotonic() + 600
    s.reset(s.snapshot()["revision"], KEY)
    if in_flight:
        release.set()
        await asyncio.wait_for(task, 1)
    else:
        await worker.tick()
    s.exchange.poll.assert_not_called()
    assert not sch.eligible(KEY, time.time())
    # A new owners call after reset explicitly allows a passwordless guest.
    release.set()
    s.next_control = s.next_claim = 0
    await worker.tick()
    s.exchange.poll.assert_awaited_once_with(KEY, "east", "status", None)


@pytest.mark.asyncio
@pytest.mark.parametrize("change_route", [False, True])
async def test_password_hold_survives_live_edits_only_for_the_same_coordinator(
    tmp_path, change_route
):
    svc = PollingService(station(tmp_path))
    svc._run = asyncio.Event().wait
    svc.start()
    initial = {**svc.options, "url": "https://one.example", "enabled": True, "requests": True}
    owner = control.Owner(requested=True, has_password=True, envelope={"ver": 7})
    plan = control.Plan(nodes={KEY: owner})
    now = time.time()
    try:
        saved = await svc.update(svc.snapshot()["revision"], initial)
        svc.on_advert(KEY, "east", 1)
        svc.schedule.claimed(now)
        for at in (now + 1, now + 3602):
            svc.schedule.refresh(plan, at)
            assert svc.schedule.pick(at) == KEY
            svc.schedule.begin(KEY, at, radio="east")
            svc.schedule.finish(KEY, "login_timeout", at + 10, None)
        assert svc.schedule.claim_nodes(at + 10)[0]["state"] == "login_failed"

        updated = {**initial, "limit": 7}
        if change_route:
            updated["url"] = "https://two.example"
        for limit in (7, 6):
            saved = await svc.update(saved["revision"], {**updated, "limit": limit})
            assert not svc.schedule.plan.nodes and not svc.schedule.targets
        # Rebuild evidence and wait beyond cooldown before testing eligibility.
        svc.on_advert(KEY, "east", 2)
        sch = svc.schedule
        sch.claimed(now + 7202)
        sch.refresh(plan, now + 7203)
        if change_route:
            assert sch.pick(now + 7203) == KEY
            return
        assert sch.pick(now + 7203) is None
        assert sch.state(KEY, now + 7203) == "password_paused"
        assert sch.claim_nodes(now + 7203)[0]["state"] == "login_failed"
        owner.envelope = {"ver": 8}
        sch.refresh(plan, now + 7204)
        assert sch.pick(now + 7204) == KEY
    finally:
        await svc.stop()


@pytest.mark.asyncio
async def test_requested_target_with_malformed_envelope_never_falls_back(tmp_path, monkeypatch):
    from repeater.observer_polling.worker import Worker
    from repeater.observer_polling.schedule import Schedule

    d = station(tmp_path)
    s = PollingService(d)
    s.options = settings.parse(
        dict(enabled=True, url="https://example.org", radio="east", requests=True)
    )
    s._ensure_store()
    s.schedule = Schedule(s.options, time.time())
    s.schedule.heard(KEY, "east", time.time(), 2)
    s.exchange = NS(poll=AsyncMock())
    plan = control.Plan(
        nodes={
            KEY: control.Owner(requested=True, has_password=True, envelope={"ver": 0, "ct": "bad"})
        }
    )
    monkeypatch.setattr(control, "fetch", AsyncMock(return_value=plan))
    w = Worker(s)
    await w.tick()
    assert s.schedule.targets[KEY].requested
    assert not s.exchange.poll.called
    assert not any(k in json.dumps(s.snapshot()) for k in ('ct"', "envelope", 'password"'))
    assert d.repeater_handler.storage.mqtt_handler.publish_polling.called
    s.next_control = s.next_claim = 0
    await w.tick()
    assert not s.exchange.poll.called
    assert s.schedule.targets[KEY].invalid_password
    assert s.schedule.claim_nodes(time.time())[0]["state"] != "login_failed"
    assert not s.history


@pytest.mark.asyncio
@pytest.mark.parametrize("outcome", ["login_timeout", "send_failed", "no_reply"])
async def test_requested_miss_keeps_local_reason_but_signs_only_no_reply(tmp_path, outcome):
    from repeater.observer_polling.schedule import Schedule
    from repeater.observer_polling.worker import Worker

    s = PollingService(station(tmp_path))
    s.options = settings.parse(
        {"enabled": True, "url": "https://example.org", "radio": "east", "requests": True}
    )
    s._ensure_store()
    now = time.time()
    s.schedule = Schedule(s.options, now - 900)
    s.schedule.heard(KEY, "east", now - 20, -2)
    s.schedule.claimed(now - 800)
    s.schedule.refresh(control.Plan(nodes={KEY: control.Owner(requested=True)}), now - 5)
    s.next_control = int(time.monotonic()) + 300
    s.exchange = NS(poll=AsyncMock(return_value=(outcome, None)))
    worker = Worker(s)
    await worker.tick()
    view = s.snapshot()
    assert view["targets"][0]["state"] == view["history"][0]["state"] == outcome
    assert view["targets"][0]["misses"] == 1
    # Exercise the next periodic claim without advancing the RF cooldown.
    s.next_claim = worker.claim_due = 0
    await worker.tick()
    s.exchange.poll.assert_awaited_once_with(KEY, "east", "status", None)
    _, topic, payload = s.hub().publish_polling.call_args.args
    assert topic == "polling" and payload["sig"]
    (node,) = payload["nodes"]
    assert node["requested"] and node["key"] == "own" and node["misses"] == 1
    assert node["state"] == "no_reply"


@pytest.mark.asyncio
async def test_local_history_matches_the_signed_delivery_without_raw_data(tmp_path):
    from repeater.observer_polling.worker import Worker
    from repeater.observer_polling.schedule import Schedule, iso

    s = PollingService(station(tmp_path))
    s.options = settings.parse(dict(enabled=True, broker="Boston", radio="east", targets=[KEY]))
    s._ensure_store()
    s.schedule = Schedule(s.options, time.time())
    s.schedule.heard(KEY, "east", time.time(), 6)
    sample = dict(
        method="status",
        battery_mv=3975,
        stats={"uptime_secs": 78},
        snr=3.5,
        rssi=-98,
        sampled_at=iso(time.time()),
        tag=1732211200,
        packet_hash="AB" * 8,
        access="guest",
        key="own",
        sensitive="must not leak",
    )
    s.exchange = NS(poll=AsyncMock(return_value=("ok", sample)))
    await Worker(s).tick()
    (row,) = s.snapshot()["history"]
    observed = s.hub().publish_polling.call_args.args[2]["readings"][0]
    for field in ("battery_mv", "snr", "rssi"):
        assert row[field] == observed[field] == sample[field]
    assert row["uptime_secs"] == 78 and "temperature_c" not in row
    assert not ({"tag", "lpp", "stats", "access", "sensitive"} & row.keys())


def test_discovery_interlock():
    from repeater.handler_helpers.discovery import DiscoveryHelper

    d = DiscoveryHelper(LocalIdentity(), lambda *_: None)
    assert not d.in_progress()
    d._sessions["test"] = {"status": "running"}
    assert d.in_progress()


@pytest.mark.asyncio
async def test_verified_advert_callback_respects_origin_and_path():
    from repeater.handler_helpers.advert import AdvertHelper

    d = AdvertHelper(LocalIdentity(), None)
    d.polling_observer = Mock()
    pkt = NS(header=0, path=bytearray([4]), _rx_radio_id="west", mark_do_not_retransmit=Mock())
    d.advert_handler = AsyncMock(
        return_value=dict(
            valid=True, public_key=KEY, name="R", contact_type="Repeater", latitude=0, longitude=0
        )
    )
    d._dedupe_advert_packet_hash = Mock(return_value=False)
    await d.process_advert_packet(pkt, -90, 4)
    assert not d.polling_observer.called
    pkt.path = bytearray()
    await d.process_advert_packet(pkt, -90, 4)
    d.polling_observer.assert_called_once_with(KEY, "west", 4)
