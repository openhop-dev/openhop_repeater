"""Radio lease: lending the LoRa chip to an out-of-process plugin."""

import asyncio
import threading
from types import SimpleNamespace

import cherrypy
import pytest

from repeater import radio_handover
from repeater.config import NullRadio
from repeater.radio_handover import LeasedRadio, RadioHandoverError
from repeater.web.api_endpoints import APIEndpoints
from repeater.web.plugin_endpoints import PluginAPIEndpoints
from repeater.web.radio_lease import (
    MAX_TTL_S,
    MIN_TTL_S,
    STATE_IDLE,
    STATE_LEASED,
    RadioLeaseEngine,
    RadioLeaseError,
    clamp_ttl,
)

SX1262_CONFIG = {
    "radio_type": "sx1262",
    "sx1262": {"bus_id": 0, "cs_id": 0, "reset_pin": 18, "busy_pin": 20, "irq_pin": 16},
    "radio": {"frequency": 869618000, "spreading_factor": 8, "bandwidth": 62500},
    "ch341": {"vid": 0x1A86},
}


# --------------------------------------------------------------------------- #
# Fixtures and fakes
# --------------------------------------------------------------------------- #


@pytest.fixture
def loop():
    """A daemon-style event loop running in its own thread."""
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever, daemon=True)
    thread.start()
    yield loop
    loop.call_soon_threadsafe(loop.stop)
    thread.join(timeout=2)
    loop.close()


class FakeDaemon:
    def __init__(self, config=None):
        self.config = dict(SX1262_CONFIG if config is None else config)
        self.radio_status = "ok"
        self.radio_error = None
        self.radio_lease = None
        self.calls = []
        self.suspend_error = None
        self.resume_status = "ok"

    async def suspend_radio(self, holder=""):
        self.calls.append(("suspend", holder))
        if self.suspend_error:
            raise self.suspend_error
        self.radio_status = "leased"

    async def resume_radio(self):
        self.calls.append(("resume",))
        self.radio_status = self.resume_status
        return self.resume_status


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def _engine(loop, daemon=None, clock=None, busy=(), interval=3600.0):
    daemon = daemon or FakeDaemon()
    engine = RadioLeaseEngine(
        daemon,
        loop,
        busy_checks=list(busy),
        clock=clock or Clock(),
        watchdog_interval=interval,
    )
    return engine, daemon


def _acquire(engine, holder="gdfu.updater", ttl=120):
    return engine.acquire(holder, ttl_s=ttl, confirm_mesh_suspend=True)


# --------------------------------------------------------------------------- #
# Engine: acquire / renew / release
# --------------------------------------------------------------------------- #


def test_status_idle_and_supported(loop):
    engine, _ = _engine(loop)
    status = engine.status()
    assert status["supported"] is True
    assert status["state"] == STATE_IDLE
    assert status["holder"] is None
    assert status["expires_at"] is None
    assert status["radio_type"] == "sx1262"
    assert status["ttl_range_s"] == [MIN_TTL_S, MAX_TTL_S]
    assert "reason" not in status


def test_acquire_suspends_and_returns_hardware_block(loop):
    clock = Clock()
    engine, daemon = _engine(loop, clock=clock)

    lease = _acquire(engine)

    assert daemon.calls == [("suspend", "gdfu.updater")]
    assert len(lease["lease_id"]) == 32
    assert lease["holder"] == "gdfu.updater"
    assert lease["expires_at"] == clock.now + 120
    assert lease["radio_type"] == "sx1262"
    hw = lease["hardware"]
    assert hw["radio_type"] == "sx1262"
    assert hw["sx1262"] == SX1262_CONFIG["sx1262"]
    assert hw["radio"] == SX1262_CONFIG["radio"]
    assert "ch341" not in hw  # only for sx1262_ch341
    # A copy: the holder cannot change the repeater's config through it.
    hw["sx1262"]["bus_id"] = 9
    assert daemon.config["sx1262"]["bus_id"] == 0

    assert engine.state == STATE_LEASED
    assert engine.active
    assert daemon.radio_lease == {
        "state": STATE_LEASED,
        "holder": "gdfu.updater",
        "expires_at": clock.now + 120,
        "acquired_at": clock.now,
    }
    assert engine.status()["holder"] == "gdfu.updater"
    assert "lease_id" not in engine.status()
    engine.shutdown()


def test_ch341_hardware_block_includes_ch341_section(loop):
    config = dict(SX1262_CONFIG, radio_type="sx1262_ch341")
    engine, _ = _engine(loop, daemon=FakeDaemon(config))
    lease = _acquire(engine)
    assert lease["hardware"]["ch341"] == {"vid": 0x1A86}
    engine.shutdown()


@pytest.mark.parametrize("asked, granted", [(1, MIN_TTL_S), (120, 120), (10_000, MAX_TTL_S)])
def test_ttl_is_clamped(loop, asked, granted):
    clock = Clock()
    engine, _ = _engine(loop, clock=clock)
    lease = _acquire(engine, ttl=asked)
    assert lease["ttl_s"] == granted
    assert lease["expires_at"] == clock.now + granted
    engine.shutdown()


def test_clamp_ttl_bad_values_use_default():
    assert clamp_ttl("nope") == 120
    assert clamp_ttl(None) == 120
    assert clamp_ttl("45") == 45


@pytest.mark.parametrize("confirm", [False, None, "true", 1])
def test_acquire_requires_explicit_confirmation(loop, confirm):
    engine, daemon = _engine(loop)
    with pytest.raises(RadioLeaseError) as err:
        engine.acquire("gdfu.updater", ttl_s=120, confirm_mesh_suspend=confirm)
    assert err.value.status == 400
    assert err.value.code == "confirmation_required"
    assert daemon.calls == []
    assert engine.state == STATE_IDLE


@pytest.mark.parametrize("holder", ["", None, "has space", "x" * 65, "../etc"])
def test_acquire_rejects_bad_holder(loop, holder):
    engine, daemon = _engine(loop)
    with pytest.raises(RadioLeaseError) as err:
        engine.acquire(holder, confirm_mesh_suspend=True)
    assert err.value.status == 400
    assert daemon.calls == []


def test_second_acquire_is_refused_while_held(loop):
    engine, daemon = _engine(loop)
    _acquire(engine)
    with pytest.raises(RadioLeaseError) as err:
        _acquire(engine, holder="other.plugin")
    assert err.value.status == 409
    assert err.value.code == "lease_held"
    assert daemon.calls == [("suspend", "gdfu.updater")]
    engine.shutdown()


@pytest.mark.parametrize(
    "config, fragment",
    [
        (dict(SX1262_CONFIG, radio_type="kiss"), "kiss"),
        (dict(SX1262_CONFIG, radio_type="none"), "none"),
        (dict(SX1262_CONFIG, radios=[{"id": "a"}, {"id": "b"}]), "multi-radio"),
        (dict(SX1262_CONFIG, fabric={"use_fabric": True}), "Fabric"),
    ],
)
def test_unsupported_radio_setups_are_refused(loop, config, fragment):
    engine, daemon = _engine(loop, daemon=FakeDaemon(config))
    status = engine.status()
    assert status["supported"] is False
    assert fragment in status["reason"]
    with pytest.raises(RadioLeaseError) as err:
        _acquire(engine)
    assert err.value.status == 409
    assert err.value.code == "unsupported_radio"
    assert daemon.calls == []


def test_no_daemon_is_unsupported():
    engine = RadioLeaseEngine(None, None)
    assert engine.status()["supported"] is False
    with pytest.raises(RadioLeaseError):
        _acquire(engine)


def test_busy_check_refuses_acquire(loop):
    engine, daemon = _engine(loop, busy=[lambda: None, lambda: "a spectrum sweep is running"])
    with pytest.raises(RadioLeaseError) as err:
        _acquire(engine)
    assert err.value.status == 409
    assert err.value.code == "radio_busy"
    assert "spectrum sweep" in str(err.value)
    assert daemon.calls == []
    assert engine.state == STATE_IDLE


def test_suspend_failure_leaves_lease_idle(loop):
    daemon = FakeDaemon()
    daemon.suspend_error = RadioHandoverError("a transmission did not finish within 5 s")
    engine, _ = _engine(loop, daemon=daemon)
    with pytest.raises(RadioLeaseError) as err:
        _acquire(engine)
    assert err.value.status == 409
    assert err.value.code == "suspend_failed"
    assert engine.state == STATE_IDLE
    assert daemon.radio_lease is None


def test_unexpected_suspend_error_takes_radio_back(loop):
    daemon = FakeDaemon()
    daemon.suspend_error = OSError("spidev busy")
    engine, _ = _engine(loop, daemon=daemon)
    with pytest.raises(RadioLeaseError) as err:
        _acquire(engine)
    assert err.value.status == 500
    assert daemon.calls == [("suspend", "gdfu.updater"), ("resume",)]
    assert engine.state == STATE_IDLE


def test_renew_extends_expiry(loop):
    clock = Clock()
    engine, _ = _engine(loop, clock=clock)
    lease = _acquire(engine)
    clock.now += 100
    renewed = engine.renew(lease["lease_id"], ttl_s=60)
    assert renewed["expires_at"] == clock.now + 60
    assert renewed["lease_id"] == lease["lease_id"]
    assert engine.daemon_instance.radio_lease["expires_at"] == clock.now + 60
    engine.shutdown()


@pytest.mark.parametrize("lease_id", ["wrong", None, ""])
def test_renew_unknown_lease_is_404(loop, lease_id):
    engine, _ = _engine(loop)
    _acquire(engine)
    with pytest.raises(RadioLeaseError) as err:
        engine.renew(lease_id)
    assert err.value.status == 404
    engine.shutdown()


def test_release_resumes_radio_and_clears_state(loop):
    engine, daemon = _engine(loop)
    lease = _acquire(engine)

    result = engine.release(lease["lease_id"])

    assert result == {"released": True, "state": STATE_IDLE, "radio_status": "ok"}
    assert daemon.calls == [("suspend", "gdfu.updater"), ("resume",)]
    assert engine.state == STATE_IDLE
    assert engine.holder is None and engine.lease_id is None
    assert daemon.radio_lease is None
    with pytest.raises(RadioLeaseError) as err:
        engine.renew(lease["lease_id"])
    assert err.value.status == 404
    engine.shutdown()


def test_release_reports_degraded_radio(loop):
    daemon = FakeDaemon()
    daemon.resume_status = "degraded"
    engine, _ = _engine(loop, daemon=daemon)
    lease = _acquire(engine)
    assert engine.release(lease["lease_id"])["radio_status"] == "degraded"
    engine.shutdown()


def test_release_is_idempotent(loop):
    engine, daemon = _engine(loop)
    lease = _acquire(engine)
    engine.release(lease["lease_id"])
    again = engine.release(lease["lease_id"])
    unknown = engine.release("never-existed")
    assert again["released"] is False and unknown["released"] is False
    assert daemon.calls.count(("resume",)) == 1
    engine.shutdown()


def test_release_with_wrong_id_keeps_lease(loop):
    engine, daemon = _engine(loop)
    _acquire(engine)
    assert engine.release("not-the-lease")["released"] is False
    assert engine.state == STATE_LEASED
    assert ("resume",) not in daemon.calls
    engine.shutdown()


def test_acquire_again_after_release(loop):
    engine, _daemon = _engine(loop)
    first = _acquire(engine)
    engine.release(first["lease_id"])
    second = _acquire(engine, holder="other.plugin")
    assert second["lease_id"] != first["lease_id"]
    assert engine.holder == "other.plugin"
    engine.shutdown()


# --------------------------------------------------------------------------- #
# Expiry, plugin stop, restart
# --------------------------------------------------------------------------- #


def test_check_expiry_releases_expired_lease(loop):
    clock = Clock()
    engine, daemon = _engine(loop, clock=clock)
    _acquire(engine, ttl=30)

    clock.now += 29
    assert engine.check_expiry() is False
    assert engine.state == STATE_LEASED

    clock.now += 1
    assert engine.check_expiry() is True
    assert engine.state == STATE_IDLE
    assert daemon.calls[-1] == ("resume",)
    assert engine.check_expiry() is None
    engine.shutdown()


def test_renew_postpones_expiry(loop):
    clock = Clock()
    engine, _daemon = _engine(loop, clock=clock)
    lease = _acquire(engine, ttl=30)
    clock.now += 25
    engine.renew(lease["lease_id"], ttl_s=30)
    clock.now += 25
    assert engine.check_expiry() is False
    assert engine.state == STATE_LEASED
    engine.shutdown()


def test_watchdog_thread_releases_expired_lease(loop):
    clock = Clock()
    engine, daemon = _engine(loop, clock=clock, interval=0.01)
    _acquire(engine, ttl=30)
    clock.now += 31
    for _ in range(300):
        if engine.state == STATE_IDLE:
            break
        threading.Event().wait(0.01)
    assert engine.state == STATE_IDLE
    assert daemon.calls[-1] == ("resume",)
    # The watchdog keeps running and covers the next lease too.
    _acquire(engine, ttl=30)
    clock.now += 31
    for _ in range(300):
        if engine.state == STATE_IDLE:
            break
        threading.Event().wait(0.01)
    assert engine.state == STATE_IDLE
    engine.shutdown()


def test_release_holder_only_releases_that_holder(loop):
    engine, daemon = _engine(loop)
    _acquire(engine, holder="gdfu.updater")
    assert engine.release_holder("someone.else") is False
    assert engine.state == STATE_LEASED
    assert engine.release_holder("gdfu.updater") is True
    assert engine.state == STATE_IDLE
    assert daemon.calls[-1] == ("resume",)
    assert engine.release_holder("gdfu.updater") is False
    engine.shutdown()


def test_restart_while_leased_comes_back_with_radio(loop):
    """The lease is in memory only: a new daemon and engine start idle."""
    from repeater.main import RepeaterDaemon

    engine, _daemon = _engine(loop)
    _acquire(engine)

    restarted = RepeaterDaemon({"radio_type": "sx1262"}, radio=object())
    assert restarted.radio_lease is None
    new_engine = RadioLeaseEngine(restarted, loop)
    assert new_engine.state == STATE_IDLE
    assert new_engine.status()["holder"] is None
    engine.shutdown()


def test_daemon_stats_show_lease():
    from repeater.main import RepeaterDaemon

    daemon = RepeaterDaemon({"radio_type": "sx1262"}, radio=object())
    daemon.mcp_service = SimpleNamespace(health=lambda details=True: {})
    stats = daemon.get_stats()
    assert "radio_lease" not in stats

    daemon.radio_status = "leased"
    daemon.radio_lease = {"state": "leased", "holder": "gdfu.updater", "expires_at": 1.0}
    stats = daemon.get_stats()
    assert stats["radio_status"] == "leased"
    assert stats["radio_lease"]["holder"] == "gdfu.updater"


# --------------------------------------------------------------------------- #
# Radio hand-over (suspend / resume on the daemon)
# --------------------------------------------------------------------------- #


class FakeHwRadio:
    def __init__(self, log):
        self.log = log
        self.cad = None
        self.symbols = None

    def sleep(self):
        self.log.append("sleep")

    def cleanup(self):
        self.log.append("cleanup")

    def set_rx_callback(self, cb):
        self.log.append(("rx_callback", cb is not None))

    def set_custom_cad_thresholds(self, peak, min_val):
        self.cad = (peak, min_val)

    def set_custom_cad_symbol_num(self, n):
        self.symbols = n


class FakeDispatcher:
    def __init__(self, radio, log):
        self.radio = radio
        self.log = log
        self._tx_lock = asyncio.Lock()
        self._run_forever_active = True

    def _disarm_rx(self):
        self.log.append("disarm")

    def _arm_rx(self):
        self.log.append(("arm", type(self.radio).__name__))


def _hw_daemon(config=None):
    log = []
    radio = FakeHwRadio(log)
    daemon = SimpleNamespace(
        config=dict(SX1262_CONFIG if config is None else config),
        radio=radio,
        radio_status="ok",
        radio_error=None,
        dispatcher=FakeDispatcher(radio, log),
        protocol_request_helper=SimpleNamespace(radio=radio),
    )
    return daemon, radio, log


@pytest.mark.asyncio
async def test_suspend_stops_rx_swaps_radio_and_frees_hardware():
    daemon, _radio, log = _hw_daemon()

    await radio_handover.suspend_radio(daemon, holder="gdfu.updater", reopen_delay=0)

    assert log == ["disarm", "sleep", "cleanup"]
    assert isinstance(daemon.radio, LeasedRadio)
    assert daemon.dispatcher.radio is daemon.radio
    assert daemon.protocol_request_helper.radio is daemon.radio
    assert daemon.radio_status == "leased"
    assert not daemon.dispatcher._tx_lock.locked()
    with pytest.raises(RuntimeError, match="gdfu.updater"):
        await daemon.radio.send(b"\x00")


@pytest.mark.asyncio
async def test_suspend_waits_for_inflight_tx_then_gives_up():
    daemon, radio, log = _hw_daemon()
    await daemon.dispatcher._tx_lock.acquire()  # a transmission that never ends

    with pytest.raises(RadioHandoverError):
        await radio_handover.suspend_radio(daemon, drain_timeout=0.05, reopen_delay=0)

    assert daemon.radio is radio  # untouched
    assert daemon.radio_status == "ok"
    assert log == ["disarm", ("arm", "FakeHwRadio")]  # RX back on
    daemon.dispatcher._tx_lock.release()


@pytest.mark.asyncio
async def test_suspend_drains_tx_that_finishes():
    daemon, _radio, _log = _hw_daemon()
    lock = daemon.dispatcher._tx_lock
    await lock.acquire()

    async def finish_tx():
        await asyncio.sleep(0.02)
        lock.release()

    asyncio.get_running_loop().create_task(finish_tx())
    await radio_handover.suspend_radio(daemon, drain_timeout=2, reopen_delay=0)
    assert isinstance(daemon.radio, LeasedRadio)


@pytest.mark.asyncio
async def test_resume_rebuilds_radio_with_factory(monkeypatch):
    daemon, old_radio, log = _hw_daemon(
        dict(SX1262_CONFIG, radio=dict(SX1262_CONFIG["radio"], cad={"peak_threshold": 25}))
    )
    await radio_handover.suspend_radio(daemon, reopen_delay=0)
    built = []

    def fake_factory(config):
        built.append(config)
        return FakeHwRadio(log)

    monkeypatch.setattr(radio_handover, "get_radio_for_board", fake_factory)

    status = await radio_handover.resume_radio(daemon)

    assert status == "ok"
    assert built == [daemon.config]
    assert isinstance(daemon.radio, FakeHwRadio) and daemon.radio is not old_radio
    assert daemon.dispatcher.radio is daemon.radio
    assert daemon.protocol_request_helper.radio is daemon.radio
    assert log[-1] == ("arm", "FakeHwRadio")
    assert daemon.radio.cad == (25, 11)
    assert daemon.radio.symbols == 2
    assert daemon.radio_status == "ok" and daemon.radio_error is None


@pytest.mark.asyncio
async def test_resume_failure_leaves_repeater_degraded(monkeypatch):
    daemon, _, _ = _hw_daemon()
    await radio_handover.suspend_radio(daemon, reopen_delay=0)

    def broken(config):
        raise RuntimeError("Failed to initialize SX1262 radio: busy pin stuck")

    monkeypatch.setattr(radio_handover, "get_radio_for_board", broken)

    status = await radio_handover.resume_radio(daemon)

    assert status == "degraded"
    assert type(daemon.radio) is NullRadio
    assert daemon.dispatcher.radio is daemon.radio
    assert "busy pin stuck" in daemon.radio_error


@pytest.mark.asyncio
async def test_resume_does_not_rearm_a_stopped_dispatcher(monkeypatch):
    daemon, _, log = _hw_daemon()
    await radio_handover.suspend_radio(daemon, reopen_delay=0)
    daemon.dispatcher._run_forever_active = False
    monkeypatch.setattr(radio_handover, "get_radio_for_board", lambda c: FakeHwRadio(log))
    await radio_handover.resume_radio(daemon)
    assert not any(isinstance(e, tuple) and e[0] == "arm" for e in log)


# --------------------------------------------------------------------------- #
# HTTP layer
# --------------------------------------------------------------------------- #


@pytest.fixture
def cherrypy_ctx(monkeypatch):
    request = SimpleNamespace(method="GET", params={}, json={})
    response = SimpleNamespace(headers={}, status=200)
    monkeypatch.setattr(cherrypy, "request", request, raising=False)
    monkeypatch.setattr(cherrypy, "response", response, raising=False)
    return request, response


def _api(loop, daemon=None, clock=None):
    api = APIEndpoints.__new__(APIEndpoints)
    api.config = {}
    api.daemon_instance = daemon or FakeDaemon()
    api.event_loop = loop
    api.cad_calibration = SimpleNamespace(running=False)
    api.radio_lease_engine = RadioLeaseEngine(
        api.daemon_instance,
        loop,
        busy_checks=[api._radio_busy_reason],
        clock=clock or Clock(),
        watchdog_interval=3600,
    )
    return api


def test_get_radio_lease_reports_support(loop, cherrypy_ctx):
    api = _api(loop)
    result = api.radio_lease()
    assert result["success"] is True
    assert result["data"]["supported"] is True
    assert result["data"]["state"] == "idle"


def test_plugin_client_request_shape_round_trip(loop, cherrypy_ctx):
    """The exact bodies the GDFU Updater plugin sends (takeover.py)."""
    request, response = cherrypy_ctx
    api = _api(loop)

    request.method = "POST"
    request.json = {"holder": "gdfu.updater", "ttl_s": 120, "confirm_mesh_suspend": True}
    acquired = api.radio_lease("acquire")
    assert response.status == 200
    assert acquired["success"] is True
    lease = acquired["data"]
    assert isinstance(lease["lease_id"], str)
    assert lease["hardware"]["radio_type"] == "sx1262"
    assert isinstance(lease["hardware"]["sx1262"], dict)

    request.method = "GET"
    request.json = {}
    status = api.radio_lease()["data"]
    assert status["state"] == "leased" and status["holder"] == "gdfu.updater"

    request.method = "POST"
    request.json = {"lease_id": lease["lease_id"], "ttl_s": 120}
    assert api.radio_lease("renew")["success"] is True

    request.json = {"lease_id": lease["lease_id"]}
    released = api.radio_lease("release")
    assert released["success"] is True
    assert released["data"]["released"] is True
    assert api.daemon_instance.radio_status == "ok"
    api.radio_lease_engine.shutdown()


def test_acquire_without_confirmation_is_400(loop, cherrypy_ctx):
    request, response = cherrypy_ctx
    api = _api(loop)
    request.method = "POST"
    request.json = {"holder": "gdfu.updater", "ttl_s": 120}
    result = api.radio_lease("acquire")
    assert response.status == 400
    assert result["success"] is False
    assert result["error_code"] == "confirmation_required"


def test_acquire_refused_while_cad_calibration_runs(loop, cherrypy_ctx):
    request, response = cherrypy_ctx
    api = _api(loop)
    api.cad_calibration.running = True
    request.method = "POST"
    request.json = {"holder": "gdfu.updater", "confirm_mesh_suspend": True}
    result = api.radio_lease("acquire")
    assert response.status == 409
    assert result["error_code"] == "radio_busy"
    assert "CAD calibration" in result["error"]


def test_acquire_refused_while_spectrum_sweep_runs(loop, cherrypy_ctx):
    request, response = cherrypy_ctx
    api = _api(loop)
    api.spectrum_sweep = SimpleNamespace(running=True)
    request.method = "POST"
    request.json = {"holder": "gdfu.updater", "confirm_mesh_suspend": True}
    result = api.radio_lease("acquire")
    assert response.status == 409
    assert "spectrum sweep" in result["error"]
    assert api.daemon_instance.calls == []


def test_http_renew_unknown_lease_is_404(loop, cherrypy_ctx):
    request, response = cherrypy_ctx
    api = _api(loop)
    request.method = "POST"
    request.json = {"lease_id": "gone"}
    result = api.radio_lease("renew")
    assert response.status == 404
    assert result["error_code"] == "lease_not_found"


def test_release_unknown_lease_succeeds(loop, cherrypy_ctx):
    request, response = cherrypy_ctx
    api = _api(loop)
    request.method = "POST"
    request.json = {"lease_id": "gone"}
    result = api.radio_lease("release")
    assert response.status == 200
    assert result["success"] is True
    assert result["data"]["released"] is False


def test_unknown_action_is_404(loop, cherrypy_ctx):
    request, _ = cherrypy_ctx
    api = _api(loop)
    request.method = "POST"
    with pytest.raises(cherrypy.HTTPError) as err:
        api.radio_lease("steal")
    assert err.value.status == 404
    with pytest.raises(cherrypy.HTTPError) as err:
        api.radio_lease("acquire", "extra")
    assert err.value.status == 404


def test_wrong_methods_are_405(loop, cherrypy_ctx):
    request, _ = cherrypy_ctx
    api = _api(loop)
    request.method = "POST"
    with pytest.raises(cherrypy.HTTPError) as err:
        api.radio_lease()
    assert err.value.status == 405
    request.method = "GET"
    with pytest.raises(cherrypy.HTTPError) as err:
        api.radio_lease("acquire")
    assert err.value.status == 405


def test_cad_calibration_refused_while_radio_is_lent(loop, cherrypy_ctx):
    request, response = cherrypy_ctx
    api = _api(loop)
    _acquire(api.radio_lease_engine)
    request.method = "POST"
    request.json = {}
    result = api.cad_calibration_start()
    assert response.status == 409
    assert result["error_code"] == "radio_leased"
    assert "gdfu.updater" in result["error"]
    api.radio_lease_engine.shutdown()


class FakePluginClient:
    def __init__(self, fail=False):
        self.fail = fail

    def available(self):
        return True

    def _op(self, plugin_id, *a, **k):
        if self.fail:
            from repeater.plugins.ipc import PluginIPCError

            raise PluginIPCError("no such plugin", 404)
        return {"id": plugin_id, "running": False}

    stop = restart = disable = _op

    def uninstall(self, plugin_id, delete_data=False):
        return self._op(plugin_id)

    def set_config(self, plugin_id, config, restart=False):
        return self._op(plugin_id)


def _plugins(client):
    plugins = PluginAPIEndpoints({})
    plugins._client_or_raise = lambda: client
    stopped = []
    plugins.on_plugin_stopped = stopped.append
    return plugins, stopped


@pytest.mark.parametrize("route", ["stop", "restart", "disable", "uninstall"])
def test_plugin_stop_routes_call_the_stop_hook(cherrypy_ctx, route):
    request, _ = cherrypy_ctx
    request.method = "POST"
    request.json = {"id": "gdfu.updater"}
    plugins, stopped = _plugins(FakePluginClient())
    result = getattr(plugins, route)()
    assert result["success"] is True
    assert stopped == ["gdfu.updater"]


def test_plugin_settings_hook_only_on_restart(cherrypy_ctx):
    request, _ = cherrypy_ctx
    request.method = "POST"
    plugins, stopped = _plugins(FakePluginClient())
    request.json = {"id": "gdfu.updater", "config": {}, "restart": False}
    plugins.settings()
    assert stopped == []
    request.json = {"id": "gdfu.updater", "config": {}, "restart": True}
    plugins.settings()
    assert stopped == ["gdfu.updater"]


def test_failed_plugin_stop_keeps_the_lease(cherrypy_ctx):
    request, _ = cherrypy_ctx
    request.method = "POST"
    request.json = {"id": "gdfu.updater"}
    plugins, stopped = _plugins(FakePluginClient(fail=True))
    result = plugins.stop()
    assert result["success"] is False
    assert stopped == []


def test_stopping_holder_plugin_releases_lease(loop, cherrypy_ctx):
    request, _ = cherrypy_ctx
    api = _api(loop)
    plugins, _ = _plugins(FakePluginClient())
    plugins.on_plugin_stopped = api.radio_lease_engine.release_holder
    _acquire(api.radio_lease_engine)

    request.method = "POST"
    request.json = {"id": "gdfu.updater"}
    plugins.stop()

    assert api.radio_lease_engine.state == STATE_IDLE
    assert api.daemon_instance.calls[-1] == ("resume",)
    api.radio_lease_engine.shutdown()


def test_api_endpoints_wire_engine_and_plugin_hook(loop):
    daemon = FakeDaemon()
    api = APIEndpoints(
        config={}, event_loop=loop, daemon_instance=daemon, config_path="/nonexistent/config.yaml"
    )
    assert isinstance(api.radio_lease_engine, RadioLeaseEngine)
    assert api.plugins.on_plugin_stopped == api.radio_lease_engine.release_holder
