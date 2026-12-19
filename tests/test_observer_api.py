import asyncio
import json
import secrets
from types import SimpleNamespace as NS
import threading
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from wsgiref.simple_server import make_server
from unittest.mock import AsyncMock, patch

import cherrypy
import pytest
import yaml
from repeater.main import RepeaterDaemon
from openhop_core.protocol import LocalIdentity
from repeater.config_manager import ConfigManager
from repeater.handler_helpers.advert import AdvertHelper
from repeater.identity_manager import IdentityManager
from repeater.web.api_endpoints import APIEndpoints
from repeater.web.auth.cherrypy_tool import register_require_auth_tool
from repeater.web.auth.jwt_handler import JWTHandler


def test_general_mqtt_read_does_not_leak_owner_polling_targets():
    from repeater.web.api_endpoints import _redact_mqtt_broker_passwords

    section = {
        "neighbors": {"enabled": True},
        "polling": {"targets": ["ab" * 32], "url": "https://example.org"},
    }
    assert _redact_mqtt_broker_passwords(section) == {"neighbors": {"enabled": True}}
    assert section["polling"]["targets"]


@pytest.mark.parametrize("name", ["mqtt", "mqtt_brokers"])
def test_backup_cannot_enable_polling_without_owner_session(tmp_path, monkeypatch, name):
    file = tmp_path / "config.yaml"
    config = {"setup_completed": True, "mqtt_brokers": {"neighbors": {"enabled": False}}}
    file.write_text(yaml.safe_dump(config))
    before = file.read_bytes()
    endpoint = APIEndpoints(config=config, config_path=str(file))
    monkeypatch.setattr(
        cherrypy,
        "request",
        NS(
            method="POST",
            user={"auth_type": "api_token"},
            params={},
            headers={},
            json={"config": {name: {"polling": {"enabled": True, "broker": "example"}}}},
        ),
    )
    monkeypatch.setattr(cherrypy, "response", NS(status=200, headers={}))
    result = endpoint.config_import()
    assert cherrypy.response.status == 403 and not result["success"]
    assert file.read_bytes() == before and "polling" not in config["mqtt_brokers"]


@pytest.mark.asyncio
async def test_owner_http_roundtrip_with_daemon(tmp_path, monkeypatch):
    conf = {"storage": {"storage_dir": str(tmp_path)}, "http": {"enabled": False}}
    f = tmp_path / "config.yaml"
    f.write_text(yaml.safe_dump(conf))
    daemon = RepeaterDaemon(conf, radio=NS())
    daemon.config_path = str(f)
    daemon.config_manager = ConfigManager(str(f), conf, daemon)
    daemon.initialize = AsyncMock()
    daemon.local_identity = LocalIdentity()
    daemon.identity_manager = IdentityManager(conf)
    daemon.advert_helper = AdvertHelper(daemon.local_identity, None, conf)
    daemon._arm_exit_watchdog = lambda: None
    daemon._detect_container = lambda: False
    monkeypatch.setattr(asyncio.get_running_loop(), "add_signal_handler", lambda *_: None)
    ready = asyncio.Event()
    done = asyncio.Event()

    async def lifetime():
        ready.set()
        await done.wait()

    daemon.dispatcher = NS(run_forever=lifetime, stop=AsyncMock())
    task = asyncio.create_task(daemon.run())
    await asyncio.wait_for(ready.wait(), 3)
    try:
        assert daemon.observer_polling.snapshot()["state"] == "disabled"
        register_require_auth_tool()
        auth = JWTHandler(secrets.token_hex(32))
        monkeypatch.setitem(cherrypy.config, "jwt_handler", auth)
        monkeypatch.setitem(
            cherrypy.config,
            "token_manager",
            NS(verify_token=lambda token: {"id": "test", "name": "test"}),
        )
        endpoint = APIEndpoints(
            config=conf,
            daemon_instance=daemon,
            config_path=str(f),
            event_loop=asyncio.get_running_loop(),
        )
        app = cherrypy.Application(
            NS(api=endpoint), script_name="", config={"/api": {"tools.require_auth.on": True}}
        )
        with make_server("127.0.0.1", 0, app) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                await asyncio.to_thread(
                    exercise, server.server_port, auth.create_jwt("test", "local")
                )
            finally:
                await asyncio.to_thread(server.shutdown)
                thread.join(2)
        mqtt = yaml.safe_load(f.read_text())["mqtt_brokers"]
        assert mqtt["polling"]["interval_minutes"] == 120
        assert mqtt["polling"]["enabled"] and mqtt["polling"]["broker"] == "Test"
        assert (
            mqtt["neighbors"]["interval_hours"] == 48 and mqtt["brokers"][0]["neighbors"] is False
        )
        assert daemon.observer_polling.task is None
    finally:
        done.set()
        await asyncio.wait_for(task, 6)
    assert daemon.observer_polling.closed


def exercise(port, token):
    def call(suffix="", headers=None, body=None):
        route = "observer_polling" + suffix
        if suffix == "_update":
            route = "update_mqtt_config"
            body = {"polling": body}
        elif suffix == "_combined":
            route = "update_mqtt_config"
        req = Request(
            f"http://127.0.0.1:{port}/api/" + route,
            headers={"Content-Type": "application/json", **(headers or {})},
            data=json.dumps(body).encode() if body is not None else None,
        )
        try:
            with urlopen(req, timeout=6) as r:
                return r.status, json.load(r)
        except HTTPError as e:
            return e.code, None

    owner = {"Authorization": "Bearer " + token}
    assert call()[0] == 401
    assert call(headers={"X-API-Key": "local-test"})[0] == 403
    code, res = call(headers=owner)
    assert code == 200 and res["success"]
    data = res["data"]
    body = {"revision": data["revision"], "settings": {**data["settings"], "interval_minutes": 120}}
    assert call("_update", {"X-API-Key": "local-test"}, body)[0] == 403
    assert call("_update", owner, {**body, "settings": {"enabled": "yes"}})[0] == 400
    code, saved = call("_update", owner, body)
    assert code == 200 and saved["data"]["persisted"] and not saved["data"]["restart_required"]
    saved = {"data": saved["data"]["polling"]}
    assert saved["data"]["settings"] == body["settings"]
    assert call("_update", owner, body)[0] == 409
    assert call("_reset", owner, {"revision": saved["data"]["revision"], "key": "bad"})[0] == 400
    assert call(headers=owner)[1]["data"] == saved["data"]

    # A committed but temporarily unreadable edit must not turn into a 400 or
    # silently restart via status reads. The latest revision is recoverable.
    from repeater import radio_pending

    original = radio_pending.read_pending_saved_config
    calls = 0

    def read_once(path):
        nonlocal calls
        calls += 1
        if calls > 1:
            raise ValueError("transient read error")
        return original(path)

    candidate = dict(saved["data"]["settings"], limit=3)
    with patch.object(radio_pending, "read_pending_saved_config", read_once):
        assert (
            call("_update", owner, {"revision": saved["data"]["revision"], "settings": candidate})[
                0
            ]
            == 503
        )
        assert call(headers=owner)[0] == 503
    code, recovered = call(headers=owner)
    assert code == 200 and recovered["data"]["settings"] == candidate
    assert recovered["data"]["state"] == "disabled"
    mqtt = {
        "neighbors": {"enabled": True, "interval_hours": 48},
        "brokers": [
            {
                "name": "Test",
                "enabled": True,
                "host": "test.example",
                "port": 443,
                "format": "letsmesh",
                "neighbors": False,
            }
        ],
        "polling": {
            "settings": dict(candidate, enabled=True, broker="Test"),
            "revision": recovered["data"]["revision"],
        },
    }
    assert call("_combined", {"X-API-Key": "local-test"}, mqtt)[0] == 403
    # While polling is off, a broker-only save can be made by a legacy
    # client. It must not grant access to the owner's polling snapshot.
    code, first = call("_combined", {"X-API-Key": "local-test"}, {"brokers": mqtt["brokers"]})
    assert code == 200 and first["data"]["restart_required"]
    assert "polling" not in first["data"]
    # Defer the restart. Auto and a newly saved, not-yet-loaded broker
    # must both wait, even when the second save has no connection fields.
    before = call(headers=owner)[1]["data"]
    code, second = call(
        "_update",
        owner,
        {
            "revision": before["revision"],
            "settings": {**candidate, "enabled": True, "url": "https://example.org"},
        },
    )
    assert code == 200 and second["data"]["restart_required"]
    assert second["data"]["polling"]["state"] == "restart_required"
    pending = second["data"]["polling"]
    named = {**pending["settings"], "broker": "Test"}
    assert (
        call(
            "_update",
            owner,
            {"revision": pending["revision"], "settings": {**named, "broker": "unknown"}},
        )[0]
        == 400
    )
    code, third = call("_update", owner, {"revision": pending["revision"], "settings": named})
    assert code == 200 and third["data"]["restart_required"]
    assert third["data"]["polling"]["state"] == "restart_required"
    mqtt["polling"]["revision"] = third["data"]["polling"]["revision"]
    code, result = call("_combined", owner, mqtt)
    assert code == 200 and result["data"]["restart_required"]
    assert result["data"]["polling"]["state"] == "restart_required"
    assert result["data"]["polling"]["settings"] == mqtt["polling"]["settings"]
    assert call("_combined", owner, {**mqtt, "neighbors": {"interval_hours": 36}})[0] == 409
    # Legacy callers may keep using neighbor controls, but must not replace
    # the selected uplink and route polling data to another host.
    swapped = {"brokers": [{**mqtt["brokers"][0], "host": "other.example"}]}
    assert call("_combined", {"X-API-Key": "local-test"}, swapped)[0] == 403
    code, legacy = call("_combined", owner, {"neighbors": {"interval_hours": 48}})
    assert code == 200 and legacy["success"]
    assert call(headers=owner)[1]["data"]["settings"] == mqtt["polling"]["settings"]
