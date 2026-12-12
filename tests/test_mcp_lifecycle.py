"""Native integration regressions; no radio, host service or real credentials."""

import asyncio
import signal
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from repeater.main import RepeaterDaemon


def config():
    return {
        "repeater": {"node_name": "synthetic-lifecycle"},
        "logging": {"level": "CRITICAL"},
        "http": {"enabled": False},
    }


@pytest.mark.asyncio
async def test_disabled_web_never_constructs_auth_or_generates_keys():
    daemon = RepeaterDaemon(config(), radio=object())
    daemon.dispatcher = SimpleNamespace(run_forever=AsyncMock(), stop=AsyncMock())
    with (
        patch.object(daemon, "initialize", new=AsyncMock()),
        patch.object(daemon, "_arm_exit_watchdog"),
        patch("repeater.main.HTTPStatsServer") as web,
    ):
        await daemon.run()
    web.assert_not_called()
    assert "jwt_secret" not in daemon.config.get("http", {})


@pytest.mark.asyncio
async def test_initialization_never_bootstraps_host_services():
    class StopBeforeDevices(BaseException):
        pass

    daemon = RepeaterDaemon(config(), radio=object())
    with (
        patch("repeater.service_utils.subprocess.run") as host_command,
        patch("repeater.main.socket.gethostname", side_effect=StopBeforeDevices),
    ):
        with pytest.raises(StopBeforeDevices):
            await daemon.initialize()
    host_command.assert_not_called()


def test_safe_mcp_health_does_not_echo_inactive_invalid_config():
    cfg = config()
    cfg["mcp"] = {"enabled": False, "public_url": "https://secret.invalid/private"}
    stats = RepeaterDaemon(cfg, radio=object()).get_stats()
    assert stats.get("mcp") == {
        "enabled": False,
        "state": "disabled",
        "reason": "disabled",
        "effective_endpoint": None,
        "capability_groups": [],
    }
    assert "secret.invalid" not in repr(stats["mcp"])


@pytest.mark.asyncio
@pytest.mark.parametrize("phase", ["initialize", "mcp"])
async def test_stop_during_startup_never_starts_dispatcher_after_stop(phase):
    daemon = RepeaterDaemon(config(), radio=object())
    daemon.dispatcher = SimpleNamespace(run_forever=AsyncMock(), stop=AsyncMock())
    loop = asyncio.get_running_loop()

    async def request_stop():
        daemon._signal_shutdown(signal.SIGTERM, loop)
        await asyncio.sleep(0)  # Complete the cooperative dispatcher stop first.

    daemon.mcp_service = SimpleNamespace(
        start=AsyncMock(side_effect=request_stop if phase == "mcp" else None),
        stop=AsyncMock(),
        stop_admission=MagicMock(),
        health=lambda: {"state": "disabled", "reason": "disabled"},
    )
    with (
        patch.object(
            daemon,
            "initialize",
            new=AsyncMock(side_effect=request_stop if phase == "initialize" else None),
        ),
        patch.object(daemon, "_arm_exit_watchdog"),
        patch.object(loop, "add_signal_handler"),
    ):
        await daemon.run()
    assert daemon._stop_requested
    daemon.dispatcher.run_forever.assert_not_awaited()
    daemon.mcp_service.stop.assert_awaited_once()
    if phase == "initialize":
        daemon.mcp_service.start.assert_not_awaited()


def test_authenticated_stats_report_effective_mcp_endpoint_not_unapplied_desired_url():
    from repeater.mcp.config import parse_settings

    cfg = config()
    cfg["mcp"] = {"enabled": True, "public_url": "https://effective.example/mcp"}
    daemon = RepeaterDaemon(cfg, radio=object())
    settings = parse_settings(cfg)
    state = {"state": "running", "reason": "ready"}
    daemon.mcp_service.service = SimpleNamespace(health=lambda: dict(state), settings=settings)
    cfg["mcp"]["public_url"] = "https://unapplied.example/mcp"
    health = daemon.get_stats()["mcp"]
    assert health["enabled"] is True
    assert health["effective_endpoint"] == "https://effective.example/mcp"
    assert health["capability_groups"] == ["monitoring"]
    cfg["mcp"]["permissions"] = {"monitoring": False}
    assert daemon.get_stats()["mcp"]["capability_groups"] == []
    state.update(state="failed", reason="bind_failed")
    assert daemon.get_stats()["mcp"]["effective_endpoint"] is None


@pytest.mark.asyncio
async def test_disabled_web_can_be_started_lazily_via_start_http_server():
    from repeater.service_utils import start_http_server

    cfg = config()
    cfg["http"] = {"enabled": False, "host": "127.0.0.1", "port": 8123}
    daemon = RepeaterDaemon(cfg, radio=object())
    daemon.config_path = "/tmp/synthetic-config.yaml"
    daemon.local_identity = SimpleNamespace(get_public_key=lambda: bytes.fromhex("ab" * 32))
    daemon.dispatcher = SimpleNamespace(run_forever=AsyncMock(), stop=AsyncMock())
    created = []

    def fake_http_server(**kwargs):
        server = SimpleNamespace(
            host=kwargs["host"],
            port=kwargs["port"],
            kwargs=kwargs,
            start=MagicMock(),
            stop=MagicMock(),
        )
        created.append(server)
        return server

    with (
        patch.object(daemon, "initialize", new=AsyncMock()),
        patch.object(daemon, "_arm_exit_watchdog"),
        patch("repeater.main.HTTPStatsServer", side_effect=fake_http_server) as web,
        patch("repeater.service_utils._is_cherrypy_engine_running", return_value=False),
    ):
        await daemon.run()
        web.assert_not_called()
        assert daemon.http_server is None
        assert "jwt_secret" not in daemon.config.get("http", {})

        ok, message = start_http_server(daemon)
        assert ok is True
        assert message == "HTTP server started"
        assert len(created) == 1
        assert daemon.http_server is created[0]
        created[0].start.assert_called_once_with()
        assert created[0].kwargs["host"] == "127.0.0.1"
        assert created[0].kwargs["port"] == 8123
        assert created[0].kwargs["node_name"] == "synthetic-lifecycle"
        assert created[0].kwargs["pub_key"] == "abababab...abababab"
        assert created[0].kwargs["daemon_instance"] is daemon
        assert created[0].kwargs["config_path"] == "/tmp/synthetic-config.yaml"
        assert created[0].kwargs["event_loop"] is daemon._event_loop
        assert daemon.ensure_http_server() is created[0]
        assert len(created) == 1


@pytest.mark.asyncio
async def test_disabled_web_can_be_enabled_live_via_config_manager():
    from repeater.config_manager import ConfigManager

    cfg = config()
    cfg["http"] = {"enabled": False, "host": "0.0.0.0", "port": 8000}
    daemon = RepeaterDaemon(cfg, radio=object())
    daemon.dispatcher = SimpleNamespace(run_forever=AsyncMock(), stop=AsyncMock())
    manager = ConfigManager("/tmp/synthetic-config.yaml", cfg, daemon)
    created = []

    def fake_http_server(**kwargs):
        server = SimpleNamespace(
            host=kwargs["host"],
            port=kwargs["port"],
            start=MagicMock(),
            stop=MagicMock(),
        )
        created.append(server)
        return server

    with (
        patch.object(daemon, "initialize", new=AsyncMock()),
        patch.object(daemon, "_arm_exit_watchdog"),
        patch("repeater.main.HTTPStatsServer", side_effect=fake_http_server) as web,
        patch("repeater.service_utils._is_cherrypy_engine_running", return_value=False),
    ):
        await daemon.run()
        web.assert_not_called()

        # Keeping HTTP disabled must not trigger lazy construction or JWT init.
        cfg["http"]["port"] = 8081
        assert manager.live_update_daemon(["http"]) is True
        web.assert_not_called()
        assert daemon.http_server is None

        # Enabling HTTP live lazily constructs, aligns host/port, and starts it.
        cfg["http"].update({"enabled": True, "host": "127.0.0.1", "port": 8082})
        assert manager.live_update_daemon(["http"]) is True
        assert len(created) == 1
        assert daemon.http_server is created[0]
        assert created[0].host == "127.0.0.1"
        assert created[0].port == 8082
        created[0].start.assert_called_once_with()


@pytest.mark.asyncio
@pytest.mark.parametrize("raise_in_start", [False, True])
async def test_failed_optional_mcp_startup_cleanup_timeout_does_not_abort_daemon(raise_in_start):
    from repeater.mcp.workers import WorkerError

    cfg = config()
    cfg["mcp"] = {"enabled": True, "host": "127.0.0.1", "port": 48124}
    daemon = RepeaterDaemon(cfg, radio=object())
    daemon.dispatcher = SimpleNamespace(run_forever=AsyncMock(), stop=AsyncMock())
    stop_calls = []

    class StuckMCPService:
        def __init__(self, d, settings):
            self.daemon = d
            self.settings = settings
            self._health = {"state": "starting", "reason": "starting"}

        def health(self):
            return dict(self._health)

        async def start(self):
            if raise_in_start:
                raise RuntimeError("unexpected startup error")
            self._health = {"state": "failed", "reason": "bind_failed"}

        def stop_admission(self):
            pass

        async def stop(self):
            stop_calls.append(True)
            raise WorkerError("shutdown_timeout")

    with (
        patch.object(daemon, "initialize", new=AsyncMock()),
        patch.object(daemon, "_arm_exit_watchdog"),
        patch("repeater.mcp.service.MCPService", StuckMCPService),
    ):
        await daemon.run()

    assert stop_calls
    daemon.dispatcher.run_forever.assert_awaited_once()
    expected_reason = "startup_failed" if raise_in_start else "bind_failed"
    assert daemon.mcp_service.health() == {"state": "failed", "reason": expected_reason}
