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
        "services": {"plugin_manager": {"enabled": False}},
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
async def test_explicit_plugin_service_opt_out_before_any_side_effect():
    class StopBeforeDevices(BaseException):
        pass

    daemon = RepeaterDaemon(config(), radio=object())
    with (
        patch("repeater.service_utils.ensure_plugin_manager_service") as ensure,
        patch("repeater.main.socket.gethostname", side_effect=StopBeforeDevices),
    ):
        with pytest.raises(StopBeforeDevices):
            await daemon.initialize()
    ensure.assert_not_called()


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
