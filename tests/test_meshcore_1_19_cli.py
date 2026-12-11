"""MeshCore 1.19 CLI: advert.loc, password uniqueness, ro.password, af, dutycycle."""

import logging
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call, patch

import cherrypy
import pytest
from openhop_core import LocalIdentity

from repeater.authentication import CREDENTIAL_EPOCH_KEY
from repeater.config_manager import ConfigManager
from repeater.data_acquisition.gps_service import GPSService
from repeater.handler_helpers.login import LoginHelper
from repeater.handler_helpers.mesh_cli import MeshCLI
from repeater.handler_helpers.room_server import RoomServer
from repeater.handler_helpers.text import TextHelper
from repeater.identity_manager import IdentityManager
from repeater.main import RepeaterDaemon
from repeater.web.api_endpoints import APIEndpoints

from .test_main_py_coverage import _FakeIdentity, _base_config
from .test_login_reply_acl_wire import _build_login_packet


def _cli(security=None):
    cfg = {
        # A stale key from older configs: the commands must neither read nor
        # write it, and must leave it alone.
        "repeater": {"security": dict(security or {}), "airtime_factor": 1.0},
        "mesh": {},
    }
    mgr = SimpleNamespace(save_to_file=MagicMock(return_value=True), live_update_daemon=MagicMock())
    return MeshCLI("/tmp/cfg.yaml", cfg, mgr), cfg


def _run(cli, command):
    return cli.handle_command(b"\x00" * 32, command, True, local=True)


def test_advert_loc_get_and_set():
    cli, cfg = _cli()
    assert _run(cli, "get advert.loc") == "> prefs"  # firmware default
    for policy in ("none", "share", "prefs"):
        assert _run(cli, f"set advert.loc {policy}") == "OK"
        assert _run(cli, "get advert.loc") == f"> {policy}"
    assert _run(cli, "set advert.loc somewhere") == "Error, invalid policy"
    assert cfg["repeater"]["advert_loc_policy"] == "prefs"


@pytest.mark.parametrize(
    "opt_in, has_fix, expected",
    [(True, True, "share"), (False, True, "prefs"), (True, False, "prefs")],
)
def test_repeater_cli_reports_the_effective_advert_location(opt_in, has_fix, expected):
    config = _base_config()
    config["gps"] = {"advertise_gps_location": opt_in, "time_sync_enabled": False}
    gps_service = GPSService(config)
    if has_fix:
        assert gps_service.ingest_sentence(
            "$GPGGA,010203,4250.123,N,07106.456,W,1,05,1.4,32.0,M,0.0,M,,"
        )
        assert gps_service.get_gps_fix() is not None

    identity = _FakeIdentity(b"R" * 32)
    helper = TextHelper(
        IdentityManager(config),
        acl_dict={ord("R"): MagicMock()},
        config_path="/tmp/cfg.yaml",
        config=config,
        config_manager=SimpleNamespace(),
        gps_service=gps_service,
    )
    helper.register_identity("repeater", identity, identity_type="repeater")
    assert _run(helper.cli, "get advert.loc") == f"> {expected}"

    for policy in ("none", "share", "prefs"):
        config["repeater"]["advert_loc_policy"] = policy
        assert _run(helper.cli, "get advert.loc") == f"> {policy}"


def test_advert_loc_room_and_repeater_settings_are_independent():
    repeater_cli, cfg = _cli()
    room = {"name": "alpha"}
    other_room = {"name": "beta", "settings": {"advert_loc_policy": "share"}}
    cfg["identities"] = {"room_servers": [room, other_room]}
    mgr = repeater_cli.config_manager
    room_cli = MeshCLI(
        "/tmp/cfg.yaml", cfg, mgr, identity_type="room_server", room_config_lookup=lambda: room
    )

    assert _run(repeater_cli, "set advert.loc prefs") == "OK"
    mgr.live_update_daemon.reset_mock()
    mgr.save_to_file.reset_mock()
    assert _run(room_cli, "get advert.loc") == "> prefs"
    assert _run(room_cli, "set advert.loc none") == "OK"
    assert _run(room_cli, "get advert.loc") == "> none"
    assert room["settings"]["advert_loc_policy"] == "none"
    assert other_room["settings"]["advert_loc_policy"] == "share"
    assert cfg["repeater"]["advert_loc_policy"] == "prefs"
    mgr.save_to_file.assert_called_once_with()
    mgr.live_update_daemon.assert_not_called()

    assert _run(repeater_cli, "set advert.loc share") == "OK"
    assert _run(repeater_cli, "get advert.loc") == "> share"
    assert _run(room_cli, "get advert.loc") == "> none"
    mgr.live_update_daemon.assert_called_once_with(["repeater"])


@pytest.mark.asyncio
async def test_room_cli_advert_loc_uses_replaced_room_config():
    repeater_cli, config = _cli()
    manager = repeater_cli.config_manager
    original = {
        "name": "alpha",
        "settings": {"advert_loc_policy": "prefs", "latitude": 1.5, "longitude": 2.5},
    }
    config["identities"] = {"room_servers": [original]}
    injector = AsyncMock(return_value=True)
    room = RoomServer(
        room_hash=ord("R"),
        room_name="alpha",
        local_identity=_FakeIdentity(b"R" * 32),
        sqlite_handler=MagicMock(),
        packet_injector=injector,
        acl=MagicMock(),
        config_path="/tmp/cfg.yaml",
        config=config,
        config_manager=manager,
    )

    replacement = {
        "name": "alpha",
        "settings": {**original["settings"], "advert_loc_policy": "share"},
    }
    config["identities"]["room_servers"][0] = replacement
    assert _run(room.cli, "get advert.loc") == "> share"
    assert _run(room.cli, "set advert.loc none") == "OK"
    assert replacement["settings"]["advert_loc_policy"] == "none"
    assert original["settings"]["advert_loc_policy"] == "prefs"
    manager.save_to_file.assert_called_once_with()

    packet = object()
    with patch("openhop_core.protocol.PacketBuilder.create_advert", return_value=packet) as create:
        with patch("asyncio.run_coroutine_threadsafe") as submit:
            assert _run(room.cli, "advert") == "OK - Advert sent"
        with patch("asyncio.sleep", new_callable=AsyncMock):
            await submit.call_args.args[0]

    create.assert_called_once()
    assert (create.call_args.kwargs["lat"], create.call_args.kwargs["lon"]) == (0.0, 0.0)
    injector.assert_awaited_once_with(packet, wait_for_ack=False)

    config["identities"]["room_servers"].clear()
    manager.save_to_file.reset_mock()
    assert _run(room.cli, "set advert.loc share") == "Error: Failed to save config"
    manager.save_to_file.assert_not_called()


def test_admin_password_must_differ_from_guest_and_ro():
    cli, cfg = _cli({"guest_password": "guestpw", "ro_password": "readonly"})
    error = "Error, must differ from guest and ro passwords"
    assert _run(cli, "password guestpw") == error
    assert _run(cli, "password readonly") == error
    assert _run(cli, "password fresh") == "password now: fresh"


@pytest.mark.parametrize("prefix", ["A" * 15, "é" * 8])
def test_passwords_compare_the_first_15_bytes(prefix):
    cli, _ = _cli({"admin_password": prefix + "x"})
    assert _run(cli, "set guest.password " + prefix + "y") == (
        "Error, must differ from admin and ro passwords"
    )


def test_guest_password_must_differ_from_admin_and_ro():
    cli, cfg = _cli({"admin_password": "adminpw", "ro_password": "readonly"})
    error = "Error, must differ from admin and ro passwords"
    assert _run(cli, "set guest.password adminpw") == error
    assert _run(cli, "set guest.password readonly") == error
    assert _run(cli, "set guest.password guestpw") == "OK"


def test_ro_password_set_get_and_clear():
    cli, cfg = _cli({"admin_password": "adminpw", "guest_password": "guestpw"})
    error = "Error, must differ from admin and guest passwords"
    assert _run(cli, "set ro.password adminpw") == error
    assert _run(cli, "set ro.password guestpw") == error
    assert _run(cli, "set ro.password readonly") == "OK"
    assert _run(cli, "get ro.password") == "> readonly"
    assert _run(cli, "set ro.password") == "OK"  # no value clears it
    assert _run(cli, "get ro.password") == "> "
    cli.config_manager.live_update_daemon.assert_called_with(["repeater"])


def test_room_ro_password_is_the_rooms_own():
    """[fails pre-fix] A room admin's ro.password must not read or change the
    repeater's read-only password: firmware keeps it in the room's prefs."""
    repeater_cli, cfg = _cli({"admin_password": "adminpw", "ro_password": "repeaterro"})
    room = {"name": "alpha", "settings": {"admin_password": "roomadmin"}}
    cfg["identities"] = {"room_servers": [room]}
    room_cli = MeshCLI(
        "/tmp/cfg.yaml",
        cfg,
        repeater_cli.config_manager,
        identity_type="room_server",
        room_config_lookup=lambda: room,
    )

    assert _run(room_cli, "get ro.password") == "> "
    assert _run(room_cli, "set ro.password roomadmin") == (
        "Error, must differ from admin and guest passwords"
    )
    assert _run(room_cli, "set ro.password roomro") == "OK"
    assert _run(room_cli, "get ro.password") == "> roomro"
    assert room["settings"]["ro_password"] == "roomro"
    assert cfg["repeater"]["security"]["ro_password"] == "repeaterro"
    assert _run(room_cli, "set ro.password") == "OK"
    assert cfg["repeater"]["security"]["ro_password"] == "repeaterro"


def test_ro_password_keeps_the_15_bytes_a_companion_sends():
    """[fails pre-fix] Firmware stores ro_password in char[16]."""
    cli, cfg = _cli()
    assert _run(cli, "set ro.password 0123456789abcdefXYZ") == "OK"
    assert _run(cli, "get ro.password") == "> 0123456789abcde"
    assert cfg["repeater"]["security"]["ro_password"] == "0123456789abcde"


@pytest.mark.parametrize(
    "command, key, previous",
    [
        ("set ro.password newro", "ro_password", "oldro"),
        ("set ro.password", "ro_password", "oldro"),
        ("set guest.password newguest", "guest_password", "oldguest"),
        ("password newadmin", "admin_password", "oldadmin"),
    ],
)
def test_failed_password_save_leaves_the_running_config_alone(command, key, previous):
    """[fails pre-fix] The config is saved from the live dict: a refused change
    left there would be written by the next unrelated save."""
    cli, cfg = _cli(
        {"admin_password": "oldadmin", "guest_password": "oldguest", "ro_password": "oldro"}
    )
    cli.config_manager.save_to_file.return_value = False

    assert _run(cli, command) == "Error: Failed to save config"
    assert cfg["repeater"]["security"][key] == previous


def test_failed_save_of_a_new_password_removes_it():
    cli, cfg = _cli()
    cli.config_manager.save_to_file.return_value = False

    assert _run(cli, "set ro.password newro") == "Error: Failed to save config"
    assert "ro_password" not in cfg["repeater"]["security"]


@pytest.mark.parametrize("value", ["-1", "99.5", "100", "abc", "nan", "inf", "1e999", ""])
def test_af_out_of_range(value):
    cli, cfg = _cli()
    assert _run(cli, f"set af {value}".rstrip()) in (
        "ERROR: af must be 0-99",
        "Error: Missing value",
    )
    assert cfg["repeater"]["airtime_factor"] == 1.0
    assert "duty_cycle" not in cfg


@pytest.mark.parametrize(
    "value, max_airtime",
    [("0", 60000), ("1", 30000), ("9", 6000), ("99", 600), ("2.5x", 17143), (" .5", 40000)],
)
def test_af_in_range(value, max_airtime):
    cli, cfg = _cli()
    assert _run(cli, f"set af {value}") == "OK"
    assert cfg["duty_cycle"]["max_airtime_per_minute"] == max_airtime
    assert cfg["repeater"]["airtime_factor"] == 1.0
    cli.config_manager.live_update_daemon.assert_called_once_with(["duty_cycle"])


def test_af_round_trips_the_default_budget():
    cli, _ = _cli()
    assert _run(cli, "get af") == "> 15.67"
    assert _run(cli, "set af 15.67") == "OK"
    assert _run(cli, "get af") == "> 15.67"


def test_dutycycle_get_and_set():
    cli, cfg = _cli()
    assert _run(cli, "get dutycycle") == "> 6.0%"
    assert _run(cli, "set dutycycle 10") == "OK - 10.0%"
    assert cfg["duty_cycle"]["max_airtime_per_minute"] == 6000
    cli.config_manager.live_update_daemon.assert_called_once_with(["duty_cycle"])
    assert _run(cli, "get dutycycle") == "> 10.0%"
    assert _run(cli, "set dutycycle 25") == "OK - 25.0%"
    assert cfg["duty_cycle"]["max_airtime_per_minute"] == 15000
    assert _run(cli, "set dutycycle 30") == "OK - 30.0%"
    for bad in ("0", "101", "abc"):
        assert _run(cli, f"set dutycycle {bad}") == "ERROR: dutycycle must be 1-100"


def test_af_getters_use_the_default_budget():
    cli, _ = _cli()
    assert _run(cli, "get af") == "> 15.67"
    assert _run(cli, "get dutycycle") == "> 6.0%"


@pytest.mark.parametrize("duty_cycle", [None, "6000", 0, -1, False, float("nan")])
def test_af_getters_fall_back_on_an_invalid_budget(duty_cycle):
    cli, cfg = _cli()
    cfg["duty_cycle"] = duty_cycle if duty_cycle is None else {"max_airtime_per_minute": duty_cycle}
    assert _run(cli, "get af") == "> 15.67"
    assert _run(cli, "get dutycycle") == "> 6.0%"


def test_af_and_dutycycle_do_not_live_apply_a_failed_save():
    cli, cfg = _cli()
    cli.config_manager.save_to_file.return_value = False
    assert _run(cli, "set af 1") == "Error: Failed to save config"
    assert _run(cli, "set dutycycle 10") == "Error: Failed to save config"
    cli.config_manager.live_update_daemon.assert_not_called()
    assert cfg["repeater"]["airtime_factor"] == 1.0


async def _advert_location(policy, gps_fix):
    daemon = RepeaterDaemon(_base_config(), radio=object())
    daemon.dispatcher = SimpleNamespace(
        send_packet=AsyncMock(), packet_filter=SimpleNamespace(track_packet=MagicMock())
    )
    daemon.local_identity = _FakeIdentity(b"\x21" + b"x" * 31)
    daemon.repeater_handler = SimpleNamespace(mark_seen=MagicMock())
    daemon.config["repeater"].update(mode="forward", latitude=1.5, longitude=2.5)
    if policy is not None:
        daemon.config["repeater"]["advert_loc_policy"] = policy
    daemon.gps_service = SimpleNamespace(
        get_repeater_location=lambda: {"latitude": 9.1, "longitude": 8.2, "source": "gps"},
        get_gps_fix=lambda: gps_fix,
    )
    packet = SimpleNamespace(calculate_packet_hash=lambda: b"\xab" * 16)
    with patch("openhop_core.protocol.PacketBuilder.create_advert", return_value=packet) as create:
        assert await daemon.send_advert() is True
    kwargs = create.call_args.kwargs
    return kwargs["lat"], kwargs["lon"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "policy, fix, expected",
    [
        ("none", (7.0, 7.0), (0.0, 0.0)),
        ("prefs", (7.0, 7.0), (1.5, 2.5)),
        ("share", (7.0, 6.0), (7.0, 6.0)),
        ("share", None, (0.0, 0.0)),
        (None, None, (9.1, 8.2)),  # unset: the earlier GPS-else-config behaviour
    ],
)
async def test_advert_location_follows_the_policy(policy, fix, expected):
    assert await _advert_location(policy, fix) == expected


@pytest.fixture(
    params=[
        ("none", (7.0, 6.0), (0.0, 0.0)),
        ("prefs", (7.0, 6.0), (1.5, 2.5)),
        ("share", (7.0, 6.0), (7.0, 6.0)),
        ("share", None, (0.0, 0.0)),
        (None, (7.0, 6.0), (1.5, 2.5)),
    ],
    ids=["none", "prefs", "share-with-fix", "share-without-fix", "unset"],
)
def room_advert_case(request):
    policy, fix, expected = request.param
    config = _base_config()
    config["repeater"].update(send_advert_interval_hours=0, advert_loc_policy="share")
    settings = {"latitude": 1.5, "longitude": 2.5, "flood_advert_interval_hours": 1}
    room = {"name": "alpha", "settings": settings}
    config["identities"] = {"room_servers": [room]}
    daemon = RepeaterDaemon(config, radio=object())
    daemon.dispatcher = SimpleNamespace(send_packet=AsyncMock(return_value=True))
    daemon.gps_service = SimpleNamespace(
        get_gps_fix=lambda: fix,
        get_repeater_location=lambda: {"latitude": 9.1, "longitude": 8.2, "source": "gps"},
    )
    daemon.identity_manager = IdentityManager(config)
    identity = _FakeIdentity(b"R" * 32)
    assert daemon.identity_manager.register_identity("alpha", identity, room, "room_server")
    return daemon, identity, room, policy, expected


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["scheduled", "cli"])
async def test_room_advert_uses_live_policy(room_advert_case, path):
    daemon, identity, room, policy, expected = room_advert_case
    injector = AsyncMock(return_value=True)
    helper = TextHelper(
        daemon.identity_manager,
        packet_injector=injector,
        acl_dict={ord("R"): MagicMock()},
        sqlite_handler=MagicMock(),
        config_path="/tmp/cfg.yaml",
        config=daemon.config,
        config_manager=SimpleNamespace(save_to_file=MagicMock(return_value=True)),
        gps_service=daemon.gps_service,
    )
    with patch.object(helper, "_schedule_room_swap"):
        helper.register_identity("alpha", identity, identity_type="room_server")
    cli = helper.room_servers[ord("R")].cli
    if policy is not None:
        assert _run(cli, f"set advert.loc {policy}") == "OK"
        assert room["settings"]["advert_loc_policy"] == policy
    assert _run(cli, "get advert.loc") == f"> {policy or 'prefs'}"

    packet = object()
    with patch("openhop_core.protocol.PacketBuilder.create_advert", return_value=packet) as create:
        if path == "scheduled":
            daemon._periodic_advert_last_sent["room:alpha:flood"] = 0.0
            await daemon.run_periodic_advert_scheduler_tick()
            daemon.dispatcher.send_packet.assert_awaited_once_with(packet, wait_for_ack=False)
        else:
            with patch("asyncio.run_coroutine_threadsafe") as submit:
                assert _run(cli, "advert") == "OK - Advert sent"
            with patch("asyncio.sleep", new_callable=AsyncMock):
                await submit.call_args.args[0]
            injector.assert_awaited_once_with(packet, wait_for_ack=False)

    create.assert_called_once()
    assert (create.call_args.kwargs["lat"], create.call_args.kwargs["lon"]) == expected


@pytest.mark.parametrize("path", ["delegated", "fallback"])
def test_api_room_advert_honours_policy_with_coordinates_in_request(
    room_advert_case, monkeypatch, path
):
    daemon, identity, room, policy, expected = room_advert_case
    if policy is not None:
        room["settings"]["advert_loc_policy"] = policy
    room["settings"]["room_name"] = "Room Alpha"
    api = APIEndpoints.__new__(APIEndpoints)
    api.config = daemon.config
    if path == "delegated":
        delegate = AsyncMock(wraps=daemon._send_room_server_advert)
        monkeypatch.setattr(daemon, "_send_room_server_advert", delegate)
        api.daemon_instance = daemon
    else:
        api.daemon_instance = SimpleNamespace(
            dispatcher=daemon.dispatcher,
            identity_manager=daemon.identity_manager,
            gps_service=daemon.gps_service,
            repeater_handler=None,
        )
    api.event_loop = object()
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(headers={}))
    monkeypatch.setattr(
        cherrypy,
        "request",
        SimpleNamespace(method="POST", json={"name": "alpha", "latitude": 11, "longitude": 22}),
    )

    def submit(coro, loop):
        assert loop is api.event_loop
        return SimpleNamespace(result=lambda timeout: asyncio.run(coro))

    packet = object()
    with (
        patch("asyncio.run_coroutine_threadsafe", side_effect=submit),
        patch("openhop_core.protocol.PacketBuilder.create_advert", return_value=packet) as create,
    ):
        result = api.send_room_server_advert()

    assert result["success"] is True
    assert result["data"]["node_name"] == "Room Alpha"
    assert (result["data"]["latitude"], result["data"]["longitude"]) == expected
    create.assert_called_once()
    assert create.call_args.kwargs["name"] == "Room Alpha"
    assert (create.call_args.kwargs["lat"], create.call_args.kwargs["lon"]) == expected
    daemon.dispatcher.send_packet.assert_awaited_once_with(packet, wait_for_ack=False)
    if path == "delegated":
        delegate.assert_awaited_once_with(
            room_name="alpha", identity=identity, identity_config=room, advert_kind="manual"
        )
        assert delegate.await_args.kwargs["identity_config"] is room


def test_password_commands_are_redacted_in_debug_logs(caplog):
    cli, _cfg = _cli()
    with caplog.at_level(logging.DEBUG, logger="repeater.handler_helpers.mesh_cli"):
        _run(cli, "01|set ro.password hunter2")
    assert caplog.records
    assert "hunter2" not in caplog.text


def test_advert_loc_failed_save_keeps_the_previous_policy():
    cli, cfg = _cli()
    assert _run(cli, "set advert.loc none") == "OK"
    cli.config_manager.save_to_file.return_value = False
    assert _run(cli, "set advert.loc share") == "Error: Failed to save config"
    assert cfg["repeater"]["advert_loc_policy"] == "none"


def test_dutycycle_reply_names_radios_with_their_own_budget():
    cli, cfg = _cli()
    cfg["radios"] = [
        {"id": "r868", "duty_cycle": {"max_airtime_per_minute": 6000}},
        {"id": "r915"},
    ]
    assert _run(cli, "set dutycycle 50") == "OK - 50.0% (own budget kept: r868)"
    assert _run(cli, "set af 1") == "OK (own budget kept: r868)"
    assert cfg["radios"][0]["duty_cycle"]["max_airtime_per_minute"] == 6000


def test_password_saved_but_not_applied_live_is_not_reported_as_ok():
    """The live ACL keeps the old password when the live apply fails."""
    for command, key in (
        ("set ro.password readonly", "ro_password"),
        ("set guest.password guestpw", "guest_password"),
        ("password adminpw2", "admin_password"),
    ):
        cli, cfg = _cli()
        cli.config_manager.refresh_repeater_security = MagicMock(return_value=False)
        reply = _run(cli, command)
        assert reply == "Error: saved, but not active until restart", command
        assert key in cfg["repeater"]["security"]  # it is on disk


def test_password_taken_by_the_acl_is_ok_whatever_else_the_live_update_did():
    """An unrelated section (an unsupported KISS setting) can fail the live update."""
    cli, _ = _cli()
    cli.config_manager.live_update_daemon.return_value = False
    cli.config_manager.refresh_repeater_security = MagicMock(return_value=True)
    assert _run(cli, "set ro.password readonly") == "OK"


def test_a_setting_is_changed_and_saved_under_the_config_write_lock():
    """A concurrent writer must not save a value this command then rolls back."""
    from repeater.config_manager import _CONFIG_WRITE_LOCK

    cli, cfg = _cli()
    seen = []

    def save():
        seen.append(
            (_CONFIG_WRITE_LOCK._is_owned(), cfg["repeater"]["security"].get("ro_password"))
        )
        return False

    cli.config_manager.save_to_file.side_effect = save
    assert _run(cli, "set ro.password readonly") == "Error: Failed to save config"
    assert seen == [(True, "readonly")]
    assert "ro_password" not in cfg["repeater"]["security"]


def test_the_acl_is_asked_under_the_save_lock_and_the_live_update_runs_after_it():
    """The ACL answer is about this value; modem I/O never holds config writers."""
    from repeater.config_manager import _CONFIG_WRITE_LOCK

    cli, cfg = _cli()
    calls = []
    cli.config_manager.refresh_repeater_security = lambda: calls.append(
        ("acl", _CONFIG_WRITE_LOCK._is_owned(), cfg["repeater"]["security"]["guest_password"])
    )
    cli.config_manager.live_update_daemon.side_effect = lambda sections: calls.append(
        ("live", _CONFIG_WRITE_LOCK._is_owned(), sections)
    )
    assert _run(cli, "set guest.password guestpw") == "OK"
    assert calls == [("acl", True, "guestpw"), ("live", False, ["repeater"])]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "is_room, command, password_key, reply",
    [
        (True, "password", "admin_password", "password now: new-secret"),
        (True, "set guest.password", "guest_password", "OK"),
        (False, "password", "admin_password", "password now: new-secret"),
        (False, "set guest.password", "guest_password", "OK"),
    ],
)
async def test_cli_password_changes_apply_to_the_target_login(
    tmp_path, command, password_key, reply, is_room
):
    repeater_security = {"admin_password": "rpt-admin", "guest_password": "rpt-guest"}
    room_security = {
        "admin_password": "room-admin",
        "guest_password": "room-guest",
        "ro_password": "room-read-only",
    }
    repeater_cli, cfg = _cli(repeater_security)
    room = {"name": "alpha", "settings": dict(room_security)}
    other = {"name": "beta", "settings": {"admin_password": "other-admin"}}
    cfg["identities"] = {"room_servers": [room, other]}
    login = LoginHelper(IdentityManager(cfg), config=cfg)
    identity = LocalIdentity(seed=b"A" * 32)
    login.register_identity(
        room["name"] if is_room else "repeater",
        identity,
        identity_type="room_server" if is_room else "repeater",
        config=room if is_room else cfg,
    )
    send = MagicMock()
    login.handlers[identity.get_public_key()[0]].set_send_packet_callback(send)
    manager = ConfigManager(tmp_path / "config.yaml", cfg, SimpleNamespace(login_helper=login))
    manager.live_update_daemon = MagicMock()
    repeater_cli.config_manager = manager
    # A config import can replace the entry passed to the login handler.
    room = {"name": room["name"], "settings": dict(room_security)}
    cfg["identities"]["room_servers"][0] = room
    room_cli = MeshCLI(
        manager.config_path,
        cfg,
        manager,
        identity_type="room_server",
        room_config_lookup=lambda: room,
    )
    cli = room_cli if is_room else repeater_cli

    async def logs_in(password):
        send.reset_mock()
        packet = _build_login_packet(LocalIdentity(), identity, password, room=is_room)
        assert await login.process_login_packet(packet)
        return send.called

    old_password = (room_security if is_room else repeater_security)[password_key]
    assert await logs_in(old_password)
    if is_room:
        conflicts = [value for key, value in room_security.items() if key != password_key]
        for conflict in conflicts:
            assert "must differ from" in _run(cli, f"{command} {conflict}")
    assert _run(cli, f"{command} new-secret") == reply
    target = room["settings"] if is_room else cfg["repeater"]["security"]

    def without_epoch(security):
        # Every real save stamps the device-local credential rotation epoch.
        return {k: v for k, v in security.items() if k != CREDENTIAL_EPOCH_KEY}

    assert without_epoch(target) == {
        **(room_security if is_room else repeater_security),
        password_key: "new-secret",
    }
    if is_room:
        assert without_epoch(cfg["repeater"]["security"]) == repeater_security
        assert _run(cli, "get guest.password") == f"> {target['guest_password']}"
    else:
        assert room["settings"] == room_security
    assert other["settings"] == {"admin_password": "other-admin"}
    assert await logs_in("new-secret")
    assert not await logs_in(old_password)


def test_room_cli_passwords_report_a_failed_acl_refresh():
    from repeater.config_manager import _CONFIG_WRITE_LOCK

    _, cfg = _cli()
    room = {"name": "alpha", "settings": {}}
    cfg["identities"] = {"room_servers": [room]}

    def save():
        assert _CONFIG_WRITE_LOCK._is_owned()
        return True

    def refresh(_name):
        assert _CONFIG_WRITE_LOCK._is_owned()
        return False

    mgr = SimpleNamespace(
        save_to_file=MagicMock(side_effect=save),
        live_update_daemon=MagicMock(),
        refresh_room_security=MagicMock(side_effect=refresh),
    )
    room_cli = MeshCLI(
        "/tmp/cfg.yaml", cfg, mgr, identity_type="room_server", room_config_lookup=lambda: room
    )
    error = "Error: saved, but not active until restart"
    assert _run(room_cli, "password adminpw2") == error
    assert _run(room_cli, "set guest.password guestpw") == error
    assert mgr.refresh_room_security.call_args_list == [call("alpha"), call("alpha")]
    assert room["settings"] == {"admin_password": "adminpw2", "guest_password": "guestpw"}
    assert cfg["repeater"]["security"] == {}
    # The room's own ro.password has no live login behind it.
    assert _run(room_cli, "set ro.password readonly") == "OK"


def test_the_password_target_is_found_and_checked_under_the_lock():
    """An import can replace repeater.security; the command must write the live one."""
    from repeater.config_manager import _CONFIG_WRITE_LOCK

    cli, cfg = _cli({"admin_password": "adminpw"})
    found = []
    lookup = cli._repeater_security

    def traced():
        found.append(_CONFIG_WRITE_LOCK._is_owned())
        return lookup()

    cli._repeater_security = traced
    cfg["repeater"]["security"] = {"admin_password": "imported"}  # replaced dict
    assert (
        _run(cli, "set guest.password imported") == "Error, must differ from admin and ro passwords"
    )
    assert _run(cli, "set guest.password guestpw") == "OK"
    assert found == [True, True]
    assert cfg["repeater"]["security"]["guest_password"] == "guestpw"
