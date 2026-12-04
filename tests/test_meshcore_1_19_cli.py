"""MeshCore 1.19 CLI: advert.loc, password uniqueness, ro.password, af, dutycycle."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from repeater.handler_helpers.mesh_cli import MeshCLI

from .test_main_py_coverage import _base_config, _FakeIdentity


def _cli(security=None):
    cfg = {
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


def test_admin_password_must_differ_from_guest_and_ro():
    cli, cfg = _cli({"guest_password": "guestpw", "ro_password": "readonly"})
    error = "Error, must differ from guest and ro passwords"
    assert _run(cli, "password guestpw") == error
    assert _run(cli, "password readonly") == error
    assert _run(cli, "password fresh") == "password now: fresh"


def test_passwords_compare_the_first_15_bytes():
    cli, _ = _cli({"admin_password": "A" * 15 + "x"})
    assert _run(cli, "set guest.password " + "A" * 15 + "y") == (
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


@pytest.mark.parametrize("value", ["-1", "9.5", "abc", "nan", "inf", "1e999", ""])
def test_af_out_of_range(value):
    cli, cfg = _cli()
    assert _run(cli, f"set af {value}".rstrip()) in (
        "ERROR: af must be 0-9",
        "Error: Missing value",
    )
    assert cfg["repeater"]["airtime_factor"] == 1.0


@pytest.mark.parametrize("value, stored", [("0", 0.0), ("9", 9.0), ("2.5x", 2.5), (" .5", 0.5)])
def test_af_in_range(value, stored):
    cli, cfg = _cli()
    assert _run(cli, f"set af {value}") == "OK"
    assert cfg["repeater"]["airtime_factor"] == stored


def test_dutycycle_get_and_set():
    cli, cfg = _cli()
    assert _run(cli, "get dutycycle") == "> 50.0%"
    assert _run(cli, "set dutycycle 25") == "OK - 25.0%"
    assert cfg["repeater"]["airtime_factor"] == pytest.approx(3.0)
    assert _run(cli, "set dutycycle 30") == "OK - 30.0%"
    for bad in ("0", "101", "abc"):
        assert _run(cli, f"set dutycycle {bad}") == "ERROR: dutycycle must be 1-100"


async def _advert_location(policy, gps_fix):
    from repeater.main import RepeaterDaemon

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
