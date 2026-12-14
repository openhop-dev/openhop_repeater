import copy
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from repeater.handler_helpers.mesh_cli import MeshCLI


def _base_config():
    return {
        "version": "3.2.1",
        "repeater": {
            "name": "node-a",
            "mode": "forward",
            "owner_info": "owner-a",
            "latitude": 1.2,
            "longitude": 3.4,
            "airtime_factor": 1.1,
            "advert_interval_minutes": 120,
            # Stale orphan key from the old CLI; nothing must read it.
            "flood_advert_interval_hours": 24,
            "max_flood_hops": 20,
            "rx_delay_base": 0.2,
            "tx_delay_factor": 1.3,
            "direct_tx_delay_factor": 0.6,
            "multi_acks": 2,
            "interference_threshold": -115,
            "agc_reset_interval": 8,
            "security": {
                "admin_password": "adminpw",
                "guest_password": "guest",
                "allow_read_only": True,
                "max_clients": 5,
            },
        },
        "radio": {
            "frequency": 915000000,
            "bandwidth": 125000,
            "spreading_factor": 7,
            "coding_rate": 5,
            "tx_power": 22,
        },
        "mesh": {"path_hash_mode": 0, "loop_detect": "minimal"},
        # Decoy: the legacy top-level section the CLI must no longer touch.
        "security": {"guest_password": "stale-top-level", "allow_read_only": False},
    }


class FakeKissRadio:
    """Just the KissModemWrapper AGC/FEM surface the CLI uses."""

    def __init__(self, caps=("agc", "rx", "tx", "boost"), responsive=True):
        self.caps = set(caps)
        self.responsive = responsive
        self.boosted = True
        self.agc = 32
        self.fem = {"rx_gain": False, "tx_gain": False}
        self.radio_config = {}

    def supports_agc_reset_control(self):
        return "agc" in self.caps

    def supports_fem_rx_gain(self):
        return "rx" in self.caps

    def supports_fem_tx_gain(self):
        return "tx" in self.caps

    def supports_rx_boosted_gain(self):
        return "boost" in self.caps

    def get_rx_boosted_gain(self):
        return self.boosted if self.responsive else None

    def set_rx_boosted_gain(self, enabled):
        if not self.responsive:
            return None
        self.boosted = enabled
        return self.boosted

    def get_agc_reset_interval(self):
        return self.agc if self.responsive else None

    def set_agc_reset_interval(self, seconds):
        if not self.responsive:
            return None
        self.agc = seconds - seconds % 4
        self.radio_config["agc_reset_interval_seconds"] = self.agc
        return self.agc

    def get_fem_state(self):
        if not self.responsive:
            return None
        return {
            "rx_gain": self.fem["rx_gain"] if "rx" in self.caps else None,
            "tx_gain": self.fem["tx_gain"] if "tx" in self.caps else None,
        }

    def set_fem_state(self, rx_gain=None, tx_gain=None):
        if not self.responsive:
            return None
        for key, value in (("rx_gain", rx_gain), ("tx_gain", tx_gain)):
            if value is not None:
                self.fem[key] = value
                self.radio_config[f"fem_{key}"] = value
        return self.get_fem_state()

    def set_fem_rx_gain(self, enabled):
        return self.set_fem_state(rx_gain=enabled) is not None

    def set_fem_tx_gain(self, enabled):
        return self.set_fem_state(tx_gain=enabled) is not None


def _cfg_mgr(save_ok=True):
    return SimpleNamespace(
        save_to_file=MagicMock(return_value=save_ok),
        live_update_daemon=MagicMock(),
    )


def test_handle_command_admin_and_prefix_behavior():
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())

    assert cli.handle_command(b"a", "help", is_admin=False) == "Error: Admin permission required"
    assert cli.handle_command(b"a", "12|help set", is_admin=True).startswith("12|")


def test_help_routing_and_basic_unknown_paths():
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr(), enable_regions=False)

    assert "openHop CLI Commands" in cli._route_command("help")
    assert "No detailed help" in cli._route_command("help nope")
    assert cli._route_command("start ota").startswith("Error:")
    assert cli._route_command("sensor read").startswith("Error:")
    assert cli._route_command("gps on").startswith("Error:")
    assert cli._route_command("stats-foo").startswith("Error:")
    assert cli._route_command("discover.neighbors").startswith("Error:")
    assert cli._route_command("region load x").startswith("Error: Region commands not available")
    assert cli._route_command("unknown") == "Unknown command"


def test_cmd_advert_branches_and_success_schedule():
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr(), send_advert_callback=MagicMock())

    # No callback configured.
    cli_no_cb = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr(), send_advert_callback=None)
    assert cli_no_cb._cmd_advert().startswith("Error: Advert functionality")

    # Callback present but no event loop.
    cli._event_loop = None
    assert cli._cmd_advert() == "Error: Event loop not available"

    # Event loop available/running and schedule succeeds.
    fake_loop = SimpleNamespace(is_running=lambda: True)
    cli._event_loop = fake_loop

    with patch(
        "asyncio.run_coroutine_threadsafe", side_effect=lambda coro, _loop: coro.close()
    ) as run_ts:
        out = cli._cmd_advert()

    assert out == "OK - Advert sent"
    run_ts.assert_called_once()


def test_cmd_password_save_success_failure_and_exception():
    cfg = _base_config()
    ok_mgr = _cfg_mgr(save_ok=True)
    cli_ok = MeshCLI("/tmp/cfg.yaml", cfg, ok_mgr)

    assert cli_ok._cmd_password("password   ") == "Error: Password cannot be empty"
    assert cli_ok._cmd_password("password newpw") == "password now: newpw"
    # The password must land where LoginHelper reads it, not the legacy top-level section.
    assert cfg["repeater"]["security"]["admin_password"] == "newpw"
    assert "password" not in cfg["security"]
    ok_mgr.live_update_daemon.assert_called_once_with(["repeater"])

    bad_mgr = _cfg_mgr(save_ok=False)
    cli_bad = MeshCLI("/tmp/cfg.yaml", _base_config(), bad_mgr)
    assert "Failed to save config" in cli_bad._cmd_password("password x")
    bad_mgr.live_update_daemon.assert_not_called()

    ex_mgr = SimpleNamespace(
        save_to_file=MagicMock(side_effect=RuntimeError("boom")),
        live_update_daemon=MagicMock(),
    )
    cli_ex = MeshCLI("/tmp/cfg.yaml", _base_config(), ex_mgr)
    assert cli_ex._cmd_password("password x") == "Error: Failed to save password"


def test_cmd_get_public_key_and_neighbor_branches():
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())

    assert cli._cmd_get("public.key") == "Error: Identity not available"

    cli.identity = SimpleNamespace(get_public_key=lambda: b"\x01" * 32)
    assert cli._cmd_get("public.key") == "> " + (b"\x01" * 32).hex()

    cli.identity = SimpleNamespace(get_public_key=MagicMock(side_effect=RuntimeError("bad")))
    assert cli._cmd_get("public.key").startswith("Error:")

    # neighbors: no storage
    assert cli._cmd_neighbors() == "Error: Storage not available"

    # neighbors: empty, filtered empty, then formatted output
    storage = SimpleNamespace(get_neighbors=lambda: {})
    cli.storage_handler = storage
    assert cli._cmd_neighbors() == "No neighbors discovered yet"

    storage.get_neighbors = lambda: {
        "aa": {"is_repeater": False, "zero_hop": False, "last_seen": 1}
    }
    assert "No zero hop repeaters" in cli._cmd_neighbors()

    storage.get_neighbors = lambda: {
        "abcdef12feed": {"is_repeater": True, "zero_hop": False, "last_seen": 10, "snr": 4.9},
        "11223344aabb": {"is_repeater": False, "zero_hop": True, "last_seen": 20, "snr": 1.2},
        "99aabbccddeeff00": {
            "is_repeater": True,
            "zero_hop": True,
            "last_seen": 21,
            "snr": 6.3,
        },
    }
    with patch("time.time", return_value=30):
        out = cli._cmd_neighbors()

    assert "99aabbcc:9:6" in out
    assert "abcdef12:20:4" not in out
    assert "11223344:10:1" not in out

    cli.storage_handler = SimpleNamespace(
        get_neighbors=MagicMock(side_effect=RuntimeError("db fail"))
    )
    assert cli._cmd_neighbors().startswith("Error:")


def test_cmd_get_owner_info_path_hash_mode_and_loop_detect():
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())

    assert cli._cmd_get("owner.info") == "> owner-a"
    assert cli._cmd_get("path.hash.mode") == "> 0"
    assert cli._cmd_get("loop.detect") == "> minimal"


def test_cmd_set_updates_and_validation_errors():
    cfg = _base_config()
    mgr = _cfg_mgr()
    cli = MeshCLI("/tmp/cfg.yaml", cfg, mgr)

    assert cli._cmd_set("af 2.5") == "OK"
    assert cfg["duty_cycle"]["max_airtime_per_minute"] == 17143

    assert cli._cmd_set("name node-z") == "OK"
    assert cfg["repeater"]["node_name"] == "node-z"

    assert cli._cmd_set("repeat off").endswith("OFF")
    assert cfg["repeater"]["mode"] == "monitor"

    # CLI input is MHz/kHz (firmware parity); the config stores Hz.
    assert cli._cmd_set("radio 900 250 9 6").startswith("OK")
    assert cfg["radio"]["frequency"] == 900000000
    assert cfg["radio"]["bandwidth"] == 250000
    assert cfg["radio"]["spreading_factor"] == 9
    assert cfg["radio"]["coding_rate"] == 6
    assert cli._cmd_set("radio 100 250 9 6") == "Error, invalid radio params"
    assert cli._cmd_set("radio 900 250 4 6") == "Error, invalid radio params"

    assert cli._cmd_set("freq 868.5").startswith("OK")
    assert cfg["radio"]["frequency"] == 868500000
    assert cli._cmd_set("tx 17") == "OK - restart repeater to apply"
    assert cfg["radio"]["tx_power"] == 17
    assert cli._cmd_set("guest.password g") == "OK"
    assert cfg["repeater"]["security"]["guest_password"] == "g"
    assert cfg["security"]["guest_password"] == "stale-top-level"
    assert cli._cmd_set("owner.info Alice|Ops") == "OK"
    assert cfg["repeater"]["owner_info"] == "Alice\nOps"
    assert cli._cmd_set("allow.read.only off") == "OK"
    assert cfg["repeater"]["security"]["allow_read_only"] is False
    assert cli._cmd_set("path.hash.mode 2") == "OK"
    assert cfg["mesh"]["path_hash_mode"] == 2
    assert cli._cmd_set("path.hash.mode 3") == "Error: path.hash.mode must be 0, 1, or 2"
    assert cli._cmd_set("loop.detect strict") == "OK"
    assert cfg["mesh"]["loop_detect"] == "strict"
    assert (
        cli._cmd_set("loop.detect weird")
        == "Error: loop.detect must be off, minimal, moderate, or strict"
    )

    assert cli._cmd_set("advert.interval 59").startswith("Error: interval range")
    assert cli._cmd_set("flood.advert.interval 2").startswith("Error: interval range")
    assert cli._cmd_set("flood.advert.interval 12") == "OK"
    # The engine's timer key is updated; the stale orphan key is left alone.
    assert cfg["repeater"]["send_advert_interval_hours"] == 12
    assert cfg["repeater"]["flood_advert_interval_hours"] == 24
    assert cli._cmd_set("flood.max 100") == "Error: max 64"
    assert cli._cmd_set("rxdelay -1") == "Error, must be 0-20"
    assert cli._cmd_set("rxdelay 20.5") == "Error, must be 0-20"
    assert cli._cmd_set("rxdelay 20") == "OK"
    assert cli._cmd_set("txdelay -1") == "Error, must be 0-2"
    assert cli._cmd_set("txdelay 2.5") == "Error, must be 0-2"
    assert cli._cmd_set("direct.txdelay -1") == "Error, must be 0-2"
    assert cli._cmd_set("direct.txdelay 2.5") == "Error, must be 0-2"

    assert cli._cmd_set("bad") == "Error: Missing value"
    assert cli._cmd_set("tx nope").startswith("Error: invalid value")
    assert cli._cmd_set("unknown.key 1") == "unknown config: unknown.key"


def test_cmd_set_txdelay_writes_delays_section():
    cfg = _base_config()
    stale_repeater_value = cfg["repeater"]["tx_delay_factor"]
    mgr = _cfg_mgr()
    cli = MeshCLI("/tmp/cfg.yaml", cfg, mgr)

    assert cli._cmd_set("txdelay 2.0") == "OK"
    assert cfg["delays"]["tx_delay_factor"] == 2.0
    assert cfg["repeater"]["tx_delay_factor"] == stale_repeater_value
    mgr.live_update_daemon.assert_called_with(["repeater", "delays"])


def test_cmd_set_direct_txdelay_writes_delays_section():
    cfg = _base_config()
    stale_repeater_value = cfg["repeater"]["direct_tx_delay_factor"]
    mgr = _cfg_mgr()
    cli = MeshCLI("/tmp/cfg.yaml", cfg, mgr)

    assert cli._cmd_set("direct.txdelay 0.75") == "OK"
    assert cfg["delays"]["direct_tx_delay_factor"] == 0.75
    assert cfg["repeater"]["direct_tx_delay_factor"] == stale_repeater_value
    mgr.live_update_daemon.assert_called_with(["repeater", "delays"])


def test_cmd_get_txdelay_and_direct_txdelay_prefer_delays_section():
    cfg = _base_config()
    # repeater section still carries stale values; the delays section wins.
    cfg["delays"] = {"tx_delay_factor": 4.4, "direct_tx_delay_factor": 0.9}
    cli = MeshCLI("/tmp/cfg.yaml", cfg, _cfg_mgr())

    assert cli._cmd_get("txdelay") == "> 4.4"
    assert cli._cmd_get("direct.txdelay") == "> 0.9"


def test_cmd_get_txdelay_and_direct_txdelay_default_without_delays_section():
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())

    assert cli._cmd_get("txdelay") == "> 1.0"
    assert cli._cmd_get("direct.txdelay") == "> 0.5"


def test_misc_commands_and_routes():
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr(), enable_regions=True)

    cli.storage_handler = SimpleNamespace(get_transport_keys=lambda: [])

    assert cli._cmd_region("region") == "* F"
    assert cli._cmd_region("region load us").startswith("Err -")
    assert cli._cmd_region("region save") == "OK"
    assert cli._cmd_region("region remove x") == "Err - not found"
    assert cli._cmd_region("region unknown").startswith("Err -")

    # Full setperm coverage lives in test_acl_persistence.py.
    assert cli._cmd_setperm("setperm") == "Err - bad params"
    assert cli._cmd_setperm("setperm abc zz") == "Err - bad pubkey"

    assert cli._cmd_tempradio("tempradio 1 2 3").startswith("Error: Expected")
    assert cli._cmd_tempradio("tempradio 299 125 7 5 10") == "Error: invalid frequency"
    assert cli._cmd_tempradio("tempradio 915 6 7 5 10") == "Error: invalid bandwidth"
    assert cli._cmd_tempradio("tempradio 915 125 4 5 10") == "Error: invalid spreading factor"
    assert cli._cmd_tempradio("tempradio 915 125 7 9 10") == "Error: invalid coding rate"
    assert cli._cmd_tempradio("tempradio 915 125 7 5 0") == "Error: invalid timeout"
    assert cli._cmd_tempradio("tempradio 915 125 7 5 nope") == "Error, invalid params"
    assert cli._cmd_tempradio("tempradio 915 125 7 5 10").startswith("Error:")

    assert cli._cmd_neighbor_remove("neighbor.remove") == (
        "ERR: Missing pubkey. Do you mean `neighbor.remove all`?"
    )

    storage = SimpleNamespace(delete_neighbors=MagicMock(return_value=1))
    cli.storage_handler = storage
    assert cli._cmd_neighbor_remove("neighbor.remove abcd") == "OK"
    storage.delete_neighbors.assert_called_with("abcd")

    assert cli._cmd_neighbor_remove("neighbor.remove all") == "OK"
    storage.delete_neighbors.assert_called_with(None)

    assert cli._cmd_neighbor_remove("neighbor.remove zz") == "ERR: bad pubkey"

    no_delete = SimpleNamespace()
    cli.storage_handler = no_delete
    assert "not supported" in cli._cmd_neighbor_remove("neighbor.remove ab")

    cli.storage_handler = None
    assert cli._cmd_neighbor_remove("neighbor.remove ab") == "Error: Storage not available"

    discovery = SimpleNamespace(
        cleanup_sessions=MagicMock(),
        create_session=MagicMock(return_value={"session_id": "s1"}),
        start_session_task=MagicMock(),
    )
    loop = SimpleNamespace(is_running=lambda: True, call_soon_threadsafe=MagicMock())
    cli._event_loop = loop
    cli.config_manager.daemon = SimpleNamespace(discovery_helper=discovery)

    assert cli._cmd_discover_neighbors("discover.neighbors") == "OK - Discover sent"
    discovery.cleanup_sessions.assert_called_once()
    assert callable(discovery.create_session.call_args.kwargs["result_enricher"])
    loop.call_soon_threadsafe.assert_called_once_with(discovery.start_session_task, "s1")

    assert cli._cmd_discover_neighbors("discover.neighbors foo").startswith("Err -")

    cli.config_manager.daemon = SimpleNamespace(discovery_helper=None)
    assert cli._cmd_discover_neighbors("discover.neighbors").startswith("Error: Discovery helper")

    assert cli._cmd_log("log start").startswith("Error:")
    assert cli._cmd_log("log stop").startswith("Error:")
    assert cli._cmd_log("log erase").startswith("Error:")
    assert cli._cmd_log("log") == "Error: Use journalctl to view logs"
    assert cli._cmd_log("log whatever") == "Unknown log command"


def test_region_command_response_shapes_and_ops():
    keys = [
        {
            "id": 1,
            "name": "alpha",
            "flood_policy": "allow",
            "parent_id": None,
        },
        {
            "id": 2,
            "name": "#beta",
            "flood_policy": "deny",
            "parent_id": 1,
        },
    ]

    created = []
    updated = []
    deleted = []

    def get_transport_keys():
        return list(keys)

    def update_transport_key(key_id, **kwargs):
        updated.append((key_id, kwargs))
        for rec in keys:
            if rec["id"] == key_id:
                rec.update(kwargs)
                return True
        return False

    def create_transport_key(name, flood_policy, transport_key, parent_id, last_used):
        new_id = max([r["id"] for r in keys] + [0]) + 1
        keys.append(
            {
                "id": new_id,
                "name": name,
                "flood_policy": flood_policy,
                "parent_id": parent_id,
            }
        )
        created.append((name, flood_policy, parent_id))
        return new_id

    def delete_transport_key(key_id):
        for idx, rec in enumerate(keys):
            if rec["id"] == key_id:
                deleted.append(key_id)
                del keys[idx]
                return True
        return False

    cfg = _base_config()
    cfg["mesh"] = {"unscoped_flood_allow": True, "default_region": None}
    cli = MeshCLI("/tmp/cfg.yaml", cfg, _cfg_mgr(), enable_regions=True)
    cli.storage_handler = SimpleNamespace(
        get_transport_keys=get_transport_keys,
        update_transport_key=update_transport_key,
        create_transport_key=create_transport_key,
        delete_transport_key=delete_transport_key,
    )

    tree = cli._cmd_region("region")
    assert "* F" in tree
    assert " alpha F" in tree
    assert "  beta" in tree

    assert cli._cmd_region("region get alpha") == " alpha F"
    assert cli._cmd_region("region get beta") == " beta (alpha)"
    assert cli._cmd_region("region get missing") == "Err - unknown region"

    assert cli._cmd_region("region allowf beta") == "OK"
    assert keys[1]["flood_policy"] == "allow"
    assert cli._cmd_region("region denyf beta") == "OK"
    assert keys[1]["flood_policy"] == "deny"

    assert cli._cmd_region("region home alpha") == " home is now alpha"
    assert cli._cmd_region("region home") == " home is alpha"

    assert cli._cmd_region("region default") == " default scope is <null>"
    assert cli._cmd_region("region default alpha") == " default scope is now alpha"
    assert cfg["mesh"]["default_region"] == "alpha"
    assert cli._cmd_region("region default") == " default scope is alpha"
    assert cli._cmd_region("region default <null>") == " default scope is now <null>"
    assert cfg["mesh"]["default_region"] is None

    assert cli._cmd_region("region put gamma alpha") == "OK - (flood allowed)"
    assert any(r[0] == "gamma" for r in created)

    assert cli._cmd_region("region remove alpha") == "Err - not empty"
    assert cli._cmd_region("region remove gamma") == "OK"
    assert deleted

    assert cli._cmd_region("region list denied") == "beta"
    listed = cli._cmd_region("region list allowed")
    assert listed.startswith("*,")
    assert "alpha" in listed
    assert cli._cmd_region("region list nope") == "Err - use 'allowed' or 'denied'"


def test_discovery_auto_add_skips_local_node_and_persists_remote():
    identity = SimpleNamespace(get_public_key=lambda: bytes.fromhex("11" * 32))
    storage = SimpleNamespace(record_advert=MagicMock())
    cli = MeshCLI(
        "/tmp/cfg.yaml", _base_config(), _cfg_mgr(), identity=identity, storage_handler=storage
    )

    self_result = cli._auto_add_discovery_result({"pub_key": "11" * 8, "node_type": 2})
    assert self_result["is_self"] is True
    storage.record_advert.assert_not_called()

    remote_result = cli._auto_add_discovery_result(
        {
            "pub_key": "22" * 32,
            "node_name": "Remote Repeater",
            "node_type": 2,
            "rssi": -70,
            "response_snr": 4.25,
        }
    )
    assert remote_result["auto_added"] is True
    storage.record_advert.assert_called_once()


def test_discovery_auto_add_persists_through_the_storage_actually_wired_in():
    """MeshCLI is constructed with the SQLiteHandler, not the StorageCollector.

    See repeater/main.py:516 -> TextHelper(sqlite_handler=...storage.sqlite_handler)
    -> MeshCLI(storage_handler=self.sqlite_handler). SQLiteHandler exposes
    store_advert but no record_advert, so a persistence path that only looked for
    record_advert made `discover.neighbors` silently record nothing in production
    while passing tests that injected a hand-rolled double. Spec'ing the mock off
    the real class is what keeps this honest.
    """
    from repeater.data_acquisition.sqlite_handler import SQLiteHandler

    identity = SimpleNamespace(get_public_key=lambda: bytes.fromhex("11" * 32))
    storage = MagicMock(spec=SQLiteHandler)
    cli = MeshCLI(
        "/tmp/cfg.yaml", _base_config(), _cfg_mgr(), identity=identity, storage_handler=storage
    )

    result = cli._auto_add_discovery_result(
        {
            "pub_key": "22" * 32,
            "node_name": "Remote Repeater",
            "node_type": 2,
            "rssi": -70,
            "response_snr": 4.25,
        }
    )

    assert result["auto_added"] is True
    storage.store_advert.assert_called_once()
    record = storage.store_advert.call_args.args[0]
    assert record["pubkey"] == "22" * 32
    assert record["is_repeater"] is True
    assert record["zero_hop"] is True
    assert record["snr"] == 4.25
    assert record["rssi"] == -70


def test_discovery_auto_add_preserves_existing_advert_name_and_location(tmp_path):
    """Discovery responses must not erase metadata learned from real adverts."""
    from repeater.data_acquisition.sqlite_handler import SQLiteHandler
    from repeater.handler_helpers.discovery import persist_discovery_result

    pubkey = "22" * 32
    storage = SQLiteHandler(tmp_path)
    storage.store_advert(
        {
            "timestamp": 100.0,
            "pubkey": pubkey,
            "node_name": "Named Repeater",
            "is_repeater": True,
            "route_type": 1,
            "contact_type": "Repeater",
            "latitude": 37.5,
            "longitude": -122.25,
            "rssi": -80,
            "snr": 2.0,
            "zero_hop": True,
        }
    )

    assert persist_discovery_result(
        storage,
        {
            "pub_key": pubkey,
            "node_type": 2,
            "rssi": -65,
            "response_snr": 6.5,
        },
    )

    neighbor = storage.get_neighbors()[pubkey]
    assert neighbor["node_name"] == "Named Repeater"
    assert neighbor["latitude"] == 37.5
    assert neighbor["longitude"] == -122.25
    assert neighbor["rssi"] == -65
    assert neighbor["snr"] == 6.5


def test_discovery_auto_add_prefers_record_advert_when_the_collector_is_wired_in():
    """StorageCollector.record_advert also publishes the advert; prefer it."""
    from repeater.data_acquisition.storage_collector import StorageCollector

    identity = SimpleNamespace(get_public_key=lambda: bytes.fromhex("11" * 32))
    storage = MagicMock(spec=StorageCollector)
    cli = MeshCLI(
        "/tmp/cfg.yaml", _base_config(), _cfg_mgr(), identity=identity, storage_handler=storage
    )

    result = cli._auto_add_discovery_result({"pub_key": "22" * 32, "node_type": 2})

    assert result["auto_added"] is True
    storage.record_advert.assert_called_once()


def test_cmd_set_save_failure_reports_error_and_skips_live_update():
    mgr = _cfg_mgr(save_ok=False)
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), mgr)

    for command in ("af 2.0", "name x", "freq 915", "guest.password g", "flood.max 8"):
        assert cli._cmd_set(command) == "Error: Failed to save config"
    mgr.live_update_daemon.assert_not_called()


def test_cmd_get_reads_repeater_security_section():
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())

    # Values come from repeater.security, not the legacy top-level decoy.
    assert cli._cmd_get("guest.password") == "> guest"
    assert cli._cmd_get("allow.read.only") == "> on"


def test_cli_password_change_applies_to_live_repeater_acl(tmp_path):
    """A CLI password change must reach the running LoginHelper ACL, so the
    next login attempt authenticates against the new password."""
    from repeater.config_manager import ConfigManager
    from repeater.handler_helpers.login import LoginHelper

    cfg = _base_config()
    login_helper = LoginHelper(identity_manager=None, config=cfg)
    identity = SimpleNamespace(get_public_key=lambda: b"\x42" + b"\x00" * 31)
    login_helper.register_identity(
        name="repeater", identity=identity, identity_type="repeater", config=cfg
    )
    acl = login_helper.get_acl_for_identity(0x42)
    assert acl.admin_password == "adminpw"
    assert acl.guest_password == "guest"

    daemon = SimpleNamespace(config=cfg, login_helper=login_helper)
    manager = ConfigManager(
        config_path=str(tmp_path / "config.yaml"), config=cfg, daemon_instance=daemon
    )
    cli = MeshCLI(str(tmp_path / "config.yaml"), cfg, manager)

    assert cli._cmd_password("password fresh-secret") == "password now: fresh-secret"
    assert acl.admin_password == "fresh-secret"

    assert cli._cmd_set("guest.password fresh-guest") == "OK"
    assert acl.guest_password == "fresh-guest"

    assert cli._cmd_set("allow.read.only off") == "OK"
    assert acl.allow_read_only is False


def test_cmd_set_radio_commands_stage_without_live_apply():
    """Radio changes match firmware reboot-to-apply: saved to disk, never
    live-applied (a live retune would cut off the admin mid-session)."""
    cfg = _base_config()
    mgr = _cfg_mgr()
    cli = MeshCLI("/tmp/cfg.yaml", cfg, mgr)

    assert cli._cmd_set("radio 900 250 9 6") == "OK - restart repeater to apply"
    assert cli._cmd_set("freq 868.5") == "OK - restart repeater to apply"
    assert cli._cmd_set("tx 17") == "OK - restart repeater to apply"

    assert mgr.save_to_file.call_count == 3
    mgr.live_update_daemon.assert_not_called()


def test_cmd_get_flood_advert_interval_reads_engine_key():
    cfg = _base_config()
    cli = MeshCLI("/tmp/cfg.yaml", cfg, _cfg_mgr())

    # The orphan flood_advert_interval_hours (24) must be ignored; the engine
    # key is absent so the engine default (10) is reported.
    assert cli._cmd_get("flood.advert.interval") == "> 10"

    cfg["repeater"]["send_advert_interval_hours"] = 6
    assert cli._cmd_get("flood.advert.interval") == "> 6"


def test_cli_set_commands_persist_with_real_config_manager(tmp_path):
    """Every CLI set command must work against the real ConfigManager bool save
    contract: reply OK and leave the change on disk."""
    import yaml

    from repeater.config_manager import ConfigManager

    config_path = tmp_path / "config.yaml"
    cfg = _base_config()
    manager = ConfigManager(config_path=str(config_path), config=cfg, daemon_instance=None)
    manager.daemon = SimpleNamespace(radio=FakeKissRadio())  # no .config: no live update
    cli = MeshCLI(str(config_path), cfg, manager)

    commands = [
        "af 1.5",
        "name node-b",
        "repeat off",
        "lat 10.5",
        "lon -3.25",
        "radio 869.618 250 9 6",
        "freq 915.125",
        "tx 17",
        "guest.password gpw",
        "owner.info Bob|Lab",
        "allow.read.only on",
        "advert.interval 90",
        "flood.advert.interval 12",
        "flood.max 8",
        "path.hash.mode 1",
        "loop.detect moderate",
        "rxdelay 4.5",
        "txdelay 1.5",
        "direct.txdelay 0.25",
        "multi.acks 1",
        "int.thresh -110",
        "agc.reset.interval 8",
    ]
    for command in commands:
        reply = cli._cmd_set(command)
        assert reply.startswith("OK"), f"set {command!r} replied {reply!r}"

    assert cli._cmd_password("password newadminpw") == "password now: newadminpw"

    saved = yaml.safe_load(config_path.read_text())
    assert saved["duty_cycle"]["max_airtime_per_minute"] == 24000
    assert saved["repeater"]["airtime_factor"] == 1.1
    assert saved["repeater"]["node_name"] == "node-b"
    assert saved["repeater"]["mode"] == "monitor"
    assert saved["radio"]["frequency"] == 915125000
    assert saved["radio"]["bandwidth"] == 250000
    assert saved["repeater"]["security"]["guest_password"] == "gpw"
    assert saved["repeater"]["security"]["admin_password"] == "newadminpw"
    assert saved["repeater"]["security"]["allow_read_only"] is True
    assert saved["repeater"]["send_advert_interval_hours"] == 12
    assert saved["delays"]["rx_delay_base"] == 4.5
    assert saved["delays"]["tx_delay_factor"] == 1.5
    assert saved["delays"]["direct_tx_delay_factor"] == 0.25
    assert saved["kiss"]["agc_reset_interval_seconds"] == 8
    assert "agc_reset_interval" not in saved["repeater"]


def _kiss_cli(radio, cfg=None, save_ok=True):
    from repeater.config_manager import ConfigManager

    cfg = cfg if cfg is not None else _base_config()
    mgr = ConfigManager("/tmp/cfg.yaml", cfg, SimpleNamespace(radio=radio))
    mgr.save_to_file = MagicMock(return_value=save_ok)
    mgr.live_update_daemon = MagicMock()
    return MeshCLI("/tmp/cfg.yaml", cfg, mgr), cfg, mgr


def _frontend_fabric_cli():
    narrow, g2 = FakeKissRadio(), FakeKissRadio()
    cfg = _base_config()
    cfg.update(
        {
            "radio_type": "kiss",
            "kiss": {"port": "/dev/narrow"},
            "radios": [
                {"id": "narrow", "radio_type": "kiss"},
                {"id": "g2", "radio_type": "modem_tcp", "modem_tcp": {"host": "g2"}},
            ],
            # An edited default takes effect at restart; the running default is narrow.
            "fabric": {"default_radio": "g2"},
        }
    )
    fabric = SimpleNamespace(radios={"narrow": narrow, "g2": g2}, default_radio_id="narrow")
    cli, cfg, mgr = _kiss_cli(SimpleNamespace(_radio=SimpleNamespace(fabric=fabric)), cfg)
    return cli, cfg, mgr, narrow, g2


_FRONTEND_COMMANDS = [
    (
        "agc.reset.interval",
        "10",
        "agc_reset_interval_seconds",
        8,
        "> 32",
        "> 8",
        "OK - interval now 8",
    ),
    ("radio.fem.rxgain", "on", "fem_rx_gain", True, "> off", "> on", "OK"),
    ("radio.fem.txgain", "on", "fem_tx_gain", True, "> off", "> on", "OK"),
    ("radio.rxgain", "off", "rx_boosted_gain", False, "> on", "> off", "OK"),
]


@pytest.mark.parametrize("key,value,setting,effective,before,after,reply", _FRONTEND_COMMANDS)
@pytest.mark.parametrize("radio_id", [None, "g2", "narrow"])
def test_frontend_commands_select_and_persist_one_radio(
    key, value, setting, effective, before, after, reply, radio_id
):
    cli, cfg, mgr, narrow, g2 = _frontend_fabric_cli()
    suffix = f" {radio_id}" if radio_id else ""
    index, section = (1, "modem_tcp") if radio_id == "g2" else (0, "kiss")
    other = narrow if radio_id == "g2" else g2
    other_before = copy.deepcopy(vars(other))
    config_before = copy.deepcopy(cfg)

    assert cli._cmd_get(f"{key}{suffix}") == before
    assert cli._cmd_set(f"{key} {value}{suffix}") == reply
    assert cli._cmd_get(f"{key}{suffix}") == after
    assert cfg["radios"][index][section][setting] == effective
    assert vars(other) == other_before
    assert cfg["radios"][1 - index] == config_before["radios"][1 - index]
    assert cfg["kiss"] == config_before["kiss"]
    assert cfg["repeater"] == config_before["repeater"]
    mgr.save_to_file.assert_called_once_with()


@pytest.mark.parametrize("key,value,setting,effective,before,after,reply", _FRONTEND_COMMANDS)
@pytest.mark.parametrize("single_radio", [False, True])
def test_frontend_commands_reject_unknown_ids_without_changes(
    key, value, setting, effective, before, after, reply, single_radio
):
    if single_radio:
        radio = FakeKissRadio()
        cli, cfg, mgr = _kiss_cli(radio)
        radios = [radio]
        known = "none (single-radio node)"
    else:
        cli, cfg, mgr, narrow, g2 = _frontend_fabric_cli()
        radios = [narrow, g2]
        known = "narrow, g2"
    config_before = copy.deepcopy(cfg)
    radios_before = [copy.deepcopy(vars(radio)) for radio in radios]
    error = f"Error: unknown radio id 'missing'; known ids: {known}"

    assert cli._cmd_get(f"{key} missing") == error
    assert cli._cmd_set(f"{key} {value} missing") == error
    assert cfg == config_before
    assert [vars(radio) for radio in radios] == radios_before
    mgr.save_to_file.assert_not_called()


@pytest.mark.parametrize("key,value,setting,effective,before,after,reply", _FRONTEND_COMMANDS)
def test_frontend_commands_name_a_configured_radio_that_is_not_running(
    key, value, setting, effective, before, after, reply
):
    cli, cfg, mgr, narrow, g2 = _frontend_fabric_cli()
    # g2 is in radios[] but the running fabric was started without it.
    del cli.config_manager.daemon.radio._radio.fabric.radios["g2"]
    config_before = copy.deepcopy(cfg)
    error = "Error: radio 'g2' is configured but not running (restart to apply radios[] changes)"

    assert cli._cmd_get(f"{key} g2") == error
    assert cli._cmd_set(f"{key} {value} g2") == error
    assert cfg == config_before
    mgr.save_to_file.assert_not_called()


def test_frontend_agc_validates_the_selected_radios_range():
    cli, cfg, mgr, narrow, g2 = _frontend_fabric_cli()
    g2.effective_agc_reset_interval = lambda seconds: seconds if 0 <= seconds <= 60 else None
    g2.set_agc_reset_interval = MagicMock()
    before = copy.deepcopy(cfg)

    assert cli._cmd_set("agc.reset.interval 64 g2") == (
        "Error: AGC reset interval 64 is outside this radio's range (0-60 seconds)"
    )
    assert cli._cmd_set("agc.reset.interval 3601 g2") == "Error: must be 0-3600"
    g2.set_agc_reset_interval.assert_not_called()
    assert narrow.agc == 32
    assert cfg == before
    mgr.save_to_file.assert_not_called()


@pytest.mark.parametrize("key", ["radio.fem.rxgain", "radio.fem.txgain", "radio.rxgain"])
def test_frontend_gain_with_id_still_requires_on_or_off(key):
    cli, cfg, mgr, narrow, g2 = _frontend_fabric_cli()
    before = copy.deepcopy(cfg)
    assert cli._cmd_set(f"{key} maybe g2") == "Error: must be on or off"
    assert cfg == before
    mgr.save_to_file.assert_not_called()


def test_agc_get_reads_the_running_modem_not_config():
    radio = FakeKissRadio()
    cli, cfg, _ = _kiss_cli(radio)
    radio.agc = 12
    assert cli._cmd_get("agc.reset.interval") == "> 12"


def test_agc_set_applies_then_persists_effective_value():
    radio = FakeKissRadio()
    cli, cfg, mgr = _kiss_cli(radio)
    assert cli._cmd_set("agc.reset.interval 10") == "OK - interval now 8"
    assert radio.agc == 8
    assert cfg["kiss"]["agc_reset_interval_seconds"] == 8
    assert "agc_reset_interval" not in cfg["repeater"]  # legacy key migrated
    mgr.save_to_file.assert_called_once()
    mgr.live_update_daemon.assert_not_called()  # already applied to hardware


def test_agc_set_rejects_out_of_range_and_keeps_an_unchanged_zero():
    radio = FakeKissRadio()
    cli, cfg, mgr = _kiss_cli(radio)
    assert cli._cmd_set("agc.reset.interval 5000") == "Error: must be 0-3600"
    assert cli._cmd_set("agc.reset.interval 0") == "OK"
    assert radio.agc == 0
    assert cfg["kiss"]["agc_reset_interval_seconds"] == 0
    mgr.save_to_file.assert_called_once()


@pytest.mark.parametrize("maximum, step, interval", [(1020, 4, 1200), (777, 1, 778)])
def test_agc_set_reports_the_radio_range_without_sending(maximum, step, interval):
    radio = FakeKissRadio()
    radio.effective_agc_reset_interval = lambda seconds: (
        seconds - seconds % step if 0 <= seconds <= maximum else None
    )
    radio.set_agc_reset_interval = MagicMock()
    cli, cfg, mgr = _kiss_cli(radio)

    assert cli._cmd_set(f"agc.reset.interval {interval}") == (
        f"Error: AGC reset interval {interval} is outside this radio's range (0-{maximum} seconds)"
    )
    radio.set_agc_reset_interval.assert_not_called()
    mgr.save_to_file.assert_not_called()
    assert cfg["repeater"]["agc_reset_interval"] == 8


@pytest.mark.parametrize("maximum, interval", [(1020, -1), (3600, -1), (1020, 3601), (3600, 3601)])
def test_agc_set_checks_host_range_before_radio_range(maximum, interval):
    radio = FakeKissRadio()
    radio.effective_agc_reset_interval = MagicMock(
        side_effect=lambda s: s if 0 <= s <= maximum else None
    )
    radio.set_agc_reset_interval = MagicMock()
    cli, cfg, mgr = _kiss_cli(radio)

    assert cli._cmd_set(f"agc.reset.interval {interval}") == "Error: must be 0-3600"
    radio.effective_agc_reset_interval.assert_not_called()
    radio.set_agc_reset_interval.assert_not_called()
    mgr.save_to_file.assert_not_called()
    assert cfg["repeater"]["agc_reset_interval"] == 8


@pytest.mark.parametrize(
    "maximum, step, interval", [(1020, 4, 1020), (1020, 4, 3), (3600, 1, 1200), (3600, 1, 3600)]
)
def test_agc_set_with_range_check_persists_confirmed_interval(maximum, step, interval):
    radio = FakeKissRadio()
    radio.effective_agc_reset_interval = lambda seconds: (
        seconds - seconds % step if 0 <= seconds <= maximum else None
    )
    effective = radio.effective_agc_reset_interval(interval)
    radio.set_agc_reset_interval = MagicMock(return_value=effective)
    cli, cfg, mgr = _kiss_cli(radio)

    reply = cli._cmd_set(f"agc.reset.interval {interval}")

    assert reply == ("OK" if effective == interval else f"OK - interval now {effective}")
    radio.set_agc_reset_interval.assert_called_once_with(interval)
    assert cfg["kiss"]["agc_reset_interval_seconds"] == effective
    mgr.save_to_file.assert_called_once()


def test_agc_set_on_modem_persists_the_unrounded_value_in_its_section():
    radio = FakeKissRadio()

    def keep(seconds):
        if seconds > 1020:
            raise ValueError("kiss range")
        radio.agc = seconds
        return seconds

    radio.set_agc_reset_interval = keep
    cfg = _base_config()
    cfg["radio_type"] = "modem_tcp"
    cfg["modem_tcp"] = {"host": "modem.local"}
    cfg["kiss"] = {"agc_reset_interval_seconds": 8}
    cli, cfg, mgr = _kiss_cli(radio, cfg=cfg)

    assert cli._cmd_set("agc.reset.interval 30") == "OK"
    assert radio.agc == 30
    assert cfg["modem_tcp"]["agc_reset_interval_seconds"] == 30
    assert cfg["kiss"] == {"agc_reset_interval_seconds": 8}
    assert "agc_reset_interval" not in cfg["repeater"]

    assert cli._cmd_set("agc.reset.interval 2000") == "Error: radio did not apply setting"
    assert cfg["modem_tcp"]["agc_reset_interval_seconds"] == 30
    mgr.save_to_file.assert_called_once()


def test_agc_set_failure_persists_nothing():
    radio = FakeKissRadio(responsive=False)
    cli, cfg, mgr = _kiss_cli(radio)
    assert cli._cmd_set("agc.reset.interval 4") == "Error: radio did not apply setting"
    assert "kiss" not in cfg
    assert cfg["repeater"]["agc_reset_interval"] == 8
    mgr.save_to_file.assert_not_called()


def test_agc_unsupported_on_non_kiss_or_old_firmware():
    for radio in (object(), FakeKissRadio(caps=())):
        cli, cfg, mgr = _kiss_cli(radio)
        assert cli._cmd_get("agc.reset.interval") == "Error: unsupported"
        assert cli._cmd_set("agc.reset.interval 4") == "Error: unsupported"
        mgr.save_to_file.assert_not_called()

    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())  # manager without a radio
    assert cli._cmd_get("agc.reset.interval") == "Error: unsupported"


def test_fem_get_and_set_round_trip():
    radio = FakeKissRadio()
    cli, cfg, mgr = _kiss_cli(radio)
    assert cli._cmd_get("radio.fem.rxgain") == "> off"
    assert cli._cmd_set("radio.fem.rxgain on") == "OK"
    assert cli._cmd_get("radio.fem.rxgain") == "> on"
    assert cli._cmd_set("radio.fem.txgain on") == "OK"
    assert cli._cmd_set("radio.fem.txgain off") == "OK"
    assert cfg["kiss"] == {"fem_rx_gain": True, "fem_tx_gain": False}
    assert radio.fem == {"rx_gain": True, "tx_gain": False}


def test_fem_partial_capability_board():
    """An RX-only board (e.g. Heltec LNA) answers unsupported for TX only."""
    radio = FakeKissRadio(caps=("agc", "rx"))
    cli, cfg, mgr = _kiss_cli(radio)
    assert cli._cmd_get("radio.fem.rxgain") == "> off"
    assert cli._cmd_get("radio.fem.txgain") == "Error: unsupported"
    assert cli._cmd_set("radio.fem.txgain on") == "Error: unsupported"
    assert "fem_tx_gain" not in cfg.get("kiss", {})


def test_fem_set_rejects_bad_value_and_failed_apply():
    radio = FakeKissRadio()
    cli, cfg, mgr = _kiss_cli(radio)
    assert cli._cmd_set("radio.fem.rxgain maybe") == "Error: must be on or off"
    radio.responsive = False
    assert cli._cmd_set("radio.fem.rxgain on") == "Error: radio did not apply setting"
    assert cli._cmd_get("radio.fem.rxgain") == "Error: no response from radio"
    mgr.save_to_file.assert_not_called()


def test_failed_save_rolls_back_in_memory_config():
    radio = FakeKissRadio()
    cli, cfg, mgr = _kiss_cli(radio, save_ok=False)

    assert cli._cmd_set("agc.reset.interval 4") == (
        "Error: applied to radio but failed to save config"
    )
    assert radio.agc == 4  # the modem did change
    assert "kiss" not in cfg
    assert cfg["repeater"]["agc_reset_interval"] == 8  # legacy value restored

    assert cli._cmd_set("radio.fem.rxgain on") == (
        "Error: applied to radio but failed to save config"
    )
    assert "kiss" not in cfg

    # A later unrelated save must not carry the unsaved hardware setting.
    mgr.save_to_file.return_value = True
    assert cli._cmd_set("int.thresh -110") == "OK"
    assert "kiss" not in cfg


def test_failed_save_keeps_existing_kiss_section_intact():
    radio = FakeKissRadio()
    cfg = _base_config()
    cfg["kiss"] = {"port": "/dev/ttyACM0", "fem_rx_gain": False}
    cli, cfg, _ = _kiss_cli(radio, cfg=cfg, save_ok=False)
    cli._cmd_set("radio.fem.rxgain on")
    assert cfg["kiss"] == {"port": "/dev/ttyACM0", "fem_rx_gain": False}


def test_rxgain_get_and_set():
    radio = FakeKissRadio()
    cli, cfg, mgr = _kiss_cli(radio)
    assert cli._cmd_get("radio.rxgain") == "> on"
    assert cli._cmd_set("radio.rxgain off") == "OK"
    assert radio.boosted is False
    assert cfg["kiss"]["rx_boosted_gain"] is False
    assert cli._cmd_get("radio.rxgain") == "> off"
    # Separate from the external LNA
    assert radio.fem["rx_gain"] is False


def test_rxgain_unsupported_and_failures():
    cli, cfg, mgr = _kiss_cli(FakeKissRadio(caps=("agc", "rx")))
    assert cli._cmd_get("radio.rxgain") == "Error: unsupported"
    assert cli._cmd_set("radio.rxgain on") == "Error: unsupported"

    radio = FakeKissRadio(responsive=False)
    cli, cfg, mgr = _kiss_cli(radio)
    assert cli._cmd_set("radio.rxgain maybe") == "Error: must be on or off"
    assert cli._cmd_set("radio.rxgain off") == "Error: radio did not apply setting"
    assert cli._cmd_get("radio.rxgain") == "Error: no response from radio"
    mgr.save_to_file.assert_not_called()


def _neighbor_cli():
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())
    storage = SimpleNamespace(delete_neighbors=MagicMock(return_value=1))
    cli.storage_handler = storage
    return cli, storage.delete_neighbors


@pytest.mark.parametrize(
    "command",
    ["neighbor.remove", "neighbor.remove ", "neighbor.remove    ", "ab|neighbor.remove "],
)
def test_neighbor_remove_without_a_key_hints_at_remove_all(command):
    """handle_command strips the line, so a trailing space or spaces-only key
    arrives as a bare "neighbor.remove". Firmware would clear every neighbour
    for an empty key (CommonCLI.cpp:241-251); here that needs an explicit
    `neighbor.remove all`, and nothing is deleted."""
    cli, delete = _neighbor_cli()
    reply = cli.handle_command(b"\x00" * 32, command, True)

    assert reply.endswith("ERR: Missing pubkey. Do you mean `neighbor.remove all`?")
    assert reply.startswith("ab|") == command.startswith("ab|")
    delete.assert_not_called()


def test_neighbor_remove_all_asks_storage_for_every_neighbour():
    cli, delete = _neighbor_cli()
    assert cli.handle_command(b"\x00" * 32, "neighbor.remove all", True) == "OK"
    delete.assert_called_once_with(None)


def test_neighbor_remove_all_keeps_every_other_advert_in_real_storage(tmp_path):
    """`neighbor.remove all` clears what `neighbors` lists -- as firmware clears
    its neighbour table -- not the whole advert history."""
    from repeater.data_acquisition.sqlite_handler import SQLiteHandler

    handler = SQLiteHandler(tmp_path)

    def advert(pubkey, is_repeater, zero_hop):
        handler.store_advert(
            {
                "pubkey": pubkey,
                "node_name": pubkey[:4],
                "is_repeater": is_repeater,
                "route_type": 1,
                "contact_type": "repeater" if is_repeater else "companion",
                "zero_hop": zero_hop,
                "rssi": -50,
                "snr": 5.0,
            }
        )

    advert("aa" * 32, True, True)  # zero-hop repeater: a neighbour
    advert("bb" * 32, True, False)  # repeater heard through others
    advert("cc" * 32, False, True)  # zero-hop companion

    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())
    cli.storage_handler = handler
    assert cli.handle_command(b"\x00" * 32, "neighbor.remove all", True) == "OK"

    remaining = set(handler.get_neighbors())
    assert remaining == {"bb" * 32, "cc" * 32}


@pytest.mark.parametrize("key", ["ab", "ABCD", "a1" * 32])
def test_neighbor_remove_takes_a_whole_byte_hex_prefix_up_to_32_bytes(key):
    cli, delete = _neighbor_cli()
    assert cli.handle_command(b"\x00" * 32, f"neighbor.remove {key}", True) == "OK"
    delete.assert_called_once_with(key)


@pytest.mark.parametrize(
    "key",
    [
        "abc",  # odd length: firmware fromHex needs whole bytes
        "a1" * 32 + "ff",  # 33 bytes: firmware's fromHex refuses it too
        "zz",  # not hex (firmware is laxer here; openhop refuses)
        "ALL",  # only lowercase `all` means everything
        "all ab",
    ],
)
def test_neighbor_remove_rejects_a_malformed_key(key):
    cli, delete = _neighbor_cli()
    assert cli.handle_command(b"\x00" * 32, f"neighbor.remove {key}", True) == "ERR: bad pubkey"
    delete.assert_not_called()


def test_neighbor_remove_help_lists_remove_all():
    cli, _ = _neighbor_cli()
    # The full listing is for the operator's console: over the mesh a reply
    # is cut to firmware's 160-byte budget.
    assert "neighbor.remove all" in cli.handle_command(b"\x00" * 32, "help", True, local=True)


def test_neighbor_remove_all_reports_an_unreachable_store_instead_of_ok(tmp_path):
    """Clearing must not report OK when it could not reach the database."""
    from repeater.data_acquisition.sqlite_handler import SQLiteHandler

    handler = SQLiteHandler(tmp_path)
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())
    cli.storage_handler = handler

    with patch.object(handler, "_connect", side_effect=RuntimeError("database is locked")):
        reply = cli.handle_command(b"\x00" * 32, "neighbor.remove all", True)

    assert reply == "Error: database is locked"


def _storage_with_adverts(tmp_path, adverts):
    from repeater.data_acquisition.sqlite_handler import SQLiteHandler

    handler = SQLiteHandler(tmp_path)
    for i, (pubkey, is_repeater, zero_hop) in enumerate(adverts):
        handler.store_advert(
            {
                "timestamp": 1_700_000_000 + i,
                "pubkey": pubkey,
                "node_name": pubkey[:4],
                "is_repeater": is_repeater,
                "route_type": 1,
                "contact_type": "repeater" if is_repeater else "companion",
                "zero_hop": zero_hop,
                "rssi": -50,
                "snr": 5.0,
            }
        )
    return handler


def test_neighbor_remove_by_key_leaves_other_nodes_sharing_the_prefix(tmp_path):
    """Firmware's removeNeighbor only touches its neighbour table, so a short
    prefix must not take a companion or a distant repeater's history with it."""
    neighbour, companion, distant = "aa" + "11" * 31, "aa" + "22" * 31, "aa" + "33" * 31
    handler = _storage_with_adverts(
        tmp_path, [(neighbour, True, True), (companion, False, True), (distant, True, False)]
    )
    for pubkey in (neighbour, companion, distant):
        handler.record_neighbor_scope(pubkey, "ok", scopes="#a")
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())
    cli.storage_handler = handler

    assert cli.handle_command(b"\x00" * 32, "neighbor.remove aa", True) == "OK"
    assert set(handler.get_neighbors()) == {companion, distant}
    assert set(handler.get_neighbor_scopes()) == {companion, distant}


@pytest.mark.parametrize("pattern", ["%", "_", "a%"])
def test_delete_neighbors_takes_the_prefix_literally(tmp_path, pattern):
    handler = _storage_with_adverts(tmp_path, [("ab" * 32, True, True)])
    assert handler.delete_neighbors(pattern) == 0
    assert set(handler.get_neighbors()) == {"ab" * 32}


def test_neighbor_remove_all_removes_none_if_any_delete_fails(tmp_path):
    first, second = "aa" * 32, "bb" * 32
    handler = _storage_with_adverts(tmp_path, [(first, True, True), (second, True, True)])
    handler.record_neighbor_scope(second, "ok", scopes="#a")
    with handler._connect() as conn:
        conn.execute(
            f"CREATE TRIGGER refuse BEFORE DELETE ON adverts WHEN old.pubkey = '{first}' "
            "BEGIN SELECT RAISE(ABORT, 'database is locked'); END"
        )
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())
    cli.storage_handler = handler

    assert cli.handle_command(b"\x00" * 32, "neighbor.remove all", True).startswith("Error:")
    handler._neighbors_cache = {"timestamp": 0.0, "value": None}  # read the table itself
    assert set(handler.get_neighbors()) == {first, second}
    assert second in handler.get_neighbor_scopes()  # rolled back with the adverts


def test_neighbor_remove_takes_the_cached_scopes_with_it(tmp_path):
    neighbour, companion = "aa" * 32, "bb" * 32
    handler = _storage_with_adverts(tmp_path, [(neighbour, True, True), (companion, False, True)])
    handler.record_neighbor_scope(neighbour.upper(), "ok", scopes="#a")
    handler.record_neighbor_scope(companion, "ok", scopes="#b")
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr())
    cli.storage_handler = handler

    assert cli.handle_command(b"\x00" * 32, "neighbor.remove all", True) == "OK"
    assert set(handler.get_neighbor_scopes()) == {companion}


@pytest.mark.parametrize(
    ("identity_type", "role"), [("repeater", "repeater"), ("room_server", "room_server")]
)
def test_ver_reports_the_installed_repeater_and_core_versions(identity_type, role):
    """Nothing sets config["version"], so it must not be the source: it answered
    the stale fallback "v13" on every real node."""
    import openhop_core

    import repeater

    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr(), identity_type=identity_type)
    assert cli.handle_command(b"\x00" * 32, "ver", True) == (
        f"openHop_{role} v{repeater.__version__} "
        f"(core v{getattr(openhop_core, '__version__', 'unknown')})"
    )


def test_ver_survives_a_core_without_a_version(monkeypatch):
    import openhop_core

    monkeypatch.delattr(openhop_core, "__version__", raising=False)
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), _cfg_mgr(), identity_type="repeater")
    assert cli.handle_command(b"\x00" * 32, "ver", True).endswith("(core vunknown)")


def test_http_start_lazily_initializes_server_when_booted_disabled(monkeypatch):
    import repeater.service_utils as su

    monkeypatch.setattr(su, "_is_cherrypy_engine_running", lambda: False)
    started = []

    class _LazyDaemon:
        def __init__(self):
            self.http_server = None

        def ensure_http_server(self):
            self.http_server = SimpleNamespace(
                start=MagicMock(side_effect=lambda: started.append(True))
            )
            return self.http_server

    mgr = _cfg_mgr()
    mgr.daemon = _LazyDaemon()
    cli = MeshCLI("/tmp/cfg.yaml", _base_config(), mgr)

    assert cli.handle_command(b"\x00" * 32, "http start", True) == "OK - HTTP server started"
    assert mgr.daemon.http_server is not None
    assert started == [True]
