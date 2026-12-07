"""Periodic advert cadence survives a daemon restart (issue 410)."""

import json

from repeater.main import RepeaterDaemon


def _daemon(tmp_path):
    d = RepeaterDaemon.__new__(RepeaterDaemon)
    d.config = {"storage": {"storage_dir": str(tmp_path)}}
    d.config_path = None
    d._periodic_advert_last_sent = {}
    return d


def test_first_start_waits_one_full_interval_and_remembers_it(tmp_path):
    d = _daemon(tmp_path)
    assert d._periodic_advert_due("repeater:flood", 47, 1_000_000.0) is False
    saved = json.loads((tmp_path / "periodic_adverts.json").read_text())
    assert saved == {"repeater:flood": 1_000_000.0}


def test_restart_does_not_reset_the_cadence(tmp_path):
    first = _daemon(tmp_path)
    first._periodic_advert_due("repeater:flood", 47, 1_000_000.0)
    # Restarted 46 h later, then looked at again 2 h after that: 48 h since the start.
    second = _daemon(tmp_path)
    assert second._periodic_advert_due("repeater:flood", 47, 1_000_000.0 + 46 * 3600) is False
    third = _daemon(tmp_path)
    assert third._periodic_advert_due("repeater:flood", 47, 1_000_000.0 + 48 * 3600) is True


def test_saved_time_in_the_future_is_ignored(tmp_path):
    (tmp_path / "periodic_adverts.json").write_text(json.dumps({"repeater:flood": 9e12}))
    d = _daemon(tmp_path)
    assert d._periodic_advert_due("repeater:flood", 47, 1_000_000.0) is False
    assert d._periodic_advert_last_sent["repeater:flood"] == 1_000_000.0


def test_unreadable_state_file_starts_a_new_cadence(tmp_path):
    (tmp_path / "periodic_adverts.json").write_text("{not json")
    d = _daemon(tmp_path)
    assert d._periodic_advert_due("repeater:flood", 47, 1_000_000.0) is False


def test_disabled_stream_writes_nothing(tmp_path):
    d = _daemon(tmp_path)
    assert d._periodic_advert_due("repeater:direct", 0, 1_000_000.0) is False
    assert not (tmp_path / "periodic_adverts.json").exists()


def test_a_send_is_remembered_across_a_restart(tmp_path):
    first = _daemon(tmp_path)
    first._periodic_advert_last_sent["repeater:flood"] = 2_000_000.0  # what the send loop records
    first._save_periodic_advert_state()
    second = _daemon(tmp_path)
    assert second._periodic_advert_due("repeater:flood", 47, 2_000_000.0 + 46 * 3600) is False
    assert second._periodic_advert_due("repeater:flood", 47, 2_000_000.0 + 47 * 3600) is True
