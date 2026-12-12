from types import SimpleNamespace
from unittest.mock import AsyncMock
import threading

import pytest

from repeater.main import RepeaterDaemon
from repeater.data_acquisition.sqlite_handler import SQLiteHandler


def _daemon(storage, *, flood=48, direct=0, mode="forward", rooms=None):
    daemon = RepeaterDaemon.__new__(RepeaterDaemon)
    daemon.config = {
        "repeater": {
            "mode": mode,
            "send_advert_interval_hours": flood,
            "direct_advert_interval_hours": direct,
        }
    }
    daemon.repeater_handler = SimpleNamespace(storage=SimpleNamespace(sqlite_handler=storage))
    daemon.identity_manager = (
        SimpleNamespace(get_identities_by_type=lambda kind: rooms) if rooms else None
    )
    daemon._periodic_advert_last_sent = {}
    daemon._periodic_advert_state_loaded = False
    daemon.send_advert = AsyncMock(return_value=True)
    daemon._send_room_server_advert = AsyncMock(return_value=True)
    return daemon


@pytest.fixture
def storage(tmp_path):
    return SQLiteHandler(tmp_path)


@pytest.fixture
def clock(monkeypatch):
    now = [1_000_000.0]
    monkeypatch.setattr("repeater.main.time.time", lambda: now[0])
    monkeypatch.setattr("repeater.main._PERIODIC_ADVERT_STAGGER_SECONDS", 0)
    return now


@pytest.mark.asyncio
async def test_first_start_persists_anchor_without_writing_each_tick(storage, clock):
    daemon = _daemon(storage)
    await daemon.run_periodic_advert_scheduler_tick()
    assert storage.get_daemon_state("periodic_adverts") == {"repeater:flood": 1_000_000.0}

    clock[0] += 5
    await daemon.run_periodic_advert_scheduler_tick()
    with storage._connect() as connection:
        updated_at = connection.execute(
            "SELECT updated_at FROM daemon_state WHERE key = 'periodic_adverts'"
        ).fetchone()[0]
    assert updated_at == 1_000_000.0
    daemon.send_advert.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("send_succeeds", [True, False])
async def test_restarts_keep_cadence_and_remember_next_attempt(storage, clock, send_succeeds):
    await _daemon(storage).run_periodic_advert_scheduler_tick()
    clock[0] += 24 * 3600
    halfway = _daemon(storage)
    await halfway.run_periodic_advert_scheduler_tick()
    halfway.send_advert.assert_not_awaited()

    clock[0] += 24 * 3600
    due = _daemon(storage)
    due.send_advert.return_value = send_succeeds
    await due.run_periodic_advert_scheduler_tick()
    due.send_advert.assert_awaited_once_with(advert_kind="flood")
    assert storage.get_daemon_state("periodic_adverts") == {"repeater:flood": clock[0]}

    clock[0] += 5
    restarted = _daemon(storage)
    await restarted.run_periodic_advert_scheduler_tick()
    restarted.send_advert.assert_not_awaited()


@pytest.mark.asyncio
async def test_repeater_and_room_streams_keep_independent_timestamps(storage, clock):
    room = {"settings": {"flood_advert_interval_hours": 4, "direct_advert_interval_hours": 1}}
    rooms = [("alpha", object(), room)]
    await _daemon(storage, direct=3, rooms=rooms).run_periodic_advert_scheduler_tick()
    clock[0] += 3 * 3600
    daemon = _daemon(storage, direct=3, rooms=rooms)
    await daemon.run_periodic_advert_scheduler_tick()

    daemon.send_advert.assert_awaited_once_with(advert_kind="direct")
    daemon._send_room_server_advert.assert_awaited_once()
    assert daemon._send_room_server_advert.call_args.kwargs["advert_kind"] == "direct"
    assert storage.get_daemon_state("periodic_adverts") == {
        "repeater:flood": 1_000_000.0,
        "repeater:direct": clock[0],
        "room:alpha:flood": 1_000_000.0,
        "room:alpha:direct": clock[0],
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("invalid", [9e12, float("nan"), True, "bad"])
async def test_invalid_saved_time_starts_a_full_interval(storage, clock, invalid):
    storage.set_daemon_state("periodic_adverts", {"repeater:flood": invalid})
    daemon = _daemon(storage)
    await daemon.run_periodic_advert_scheduler_tick()
    assert storage.get_daemon_state("periodic_adverts") == {"repeater:flood": clock[0]}
    daemon.send_advert.assert_not_awaited()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode,flood", [("no_tx", 48), ("forward", 0)])
async def test_disabled_adverts_write_no_state(storage, clock, mode, flood):
    daemon = _daemon(storage, mode=mode, flood=flood)
    await daemon.run_periodic_advert_scheduler_tick()
    assert storage.get_daemon_state("periodic_adverts") is None
    daemon.send_advert.assert_not_awaited()


@pytest.mark.asyncio
async def test_sqlite_schedule_io_does_not_run_on_event_loop(storage, clock, monkeypatch):
    observed = []
    for method in ("get_daemon_state", "set_daemon_state"):
        original = getattr(storage, method)

        def invoke(*args, original=original):
            observed.append(threading.get_ident())
            return original(*args)

        monkeypatch.setattr(storage, method, invoke)
    await _daemon(storage).run_periodic_advert_scheduler_tick()
    assert observed
    assert all(identifier != threading.get_ident() for identifier in observed)
