from unittest.mock import MagicMock, patch

import pytest
from openhop_core.protocol import LocalIdentity
from openhop_core.protocol.utils import decode_appdata, parse_advert_payload

from repeater import timesync
from repeater.utils_packet import create_scoped_advert_packet

ON = {"timesync": {"enabled": True}}


@pytest.fixture
def synced():
    with patch.object(timesync, "host_clock_synchronized", return_value=True):
        yield


@pytest.fixture
def unsynced():
    with patch.object(timesync, "host_clock_synchronized", return_value=False):
        yield


def test_off_by_default(synced):
    for config in ({}, {"timesync": None}, {"timesync": {"enabled": "false"}}):
        assert timesync.advert_feature1(config) == 0


def test_source_only_while_clock_is_synced(synced):
    assert timesync.advert_feature1(ON) == 0x0101
    with patch.object(timesync, "host_clock_synchronized", return_value=False):
        assert timesync.advert_feature1(ON) == 0


def test_implausible_time_is_not_a_source(synced):
    with patch.object(timesync.time, "time", return_value=1000.0):
        assert timesync.advert_feature1(ON) == 0


@pytest.mark.parametrize("value,minutes", [(None, 60), ("abc", 60), (1, 10), (30, 30), (500, 120)])
def test_interval_is_bounded(value, minutes):
    assert timesync.interval_minutes({"timesync": {"interval_minutes": value}}) == minutes


def test_kernel_clock_check_returns_a_bool():
    assert timesync.host_clock_synchronized() in (True, False)


def test_status(synced):
    assert timesync.format_status({}) == "TimeSync: off"
    assert "Stratum: 1, interval: 60m" in timesync.format_status(ON)


def test_status_without_clock(unsynced):
    assert "Stratum: freewheeling" in timesync.format_status(ON)


def test_feature1_reaches_a_zero_hop_advert():
    packet, _ = create_scoped_advert_packet(
        local_identity=LocalIdentity(),
        node_name="a repeater with a long name",
        latitude=1.0,
        longitude=2.0,
        flags=0x02,
        default_region=None,
        scope_label="test",
        route_type="direct",
        feature1=timesync.SOURCE_FEAT1,
    )
    appdata = parse_advert_payload(bytes(packet.payload))["appdata"]
    assert len(appdata) <= 32
    assert decode_appdata(appdata)["feature_1"] == 0x0101


def test_scheduler_streams(synced):
    from repeater.main import RepeaterDaemon

    daemon = RepeaterDaemon.__new__(RepeaterDaemon)
    daemon.config = ON
    daemon._periodic_advert_last_sent = {}
    daemon.identity_manager = MagicMock()
    daemon.identity_manager.get_identities_by_type.return_value = [("bbs", object(), {})]

    due = daemon._due_timesync_adverts(1_800_000_000.0)
    assert [d["key"] for d in due] == ["repeater:timesync", "room:bbs:timesync"]

    for item in due:
        daemon._periodic_advert_last_sent[item["key"]] = 1_800_000_000.0
    assert daemon._due_timesync_adverts(1_800_000_000.0 + 3599) == []
    assert len(daemon._due_timesync_adverts(1_800_000_000.0 + 3600)) == 2

    daemon.config = {}
    assert daemon._due_timesync_adverts(1_900_000_000.0) == []


def _heard_advert(feature1, route_type="direct"):
    packet, _ = create_scoped_advert_packet(
        local_identity=LocalIdentity(),
        node_name="source",
        latitude=0.0,
        longitude=0.0,
        flags=0x02,
        default_region=None,
        scope_label="test",
        route_type=route_type,
        feature1=feature1,
    )
    return packet


def test_heard_lists_only_zero_hop_sources(monkeypatch):
    sources = timesync.HeardSources()
    monkeypatch.setattr(timesync, "heard", sources)
    assert sources.format() == "-none-"

    timesync.note_advert(_heard_advert(0x0201), "ab" * 32, "Repeater")
    timesync.note_advert(_heard_advert(0x0101, "flood"), "cd" * 32, "Repeater")
    timesync.note_advert(_heard_advert(0), "ef" * 32, "Repeater")
    timesync.note_advert(_heard_advert(0x0101), "12" * 32, "Chat Node")
    assert sources.format() == "ABABABABABABABAB s2 0m"


def test_heard_keeps_the_newest_six_for_a_day():
    sources = timesync.HeardSources()
    packet = _heard_advert(0x0101)
    for n in range(8):
        sources.note(packet, f"{n:016x}" + "0" * 48, "Repeater", 0x0101, now=1000.0 + n * 60)
    lines = sources.format(now=1000.0 + 7 * 60).split("\n")
    assert len(lines) == 6 and lines[0].endswith("0007 s1 0m")
    assert sources.format(now=1000.0 + 7 * 60 + sources.KEEP_SECONDS) == "-none-"
