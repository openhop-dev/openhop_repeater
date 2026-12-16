import asyncio
from unittest.mock import Mock
import sqlite3
import time

import pytest
from openhop_core.protocol import LocalIdentity
from openhop_core.rf_fabric import FabricRadio
from openhop_core.protocol.packet_builder import PacketBuilder
from repeater.data_acquisition.sqlite_handler import SQLiteHandler
from repeater.observer_polling.history import recent_adverts


@pytest.mark.asyncio
async def test_restore_only_real_fresh_signed_direct_rx_on_the_selected_radio(tmp_path):
    db = object.__new__(SQLiteHandler)
    db.sqlite_path = tmp_path / "data.db"
    now = time.time()
    wanted = LocalIdentity()
    key = wanted.get_public_key().hex()
    frame = PacketBuilder.create_advert(wanted, "Lab", flags=2).write_to()
    bad = bytearray(frame)
    bad[-1] ^= 1
    relayed = bytearray(frame)
    relayed[1] = 1
    relayed.insert(2, 123)
    rows = [
        (now - 100, 4, "east", frame.hex(), 3, 0),
        (now - 12, 4, "west", frame.hex(), 5, 0),
        (now - 8, 4, "east", bad.hex(), 8, 0),
        (now - 6, 4, "east", relayed.hex(), 7, 0),
        (now - 4, 4, "east", frame.hex(), 5, 1),
        (now + 300, 4, "east", frame.hex(), 5, 0),
    ]
    with sqlite3.connect(db.sqlite_path) as c:
        c.execute(
            "CREATE TABLE packets(timestamp real,type int,rx_radio_id text,raw_packet text,snr real,transmitted int)"
        )
        c.executemany("INSERT INTO packets VALUES(?,?,?,?,?,?)", rows)
    assert await recent_adverts(db, "east", now) == {key: (now - 100, 3)}
    assert await recent_adverts(db, "east", now + 87000) == {}
    assert await recent_adverts(db, "south", now) == {}


@pytest.mark.asyncio
@pytest.mark.parametrize("radio", ["west", "", "removed"])
async def test_worker_loads_real_direct_evidence_on_start(tmp_path, radio):
    from types import SimpleNamespace as NS
    from repeater.observer_polling.service import PollingService

    db = object.__new__(SQLiteHandler)
    db.sqlite_path = tmp_path / "storage.db"
    now = time.time()
    target = LocalIdentity()
    key = target.get_public_key().hex()
    frame = PacketBuilder.create_advert(target, "Lab", flags=2).write_to()
    with sqlite3.connect(db.sqlite_path) as c:
        c.execute(
            "CREATE TABLE packets(timestamp real,type int,rx_radio_id text,raw_packet text,snr real,transmitted int)"
        )
        c.executemany(
            "INSERT INTO packets VALUES(?,?,?,?,?,?)",
            [
                (now - 33, 4, rid, frame.hex(), snr, 0)
                for rid, snr in [("west", 3), ("east", 7), ("removed", 11), (None, 13)]
            ],
        )
    d = NS(
        config={
            "mqtt_brokers": {
                "polling": {
                    "enabled": True,
                    "radio": radio,
                    "broker": "Test",
                    "targets": [key],
                }
            },
            "storage": {"storage_dir": str(tmp_path)},
        },
        config_path=str(tmp_path / "cfg"),
        repeater_handler=NS(_radio_link_down=lambda _: False, storage=NS(sqlite_handler=db)),
        radio_stack_meta={"radio_ids": ["east", "west"], "fabric": True},
        dispatcher=NS(radio=FabricRadio(radios=[(Mock(), "east"), (Mock(), "west")])),
        radio_status="ok",
        local_identity=LocalIdentity(),
        identity_manager=NS(has_identity=lambda _: False),
        advert_helper=NS(),
    )
    svc = PollingService(d)
    svc.make_exchange = Mock
    svc.start()
    try:
        for _ in range(30):
            if svc.state != "starting":
                break
            await asyncio.sleep(0.02)
        assert svc.schedule.evidence[key]["west"] == (now - 33, 3)
        assert svc.schedule.radio_for(key, time.time()) == ("west" if radio == "west" else "east")
        assert set(svc.schedule.evidence[key]) == {"west", "east"}
        assert svc.options["radio"] == radio
        assert not svc.active_broker
    finally:
        await svc.stop()
