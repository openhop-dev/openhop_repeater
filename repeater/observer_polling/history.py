"""Recover direct evidence on startup; never rely on sticky neighbour flags."""

import asyncio
import threading
import time

from openhop_core.node.handlers.advert import AdvertHandler
from openhop_core.protocol.constants import PAYLOAD_TYPE_ADVERT
from openhop_core.protocol.packet import Packet

from repeater.data_acquisition.sqlite_handler import MonitoringStorageError


def _received(db, radio, now, limit):
    with db.monitoring_read_connection(
        cancel_event=threading.Event(), deadline=time.monotonic() + 2
    ) as c:
        return c.execute(
            "SELECT timestamp, raw_packet, snr FROM packets "
            "WHERE timestamp BETWEEN ? AND ? AND type=? AND transmitted=0 "
            "AND COALESCE(rx_radio_id,'')=? AND length(raw_packet) BETWEEN 204 AND 600 "
            "ORDER BY timestamp DESC LIMIT ?",
            (now - 86400, now, PAYLOAD_TYPE_ADVERT, radio, limit),
        ).fetchall()


async def recent_adverts(db, radio, now, *, limit=512):
    try:
        rows = await asyncio.to_thread(_received, db, radio, now, limit)
    except MonitoringStorageError:
        return {}
    verifier = AdvertHandler(log_fn=lambda *_: None)
    found = {}
    for index, (stamp, hex_frame, snr) in enumerate(rows):
        if index % 16 == 0:
            await asyncio.sleep(0)
        packet = Packet()
        try:
            if (
                not packet.read_from(bytes.fromhex(hex_frame))
                or packet.path
                or packet.get_payload_type() != PAYLOAD_TYPE_ADVERT
            ):
                continue
        except (ValueError, TypeError, IndexError):
            continue
        value = await verifier(packet)
        if value and value.get("valid") and value["contact_type"] == "Repeater":
            found.setdefault(value["public_key"].lower(), (float(stamp), snr))
    return found
