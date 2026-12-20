"""Flood payloads long enough for MeshCore's flood routing.

MeshCore firmware flood-routes a packet only when its payload holds the fixed
fields of its type (Mesh::onRecvPacket), and the repeater engine follows it:
see tests/test_flood_only_what_firmware_floods.py. Tests about something else
(paths, duplicates, loops, radios) write short payloads for readability;
``complete`` lengthens them to the smallest size that is relayed.

Equal payloads stay equal, different ones stay different (the filler carries
the original length), and an empty payload stays empty.
"""

from repeater.engine import RepeaterHandler


def complete(payload: bytes, payload_type: int = 0) -> bytes:
    """``payload``, lengthened to the smallest flood-routed size of its type."""
    payload = bytes(payload)
    minimum = RepeaterHandler._FLOOD_MIN_PAYLOAD.get(payload_type, 0)
    if not payload or len(payload) >= minimum:
        return payload
    return payload + bytes([0xA0 | len(payload)]) * (minimum - len(payload))
