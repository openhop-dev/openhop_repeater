import logging
from typing import Literal, Optional, Tuple

from openhop_core.protocol import PacketBuilder
from openhop_core.protocol.constants import ROUTE_TYPE_TRANSPORT_FLOOD

logger = logging.getLogger("RepeaterPacketUtils")


def resolve_advert_location(
    policy, latitude, longitude, gps_service, *, use_gps_when_unset: bool = False
) -> Tuple[float, float, str]:
    policy = str(policy or "").lower()
    if policy == "none":
        return 0.0, 0.0, "none"
    if policy == "share":
        fix = gps_service.get_gps_fix() if gps_service else None
        if fix is not None:
            return fix[0], fix[1], "gps"
        return 0.0, 0.0, "none"
    if policy != "prefs" and use_gps_when_unset and gps_service:
        # Preserve the repeater's GPS opt-in and configured fallback.
        location = gps_service.get_repeater_location()
        return (
            location.get("latitude", latitude),
            location.get("longitude", longitude),
            str(location.get("source", "config")),
        )
    return latitude, longitude, "config"


def create_scoped_advert_packet(
    *,
    local_identity,
    node_name: str,
    latitude: float,
    longitude: float,
    flags: int,
    default_region,
    scope_label: str,
    route_type: Literal["flood", "direct"] = "flood",
    feature1: int = 0,
) -> Tuple[object, Optional[str]]:
    """Create an advert packet and apply flood scoping when configured."""
    packet = PacketBuilder.create_advert(
        local_identity=local_identity,
        name=node_name,
        lat=latitude,
        lon=longitude,
        feature1=feature1,
        feature2=0,
        flags=flags,
        route_type=route_type,
    )

    scoped_region_name = None
    if route_type == "flood":
        scoped_region_name = _apply_default_region_scope(
            packet=packet,
            default_region=default_region,
            scope_label=scope_label,
        )
    return packet, scoped_region_name


def _apply_default_region_scope(*, packet, default_region, scope_label: str) -> Optional[str]:
    """Apply transport-flood scoping for a default region if provided."""
    region_name = str(default_region).strip() if default_region not in (None, "") else ""
    if not region_name:
        return None

    try:
        from openhop_core.protocol.transport_keys import calc_transport_code, get_auto_key_for

        region_key = get_auto_key_for(region_name)
        packet.transport_codes[0] = calc_transport_code(region_key, packet)
        packet.transport_codes[1] = 0  # reserved for home region
        packet.header = (packet.header & ~0x03) | ROUTE_TYPE_TRANSPORT_FLOOD
        return region_name
    except Exception as scope_err:
        logger.warning(
            "Failed to apply default region scope '%s' to %s; sending unscoped flood: %s",
            region_name,
            scope_label,
            scope_err,
        )
        return None
