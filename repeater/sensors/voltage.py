"""Select the node voltage reported by remote and companion status frames."""

import math


def battery_voltage_mv(readings) -> int:
    """Prefer battery readings across sensors, then bus voltage; return 0 if absent."""
    for fields in (
        (("battery_voltage_mv", 1), ("battery_voltage_v", 1000)),
        (("bus_voltage_v", 1000),),
    ):
        for reading in readings:
            if not isinstance(reading, dict) or not reading.get("ok"):
                continue
            data = reading.get("data")
            if not isinstance(data, dict):
                continue
            for field, scale in fields:
                try:
                    millivolts = float(data.get(field)) * scale
                except (TypeError, ValueError, OverflowError):
                    continue
                if not math.isfinite(millivolts):
                    continue
                millivolts = round(millivolts)
                # Both status frames pack the result as an unsigned 16-bit int.
                if 0 < millivolts <= 0xFFFF:
                    return millivolts
    return 0
