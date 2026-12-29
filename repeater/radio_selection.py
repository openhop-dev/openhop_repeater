"""Resolve a broker request against the stack that actually owns each link."""

from dataclasses import dataclass

from repeater.config import NullRadio, disconnected_modems
from repeater.radio_handover import (
    LEASABLE_RADIO_TYPES,
    MODEM_RADIO_TYPES,
    endpoint_bridge,
    hardware_block,
    radio_type_of,
)


def modem_tx_policy(config, board):
    if (config.get("repeater") or {}).get("mode", "forward") not in ("forward", "monitor"):
        return False
    kind = radio_type_of(board)
    if kind == "modem_usb":
        return bool((board.get(kind) or {}).get("port"))
    return kind == "modem_tcp" and bool((board.get(kind) or {}).get("token"))


@dataclass(frozen=True, repr=False)
class RadioTarget:
    radio_id: str
    board: dict
    physical: object
    fabric: object

    def describe(self, config):
        kind = radio_type_of(self.board)
        driver = self.physical
        reason = None
        try:
            frequency = int((self.board.get("radio") or {}).get("frequency"))
        except (TypeError, ValueError, OverflowError):
            frequency = None
        data = {
            "radio_id": self.radio_id,
            "radio_type": kind,
            "is_default": self.radio_id == self.fabric.default_radio_id,
            "frequency_hz": frequency,
        }
        if kind not in LEASABLE_RADIO_TYPES:
            reason = "unsupported_radio"
        elif isinstance(driver, NullRadio) or getattr(driver, "_initialized", True) is False:
            reason = "radio_unavailable"
        elif kind == "sx1262_ch341":
            bridge = endpoint_bridge(driver)
            if not callable(getattr(bridge, "close", None)):
                reason = "adapter_unavailable"
            elif any(
                endpoint_bridge(other) is bridge
                for other in self.fabric.radios.values()
                if other is not driver
            ):
                reason = "shared_bridge"
            elif len(self.fabric.radios) > 1:
                ch = self.board.get("ch341") or {}
                if not (
                    ch.get("serial_number")
                    or ch.get("serial")
                    or (
                        ch.get("bus") is not None
                        and ch.get("address", ch.get("device_address")) is not None
                    )
                ):
                    reason = "adapter_selector_required"
        elif kind in MODEM_RADIO_TYPES:
            # Never probe from the HTTP/status thread. Only the actual borrow
            # negotiates capabilities. Unknown is different from RX-only.
            data["hardware"] = hardware_block(self.board)
            cached = getattr(driver, "cached_gfsk_caps", None)
            caps = cached() if callable(cached) else None
            known = type(caps) is int
            data["gfsk_rx_capable"] = bool(caps & 0x10) if known else None
            data["gfsk_tx_capable"] = (caps & 0x30) == 0x30 if known else None
            data["gfsk_tx_allowed"] = modem_tx_policy(config, self.board) and callable(
                getattr(driver, "open_gfsk_duplex", None)
            )
            if disconnected_modems(self.board, driver):
                reason = "modem_disconnected"
            elif (
                not callable(getattr(driver, "open_gfsk_rx", None))
                or data["gfsk_rx_capable"] is False
            ):
                reason = "gfsk_unavailable"
        data["supported"] = reason is None
        if reason:
            data["reason"] = reason
        return data


def fabric_targets(daemon):
    """None is a legacy single, {} a fabric which cannot be safely selected."""
    stack = getattr(daemon, "radio", None)
    fabric = getattr(stack, "fabric", None)
    if fabric is None:
        return None
    boards = getattr(stack, "_lease_boards", None)
    if (
        not isinstance(boards, dict)
        or not callable(getattr(fabric, "reserve_radio", None))
        or not callable(getattr(fabric, "return_radio", None))
    ):
        return {}
    physicals = fabric.radios
    if set(boards) != set(physicals):
        return {}
    return {
        rid: RadioTarget(rid, boards[rid], physical, fabric) for rid, physical in physicals.items()
    }
