"""Hand the physical LoRa radio to another process and take it back.

Plugins run out of process, so they cannot share the repeater's SX1262. This
module lets the repeater pause the mesh, close the SPI device, GPIO lines and
CH341 handle so another process can open them, and later rebuild the radio
with the normal factory. ``repeater.web.radio_lease`` decides *when*; this
module only knows *how*.

Both coroutines run on the daemon's event loop.
"""

from __future__ import annotations

import asyncio
import copy
import inspect
import json
import logging
import os
import re
import stat
import tempfile
import threading
import time
from dataclasses import dataclass
from typing import Any

from repeater.config import NullRadio, disconnected_modems, get_radio_for_board, resolve_storage_dir

logger = logging.getLogger("RadioHandover")

MODEM_RADIO_TYPES = frozenset({"modem_tcp", "modem_usb"})
LEASABLE_RADIO_TYPES = MODEM_RADIO_TYPES | {"sx1262", "sx1262_ch341"}

# How long an in-flight transmission may take to finish before suspend gives up.
DEFAULT_DRAIN_TIMEOUT_S = 5.0
# Pause after cleanup() so the kernel has really released /dev/spidev* and the
# gpiod line requests before another process tries to open them.
DEFAULT_REOPEN_DELAY_S = 0.5


def stop_managed_holder(config, config_path, holder):
    from repeater.plugins.ipc import PluginIPCClient
    from repeater.plugins.storage import resolve_plugin_socket_path

    root = resolve_storage_dir(config, config_path=config_path)
    client = PluginIPCClient(resolve_plugin_socket_path(config, storage_dir=root))
    client.stop(holder)
    status = client.status(holder)
    return status.get("pid") is None and str(status.get("state")).upper() in (
        "STOPPED",
        "DISABLED",
        "FAILED",
    )


class RadioLeaseStore:
    def __init__(self, config, config_path):
        self.path = resolve_storage_dir(config, config_path=config_path) / "radio-lease.json"

    def read(self):
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "r", encoding="utf-8") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
                raise ValueError("Invalid radio lease checkpoint")
            data = json.load(stream)
        if (
            type(data) is not dict
            or set(data) != {"holder", "lease_id", "owner"}
            or type(data["holder"]) is not str
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}", data["holder"])
            or type(data["lease_id"]) is not str
            or not re.fullmatch(r"[0-9a-f]{32}", data["lease_id"])
            or data["owner"] is not None
            and type(data["owner"]) is not list
        ):
            raise ValueError("Invalid radio lease checkpoint")
        return data

    def write(self, holder, lease_id, owner):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=".radio-lease-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump({"holder": holder, "lease_id": lease_id, "owner": owner}, stream)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            self._sync_directory()
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def clear(self):
        try:
            self.path.unlink()
        except FileNotFoundError:
            return
        self._sync_directory()

    def _sync_directory(self):
        fd = os.open(self.path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def recover(self, stop_holder):
        record = self.read()
        if record is not None:
            if stop_holder(record["holder"]) is not True:
                raise RuntimeError("Previous radio borrower has not confirmed stopping")
            self.clear()


class RadioHandoverError(RuntimeError):
    """The radio could not be suspended; the repeater still owns it."""


class LeasedRadio(NullRadio):
    """Stand-in radio while the hardware is lent out: refuses to transmit."""

    def __init__(self, holder: str = ""):
        super().__init__()
        self.holder = holder

    async def send(self, data: bytes, *args, **kwargs):
        raise RuntimeError(f"Radio is lent to {self.holder or 'a plugin'}; mesh traffic is paused")


def radio_type_of(config: dict) -> str:
    raw = (config or {}).get("radio_type")
    return "none" if raw is None else str(raw).lower().strip()


def leasable(config: dict) -> tuple[bool, str | None]:
    """Legacy whole-stack eligibility. Fabric requires a live endpoint reservation."""
    config = config or {}
    if isinstance(config.get("radios"), list) and config.get("radios"):
        return False, "multi-radio setups need live per-radio lease support"
    fabric = config.get("fabric")
    if isinstance(fabric, dict) and fabric.get("use_fabric"):
        return False, "RF Fabric needs live per-radio lease support"
    radio_type = radio_type_of(config)
    if radio_type not in LEASABLE_RADIO_TYPES:
        return False, (
            f"radio_type '{radio_type}' cannot be lent out "
            f"(supported: {', '.join(sorted(LEASABLE_RADIO_TYPES))})"
        )
    return True, None


def gfsk_presets() -> dict[int, int]:
    from openhop_core.hardware import gfsk

    return getattr(gfsk, "GFSK_PRESETS", {3: 915000000})


def hardware_block(config: dict, gfsk_preset: int = 3) -> dict[str, Any]:
    """The config sections another process needs to open the chip itself.

    Same keys as ``config.yaml``; none of them is secret.
    """
    config = config or {}
    radio_type = radio_type_of(config)
    from repeater.radio_configuration import HARDWARE_FIELDS, RF_FIELDS

    def selected(section, fields):
        source = config.get(section) or {}
        return {key: copy.deepcopy(source[key]) for key in fields if key in source}

    if radio_type in MODEM_RADIO_TYPES:
        presets = gfsk_presets()
        # The service owns the link. Never pass a host, credential or serial port.
        return {
            "radio_type": radio_type,
            "radio": selected("radio", {"frequency"}),
            "gfsk_rx": {"preset": gfsk_preset, "frequency_hz": presets[gfsk_preset]},
            "gfsk_presets": [
                {"preset": i, "frequency_hz": hz} for i, hz in sorted(presets.items())
            ],
        }
    block: dict[str, Any] = {
        "radio_type": radio_type,
        "sx1262": selected("sx1262", HARDWARE_FIELDS["sx1262"] | {"gdfu_max_tx_dbm"}),
        "radio": selected("radio", RF_FIELDS),
    }
    if radio_type == "sx1262_ch341":
        block["ch341"] = selected("ch341", HARDWARE_FIELDS["ch341"])
    return block


def _swap_radio(daemon, radio) -> None:
    """Point every long-lived holder of the radio object at ``radio``."""
    daemon.radio = radio
    dispatcher = getattr(daemon, "dispatcher", None)
    if dispatcher is not None:
        dispatcher.radio = radio
    helper = getattr(daemon, "protocol_request_helper", None)
    if helper is not None and hasattr(helper, "radio"):
        helper.radio = radio


def _disarm_rx(dispatcher, radio) -> None:
    if dispatcher is not None and hasattr(dispatcher, "_disarm_rx"):
        dispatcher._disarm_rx()
    elif radio is not None and hasattr(radio, "set_rx_callback"):
        radio.set_rx_callback(None)


def _arm_rx(dispatcher) -> None:
    if dispatcher is None:
        return
    if not getattr(dispatcher, "_run_forever_active", True):
        # Dispatcher stopped (shutdown in progress): run_forever re-arms on start.
        return
    if hasattr(dispatcher, "_arm_rx"):
        dispatcher._arm_rx()
    elif hasattr(dispatcher.radio, "set_rx_callback") and hasattr(
        dispatcher, "_on_packet_received"
    ):
        dispatcher.radio.set_rx_callback(dispatcher._on_packet_received)


def endpoint_bridge(radio):
    """The adapter opened for this chip, never the registry's default device."""
    return getattr(getattr(radio, "_spi_transport", None), "_ch341", None)


def _release_hardware(radio, radio_type: str, *, scoped: bool = False) -> None:
    """Sleep the chip and close SPI / GPIO / CH341, as on shutdown."""
    # Legacy native GPIO cleanup joins for only 2 s, although its IRQ poll can
    # block for 30 s. A closed fd still held by poll keeps the line claimed.
    bridge = endpoint_bridge(radio) if radio_type == "sx1262_ch341" else None
    if scoped and radio_type == "sx1262_ch341" and bridge is None:
        raise RuntimeError("No dedicated adapter for this radio")
    manager = getattr(radio, "_gpio_manager", None)
    workers = []
    for kind in ("edge", "led"):
        events = getattr(manager, f"_{kind}_stop_events", {})
        threads = getattr(manager, f"_{kind}_threads", {})
        if isinstance(events, dict) and isinstance(threads, dict):
            for event in list(events.values()):
                event.set()
            workers.extend(threads.values())
    deadline = time.monotonic() + 32
    for worker in workers:
        if worker is threading.current_thread():
            raise RuntimeError("Cannot hand over from a GPIO worker")
        worker.join(timeout=max(0, deadline - time.monotonic()))
        if worker.is_alive():
            raise RuntimeError("GPIO worker has not released its pin")
    if hasattr(radio, "cleanup"):
        # Native cleanup already sleeps the chip. Sleeping twice makes the
        # second BUSY check wait for its full timeout while the chip is asleep.
        radio.cleanup()
    elif hasattr(radio, "sleep"):
        radio.sleep()
    if bridge is not None:
        bridge.close()  # drops just this adapter from the Core registry
    elif radio_type == "sx1262_ch341":
        try:
            from openhop_core.hardware.ch341.ch341_async import CH341Async

            CH341Async.reset_instance()
        except Exception as exc:  # pragma: no cover - hardware specific
            raise RuntimeError("CH341 handle release was not confirmed") from exc


async def _stop_radio_tasks(radio):
    tasks = [getattr(radio, "_rx_irq_task", None), getattr(radio, "pending_configure", None)]
    pending = [task for task in tasks if isinstance(task, asyncio.Future) and not task.done()]
    for task in pending:
        task.cancel()
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)


def _apply_cad_config(radio, config: dict) -> None:
    cad = (config.get("radio") or {}).get("cad") or {}
    if hasattr(radio, "set_custom_cad_thresholds"):
        radio.set_custom_cad_thresholds(
            peak=cad.get("peak_threshold", 23), min_val=cad.get("min_threshold", 11)
        )
    if hasattr(radio, "set_custom_cad_symbol_num"):
        try:
            symbol_num = int(cad.get("symbol_num", 2))
        except (TypeError, ValueError):
            symbol_num = 2
        radio.set_custom_cad_symbol_num(symbol_num if symbol_num in {1, 2, 4, 8, 16} else 2)


class ModemEnterRefused(RuntimeError):
    """Core verified idle mode and the original LoRa config after rejecting ENTER."""

    def __init__(self, code: int, generation: int):
        self.code = code
        self.generation = generation
        super().__init__(f"Modem refused ENTER (0x{code:02X})")


async def _open_modem(radio, duplex, permitted, preset):
    options = {} if preset == 3 else {"preset": preset}
    opener = radio.open_gfsk_duplex if duplex else radio.open_gfsk_rx
    # Older Core deployments have neither the new exception nor host retries.
    # Inspect before calling: a TypeError after a write must never cause replay.
    if "permitted" not in inspect.signature(opener).parameters:
        return await opener(**options)
    from openhop_core.hardware.gfsk import ENTER, GfskCommandRejected

    try:
        return await opener(permitted=permitted, **options)
    except GfskCommandRejected as exc:
        if exc.command == ENTER and exc.restored and radio._rf_generation == exc.generation:
            raise ModemEnterRefused(exc.code, exc.generation) from exc
        raise


async def suspend_radio(
    daemon,
    holder: str = "",
    drain_timeout: float = DEFAULT_DRAIN_TIMEOUT_S,
    reopen_delay: float = DEFAULT_REOPEN_DELAY_S,
    *,
    gfsk_tx: bool = False,
    gfsk_preset: int = 3,
    target=None,
    pause_all: bool = False,
    permitted=None,
) -> None:
    """Pause the mesh and lend exclusive radio access.

    For USB/TCP modems, retain the original reader. For native radios:

    Stops RX, waits (bounded) for an in-flight transmission, swaps in a
    :class:`LeasedRadio` so later sends fail fast, then sleeps the chip and
    calls ``cleanup()``. Raises :class:`RadioHandoverError` and leaves the
    radio running if the TX path does not drain in time.
    """
    if target is not None:
        await _borrow_endpoint(
            daemon, target, pause_all, gfsk_tx, gfsk_preset, drain_timeout, reopen_delay, permitted
        )
        return
    radio = daemon.radio
    dispatcher = getattr(daemon, "dispatcher", None)
    radio_type = radio_type_of(getattr(daemon, "config", {}))

    _disarm_rx(dispatcher, radio)
    tx_lock = getattr(dispatcher, "_tx_lock", None) if dispatcher is not None else None
    if tx_lock is not None:
        try:
            await asyncio.wait_for(tx_lock.acquire(), timeout=drain_timeout)
        except asyncio.TimeoutError:
            _arm_rx(dispatcher)
            raise RadioHandoverError(
                f"a transmission did not finish within {drain_timeout:g} s"
            ) from None
    try:
        daemon._leased_radio = radio
        await _stop_radio_tasks(radio)
        _swap_radio(daemon, LeasedRadio(holder))
    finally:
        if tx_lock is not None:
            tx_lock.release()

    daemon.radio_status = "leased"
    if radio_type in MODEM_RADIO_TYPES:
        # Borrow the current connection generation, including on serial devices.
        # The lease engine owns rollback if the modem rejects the borrow.
        daemon._refused_generation = None
        try:
            daemon._modem_session = await _open_modem(radio, gfsk_tx, permitted, gfsk_preset)
        except ModemEnterRefused as exc:
            daemon._refused_generation = exc.generation
            raise
        return
    await asyncio.to_thread(_release_hardware, radio, radio_type)
    daemon._leased_radio = None
    if reopen_delay > 0:
        await asyncio.sleep(reopen_delay)
    logger.info("Radio lent out to %s; mesh paused", holder or "a plugin")


def _begin_native_radio(radio):
    try:
        if radio.begin() is False:
            raise RuntimeError("Native radio initialization was not confirmed")
    except SystemExit as exc:
        # Older GPIO backends use sys.exit on a busy pin. Keep it in the
        # recoverable lease operation, rather than terminating asyncio.run().
        raise RuntimeError("Native GPIO initialization failed") from exc


async def resume_radio(daemon) -> str:
    """Rebuild the radio with the normal factory and restart RX.

    Returns the new ``radio_status``: ``ok``, or ``degraded`` when set-up fails
    (the repeater then keeps running radio-less, as at start-up).
    """
    config = getattr(daemon, "config", {}) or {}
    dispatcher = getattr(daemon, "dispatcher", None)
    loan = getattr(daemon, "_fabric_loan", None)
    if loan is not None:
        return await _return_endpoint(daemon, loan)
    try:
        old_radio = getattr(daemon, "_leased_radio", None)
        receiver = getattr(daemon, "_modem_session", None)
        refused = getattr(daemon, "_refused_generation", None)
        daemon._refused_generation = None
        if receiver is not None or refused is not None:
            if receiver is not None:
                try:
                    await receiver.close()
                finally:
                    daemon._modem_session = None
            elif (
                old_radio is None
                or old_radio._rf_generation != refused
                or disconnected_modems(config, old_radio)
            ):
                raise RuntimeError("Modem connection changed during handback")
            _swap_radio(daemon, old_radio)
            _arm_rx(dispatcher)
            daemon._leased_radio = None
            daemon.radio_status, daemon.radio_error = "ok", None
            return "ok"
        if old_radio is not None:
            await _stop_radio_tasks(old_radio)
            await asyncio.to_thread(_release_hardware, old_radio, radio_type_of(config))
            daemon._leased_radio = None
        # get_radio_for_board() calls begin(); it blocks on SPI resets, so run it
        # off the loop. The RX IRQ task starts when the dispatcher re-arms below.
        radio = await asyncio.to_thread(get_radio_for_board, config, initialize_native=False)
        daemon._leased_radio = radio  # Includes partial post-factory initialization.
        if radio_type_of(config) in MODEM_RADIO_TYPES and disconnected_modems(config, radio):
            raise RuntimeError("Modem link is still disconnected")
        if hasattr(radio, "_initialized") and not radio._initialized:
            await asyncio.to_thread(_begin_native_radio, radio)
        if hasattr(radio, "set_event_loop"):
            radio.set_event_loop(asyncio.get_running_loop())
        _apply_cad_config(radio, config)
        _swap_radio(daemon, radio)
        _arm_rx(dispatcher)
        daemon._leased_radio = None
    except Exception as exc:
        logger.error("Could not take the radio back: %s", exc)
        _disarm_rx(dispatcher, getattr(daemon, "radio", None))
        _swap_radio(daemon, NullRadio())
        daemon.radio_status = "degraded"
        daemon.radio_error = f"Radio set-up after lease failed: {exc}"
        return daemon.radio_status

    if isinstance(radio, NullRadio):
        daemon.radio_status = "degraded"
        daemon.radio_error = "Radio unavailable after lease"
    else:
        daemon.radio_status = "ok"
        daemon.radio_error = None
    logger.info("Radio back with the repeater (status: %s)", daemon.radio_status)
    return daemon.radio_status


@dataclass(repr=False)
class _EndpointLoan:
    target: Any
    token: object
    radio: Any
    rebuild: bool = False


async def _borrow_endpoint(
    daemon, target, pause_all, gfsk_tx, gfsk_preset, drain_timeout, reopen_delay, permitted
):
    fabric = target.fabric
    if (
        getattr(daemon.radio, "fabric", None) is not fabric
        or fabric.radios.get(target.radio_id) is not target.physical
        or not target.describe(daemon.config)["supported"]
    ):
        raise RadioHandoverError("Radio selection changed")
    try:
        token = await asyncio.wait_for(
            fabric.reserve_radio(target.radio_id, pause_all=pause_all), drain_timeout
        )
    except (asyncio.TimeoutError, RuntimeError, KeyError) as exc:
        raise RadioHandoverError("Selected mesh traffic could not be drained") from exc
    radio = target.physical
    loan = daemon._fabric_loan = _EndpointLoan(target, token, radio)
    if pause_all:
        daemon.radio_status = "leased"
    if radio_type_of(target.board) in MODEM_RADIO_TYPES:
        daemon._modem_session = await _open_modem(radio, gfsk_tx, permitted, gfsk_preset)
    else:
        loan.rebuild = True
        await _close_endpoint(loan)
        if reopen_delay > 0:
            await asyncio.sleep(reopen_delay)


async def _close_endpoint(loan):
    if loan.radio is None:
        return
    await _stop_radio_tasks(loan.radio)
    await asyncio.to_thread(
        _release_hardware, loan.radio, radio_type_of(loan.target.board), scoped=True
    )
    loan.radio = None


async def _rebuild_endpoint(loan):
    await _close_endpoint(loan)
    board = loan.target.board
    radio = loan.radio = await asyncio.to_thread(
        get_radio_for_board, board, initialize_native=False
    )
    if isinstance(radio, NullRadio) or disconnected_modems(board, radio):
        raise RuntimeError("Replacement is not connected")
    if (
        radio_type_of(board) not in MODEM_RADIO_TYPES
        and hasattr(radio, "_initialized")
        and not radio._initialized
    ):
        await asyncio.to_thread(_begin_native_radio, radio)
    if hasattr(radio, "set_event_loop"):
        radio.set_event_loop(asyncio.get_running_loop())
    _apply_cad_config(radio, board)
    loan.rebuild = False


async def _return_endpoint(daemon, loan):
    target = loan.target
    try:
        receiver = getattr(daemon, "_modem_session", None)
        if receiver is not None:
            try:
                await receiver.close()
            except Exception:
                loan.rebuild = True
                raise
            finally:
                daemon._modem_session = None
        if (
            loan.rebuild
            or disconnected_modems(target.board, loan.radio)
            or getattr(loan.radio, "_initialized", True) is False
        ):
            loan.rebuild = True
            await _rebuild_endpoint(loan)
        target.fabric.return_radio(loan.token, loan.radio)
    except Exception:  # noqa: BLE001 - keep the reservation on any driver failure; omit private details
        logger.error("Could not restore reserved fabric endpoint")
        return "degraded"
    daemon._fabric_loan = None
    daemon.radio_status, daemon.radio_error = "ok", None
    return "ok"
