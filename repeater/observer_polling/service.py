"""One polling task per daemon. All mutable runtime state belongs to its asyncio loop."""

import asyncio
from collections import deque
from copy import deepcopy
import logging
import time

from repeater.config import resolve_storage_dir
from . import settings
from .schedule import Schedule
from .state import State

log = logging.getLogger(__name__)


class PollingService:
    def __init__(self, daemon):
        self.daemon = daemon
        self.task = None
        self.store = None
        self.exchange = None
        self.closed = False
        self.changing = False
        self.lock = asyncio.Lock()
        self.wake = asyncio.Event()
        self.history = deque(maxlen=32)
        self.options = settings.parse({})
        self.schedule = Schedule(self.options, time.time())
        self.cooldowns = self.schedule.cooldowns
        self.state = "disabled"
        self.detail = "Polling is off."
        self.active_broker = None
        self.next_claim = self.next_control = self.next_radio = 0
        self.slot = None
        self.fault = False
        self.unconfirmed = False
        self.restart_pending = False

    def hub(self):
        handler = getattr(self.daemon, "repeater_handler", None)
        return getattr(getattr(handler, "storage", None), "mqtt_handler", None)

    def brokers(self):
        hub = self.hub()
        return [x.broker["name"] for x in hub.polling_slots()] if hub else []

    def _inventory(self) -> tuple[list[str], bool]:
        """Loaded IDs and whether RX must carry an explicit Fabric ingress."""
        from .exchange_tx import registered_radios

        meta = getattr(self.daemon, "radio_stack_meta", None) or {}
        radio = getattr(getattr(self.daemon, "dispatcher", None), "radio", None)
        registered = registered_radios(radio)
        names = meta.get("radio_ids")
        if registered is not None:
            return [rid for rid in registered if names is None or rid in names], True
        if names is None:
            names = ["radio0"] if radio is not None else []
        return list(names), bool(meta.get("fabric") or len(names) > 1)

    def radios(self):
        return self._inventory()[0]

    def available_radios(self) -> list[str]:
        from .exchange_tx import Abort, pin

        dispatcher = getattr(self.daemon, "dispatcher", None)
        if getattr(dispatcher, "radio", None) is None:
            return []
        radios = self.radios()
        selected = self.options["radio"]
        # Only a removed selection falls back to Auto. A temporary link
        # outage must not redirect a manual pin to another channel.
        if selected in radios:
            radios = [selected]
        available = []
        for name in radios:
            try:
                ingress = pin(dispatcher, name)
            except Abort:
                continue
            if not self.daemon.repeater_handler._radio_link_down(ingress):
                available.append(name)
        return available

    def _ensure_store(self):
        if self.store is None:
            path = resolve_storage_dir(self.daemon.config, config_path=self.daemon.config_path)
            self.store = State(path, self.daemon.identity_manager.has_identity)
        return self.store

    @property
    def poll_key(self):
        return self.store.device.get_public_key().hex() if self.store else None

    def start(self):
        try:
            value = settings.parse(settings.block(self.daemon.config))
            self.options = value
            if value["enabled"]:
                self._ensure_store()
                self._start_worker()
        except Exception:
            self.state = "error"
            self.detail = "Polling unavailable. Check the saved settings and private storage."
            log.warning("Observer polling could not start. Check polling settings and storage.")

    def _start_worker(self, previous=None):
        self.schedule = Schedule(self.options, time.time(), available_radios=self.available_radios)
        if previous is not None:
            self.schedule.inherit_login_failures(previous)
        self.schedule.cooldowns = self.cooldowns
        self.schedule.stopped.update(self.store.stopped)
        self.daemon.advert_helper.polling_observer = self.on_advert
        self.state, self.detail = "starting", "Checking polling requirements."
        self.task = asyncio.create_task(self._run(), name="observer-polling")

    def on_advert(self, key, radio, snr):
        # Called only after Core has verified a direct repeater advert. Never
        # infer a radio from mutable last-RX state or a cached historical hop bit.
        if not self.task or self.closed or self.changing:
            return
        radios, fabric = self._inventory()
        if not radio and radios == ["radio0"] and not fabric:
            radio = "radio0"
        if radio not in radios:
            return
        self.schedule.heard(key.lower(), radio, time.time(), snr)
        if key.lower() in self.schedule.targets:
            self.wake.set()

    def make_exchange(self):
        from .exchange import Exchange

        return Exchange(
            self.daemon, self.store.device, self.store.next_tag, self.allowed, self.admin_stop
        )

    def admin_stop(self, key):
        self.schedule.stopped.add(key)
        if key in self.schedule.targets:
            self.schedule.targets[key].state = "admin_stop"
        if key in self.schedule.plan.nodes:
            self.schedule.plan.nodes[key].envelope = None
        try:
            self.store.stop(key)
        except OSError:
            self.fault = True
            self.state, self.detail = "error", "Failed to persist the access stop. Check storage."
            raise

    def reset(self, expected, key):
        key = settings.target_id(key)
        if self.changing or self.closed or settings.revision(self.options) != expected:
            raise settings.Conflict
        if not self.store or key not in self.store.stopped:
            raise ValueError("No access stop for that target.")
        self.store.reset(key)
        self.schedule.stopped.discard(key)
        if self.options["requests"] and key not in self.options["targets"]:
            # A stop discarded the envelope. Only an owners call started after
            # the reset may determine whether this target needs a credential.
            self.schedule.owner_generation += 1
        if key in self.schedule.targets:
            target = self.schedule.targets[key]
            target.state = "pending"
            target.awaiting_owner = target.requested
            target.access = ""
        self.wake.set()
        return self.snapshot()

    def snapshot(self):
        now = time.time()
        items = []
        for key, t in self.schedule.targets.items():
            items.append(
                dict(
                    key=key,
                    requested=t.requested,
                    state=(
                        "invalid_envelope"
                        if t.invalid_password and key not in self.schedule.stopped
                        else self.schedule.state(key, now)
                    ),
                    last_attempt=t.last_attempt or None,
                    last_ok=t.last_ok or None,
                    misses=t.misses,
                    role=self.schedule.plan.role(key),
                )
            )
        for key in sorted(self.schedule.stopped - self.schedule.targets.keys()):
            items.append(
                dict(
                    key=key,
                    requested=False,
                    state="admin_stop",
                    last_attempt=None,
                    last_ok=None,
                    misses=0,
                    role="excluded",
                )
            )
        return dict(
            revision=settings.revision(self.options),
            settings=deepcopy(self.options),
            brokers=self.brokers(),
            radios=self.radios(),
            state=self.state,
            detail=self.detail,
            poll_key=self.poll_key,
            active_broker=self.active_broker,
            targets=items,
            history=list(self.history),
        )

    async def refresh(self):
        async with self.lock:
            if self.unconfirmed:
                self.options = await asyncio.to_thread(settings.recover, self.daemon.config_manager)
                self.unconfirmed = False
                if self.options["enabled"]:
                    self.state = "error"
                    self.detail = "Polling stopped. Review and save settings or restart to apply."
                else:
                    self.state, self.detail = "disabled", "Polling is off."
            return self.snapshot()

    async def update(self, expected, raw, *, mqtt_updates=None):
        candidate = settings.parse(raw)
        async with self.lock:
            if self.closed or self.unconfirmed or expected != settings.revision(self.options):
                raise settings.Conflict
            if candidate["enabled"]:
                radio = candidate["radio"]
                if radio and radio != self.options["radio"] and radio not in self.radios():
                    raise ValueError("Choose an active radio or automatic selection.")
                rows = (mqtt_updates or {}).get("brokers")
                if rows is None and self.restart_pending:
                    # Validate against the saved route, not the clients that
                    # will be replaced when the pending restart takes effect.
                    rows = (self.daemon.config.get("mqtt_brokers") or {}).get("brokers")
                if rows is None:
                    names = self.brokers()
                else:
                    from repeater.data_acquisition.mqtt_handler import MC2MQTT_FORMATS

                    names = [
                        b.get("name")
                        for b in rows
                        if b.get("enabled") is True
                        and b.get("format") in MC2MQTT_FORMATS
                        and not b.get("base_topic")
                    ]
                    if (
                        candidate["broker"]
                        and sum(b.get("name") == candidate["broker"] for b in rows) != 1
                    ):
                        raise ValueError("Select a uniquely named MQTT broker.")
                if candidate["broker"] and names.count(candidate["broker"]) != 1:
                    raise ValueError("Select an enabled MC2MQTT broker.")
                if self.daemon.local_identity.get_public_key().hex() in candidate["targets"]:
                    raise ValueError("The observer cannot be its own target.")
                if not mqtt_updates and not self.restart_pending:
                    self._ensure_store()
            self.changing = True
            try:
                await asyncio.to_thread(
                    settings.persist, self.daemon.config_manager, expected, candidate, mqtt_updates
                )
                # Loaded MQTT clients may point at different hosts than the saved
                # broker list. Never send a new polling draft to an old endpoint.
                self.restart_pending |= bool(mqtt_updates)
                if self.options != candidate or self.state == "error" or self.restart_pending:
                    previous = self.schedule
                    await self._halt()
                    self.options = candidate
                    if candidate["enabled"] and self.restart_pending:
                        self.state = "restart_required"
                        self.detail = "Restart the repeater to load the saved MQTT settings."
                    elif candidate["enabled"]:
                        self._start_worker(previous)
                return self.snapshot()
            except (settings.Unconfirmed, asyncio.CancelledError):
                # Never resume the previous worker on uncertain consent, radio,
                # broker, or GPS settings. Only an explicit save can restart it.
                self.unconfirmed = True
                self.restart_pending |= bool(mqtt_updates)
                await self._halt()
                self.state = "error"
                self.detail = "Polling stopped. Refresh to confirm saved settings."
                raise
            finally:
                self.changing = False

    async def _halt(self):
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
            self.task = None
        self.slot = self.active_broker = None
        if self.closed and self.exchange is not None:
            self.exchange.close()
            self.exchange = None
        self.history.clear()
        self.schedule = Schedule(settings.parse({}), time.time())
        if self.daemon.advert_helper is not None:
            self.daemon.advert_helper.polling_observer = None
        self.state, self.detail = "disabled", "Polling is off."

    async def stop(self):
        self.closed = True
        async with self.lock:
            await self._halt()

    def inhibited(self):
        d = self.daemon
        if (
            self.closed
            or self.changing
            or self.unconfirmed
            or self.restart_pending
            or not self.options["enabled"]
            or self.fault
            or getattr(d, "_stop_requested", False)
            or getattr(d, "_shutdown_started", False)
        ):
            return "Polling inactive."
        if d.config.get("repeater", {}).get("mode") == "no_tx":
            return "Transmit is disabled."
        if getattr(d, "radio_status", "unknown") != "ok":
            return "Radio is unavailable."
        if not self.available_radios():
            return "Waiting for an available polling radio."
        if self.store and (
            len(self.store.stopped) >= 16
            or d.identity_manager.has_identity(self.store.device.get_public_key()[0])
        ):
            return "Review polling key conflicts or access stops."
        if time.time() < 1704067200:
            return "Waiting for the system clock."
        return ""

    def allowed(self, key, radio):
        now = time.time()
        if self.inhibited() or not radio or not self.schedule.eligible(key, now, radio):
            return False
        if key in (self.daemon.local_identity.get_public_key().hex(), self.poll_key):
            return False
        hub = self.hub()
        if not hub or not self.slot or not self.slot.is_connected():
            return False
        return hub.polling_slot(self.options["broker"], self.schedule.plan.hosts) is self.slot

    async def _restore_evidence(self):
        from .history import recent_adverts

        storage = getattr(self.daemon.repeater_handler, "storage", None)
        db = getattr(storage, "sqlite_handler", None)
        if db is None:
            return
        radios, fabric = self._inventory()
        if not radios:
            return
        # Share the verification budget across receivers so a busy channel
        # cannot crowd out a quieter one. Bare single-radio RX has no ID.
        limit = 512 // len(radios)
        now = time.time()
        local_key = self.daemon.local_identity.get_public_key().hex()
        for radio in radios:
            ingress = radio if fabric else ""
            heard = await recent_adverts(db, ingress, now, limit=limit)
            for key, (stamp, snr) in reversed(heard.items()):
                if key != local_key:
                    self.schedule.heard(key, radio, stamp, snr)

    async def _run(self):
        from .worker import Worker

        worker = Worker(self)
        listening = False
        try:
            await self._restore_evidence()
            while not self.closed:
                self.wake.clear()
                try:
                    reason = self.inhibited()
                    if reason:
                        self.state, self.detail = "waiting", reason
                    else:
                        if not listening:
                            exchange = self.exchange or self.make_exchange()
                            exchange.start()
                            self.exchange = exchange
                            listening = True
                        await worker.tick()
                except Exception as exc:
                    self.state, self.detail = (
                        "error",
                        "Polling failed; check the service log and settings.",
                    )
                    log.warning("Observer polling step failed (%s)", type(exc).__name__)
                try:
                    await asyncio.wait_for(self.wake.wait(), timeout=5)
                except asyncio.TimeoutError:
                    pass
        finally:
            if self.exchange and not self.closed:
                self.exchange.close(drain=True)
