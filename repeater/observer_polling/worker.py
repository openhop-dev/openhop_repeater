"""Run local v2 telemetry or an opt-in, coordinated HTTPS owner session."""

import asyncio
import time
from . import control


class Worker:
    def __init__(self, service):
        self.service = service
        self.schedule = service.schedule
        self.cfg = service.options
        self.identity = service.daemon.local_identity
        self.last_claim = None
        self.claim_due = 0
        self.outbox = {}
        self.control_error = False

    @property
    def origin(self):
        return self.service.daemon.config.get("repeater", {}).get("node_name") or "openHop"

    async def _coordinate(self):
        s = self.service
        if not self.cfg["url"] or time.monotonic() < s.next_control:
            return
        s.next_control = time.monotonic() + 600
        generation = self.schedule.owner_generation
        try:
            answer = await asyncio.wait_for(
                control.fetch(self.cfg["url"], self.identity.get_public_key().hex()), 25
            )
            if generation != self.schedule.owner_generation:
                self.control_error = True
                return
            self.control_error = False
        except (OSError, asyncio.TimeoutError, ValueError, EOFError, RecursionError, OverflowError):
            # Do not downgrade to local polling or a key-upload profile on errors.
            self.control_error = True
            return
        self.schedule.refresh(answer, time.time())
        for key in self.schedule.stopped:
            if key in answer.nodes:
                answer.nodes[key].envelope = None

    def _claim(self, hub, slot, now):
        from .wire import claim

        s = self.service
        sch = self.schedule
        nodes = sch.claim_nodes(now)
        signature = (
            slot,
            tuple(
                (
                    n["node_id"],
                    n["key"],
                    n.get("requested"),
                    n.get("reply_hops"),
                    n["state"] if n["state"] in ("login_failed", "admin_stop") else None,
                )
                for n in nodes
            ),
        )
        if not nodes and not self.cfg["requests"] and not self.last_claim:
            return True
        if signature == self.last_claim and time.monotonic() < self.claim_due:
            return True
        if time.monotonic() < s.next_claim:
            return False
        s.next_claim = time.monotonic() + 60
        payload = claim(
            self.identity,
            self.origin,
            now,
            self.cfg["url"],
            s.poll_key,
            nodes,
            policy_version=sch.plan.version,
            accepts_requests=self.cfg["requests"],
            max_slots=self.cfg["limit"],
            poll_interval=self.cfg["interval_minutes"],
        )
        if not hub.publish_polling(slot, "polling", payload):
            return False
        sch.claimed(now)
        self.last_claim = signature
        self.claim_due = time.monotonic() + 1800
        return True

    def _flush(self, hub, slot, now):
        s = self.service
        for key, (sample, due, stamp) in list(self.outbox.items()):
            if (
                key not in self.schedule.targets
                or key in self.schedule.stopped
                or now - stamp > 3600
            ):
                del self.outbox[key]
                continue
            if due > time.monotonic():
                continue
            from .wire import binding, reading

            self.outbox[key] = (sample, time.monotonic() + 60, stamp)
            message = reading(
                self.identity, self.origin, now, s.poll_key, sample, gps=self.cfg["gps"]
            )
            proof = binding(self.identity, s.store.device, self.origin, now)
            if hub.publish_polling(slot, "telemetry", message, proof):
                del self.outbox[key]

    def _discovery_busy(self):
        discovery = getattr(self.service.daemon, "discovery_helper", None)
        return bool(discovery and discovery.in_progress())

    async def tick(self):
        s = self.service
        sch = self.schedule
        sch.expire(time.time())
        await self._coordinate()
        if s.inhibited():
            return
        now = time.time()
        sch.expire(now)
        for key in set(self.outbox) - sch.targets.keys():
            del self.outbox[key]
        if self.cfg["url"] and (not sch.last_answer or self.control_error):
            s.active_broker = s.slot = None
            s.state, s.detail = (
                "waiting",
                "Waiting for a valid HTTPS telemetry policy and assignments.",
            )
            return
        hub = s.hub()
        slot = hub.polling_slot(self.cfg["broker"], sch.plan.hosts) if hub else None
        s.slot = slot
        s.active_broker = slot.broker["name"] if slot else None
        if not slot or not slot.is_connected():
            s.state, s.detail = "waiting", "Waiting for the selected MC2MQTT broker."
            return
        if self.cfg["url"] and not self._claim(hub, slot, now):
            s.state, s.detail = "waiting", "Waiting to publish the current polling claim."
            return
        self._flush(hub, slot, now)
        reason = sch.waiting(now)
        if reason:
            s.state, s.detail = "waiting", reason.capitalize() + "."
            return
        s.state, s.detail = "active", "Listening for direct repeater adverts."
        if not sch.targets:
            s.detail = (
                "Waiting for assignments." if self.cfg["requests"] else "No configured targets."
            )
        elif self.outbox:
            s.detail = "Waiting to deliver a reading."
        key = sch.pick(now)
        if not key or time.monotonic() < s.next_radio or self._discovery_busy():
            return
        # Select once per exchange. New adverts can change the *next* poll,
        # never the active login, return path or request.
        radio = sch.radio_for(key, now)
        if radio is None or not s.allowed(key, radio):
            return
        t = sch.targets[key]
        owner = sch.plan.nodes.get(key)
        password = None
        if t.requested and owner and owner.has_password:
            from .wire import open_password

            try:
                password = open_password(self.identity, key, owner.envelope)
            except (ValueError, TypeError, KeyError):
                # No login was sent. Do not tell Beacon to retire the credential.
                t.invalid_password = True
                t.state = "pending"
                t.access = ""
                return
        s.state, s.detail = "polling", "Reading a direct neighbour."
        s.next_radio = time.monotonic() + 60
        method = sch.begin(key, now, radio=radio)
        try:
            status, sample = await asyncio.wait_for(
                s.exchange.poll(key, radio, method, password), 150
            )
        except asyncio.TimeoutError:
            status, sample = "no_reply", None
        finally:
            password = None
        now = time.time()
        if status == "admin_stop" and key not in sch.stopped:
            s.admin_stop(key)
        sch.finish(key, status, now, sample)
        event = dict(key=key, method=method, state=status, at=now, radio=radio)
        if status == "ok" and sample:
            # These are local RX results, not an MQTT delivery acknowledgement.
            for metric in ("battery_mv", "temperature_c", "snr", "rssi"):
                if sample.get(metric) is not None:
                    event[metric] = sample[metric]
            if "uptime_secs" in sample.get("stats", {}):
                event["uptime_secs"] = sample["stats"]["uptime_secs"]
        s.history.appendleft(event)
        s.state, s.detail = "active", "Waiting for the next scheduled poll."
        if status != "ok" or not sample or not s.allowed(key, radio):
            return
        data = {**sample, "node_id": key, "requested": t.requested}
        data.pop("flooded", None)
        self.outbox[key] = (data, 0, now)
        self._flush(hub, slot, now)
