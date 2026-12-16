"""Direct-advert evidence, assignment lifetimes and conservative per-target pacing."""

from collections import OrderedDict
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import math

from .control import Owner, Plan


def iso(seconds):
    return datetime.fromtimestamp(int(seconds), timezone.utc).isoformat(timespec="microseconds")


@dataclass
class Target:
    requested: bool
    state: str = "pending"
    last_attempt: float = 0
    last_ok: float = 0
    last_status: float = 0
    misses: int = 0
    access: str = ""
    blocked_until: float = 0
    standby_since: float = 0
    floods: int = 0
    failures: int = 0
    password_version: int | None = None
    has_password: bool = False
    invalid_password: bool = False
    awaiting_owner: bool = False

    def password_changed(self, owner):
        version = owner.envelope.get("ver", 0) if isinstance(owner.envelope, dict) else None
        if self.has_password != owner.has_password:
            self.access = ""
            self.has_password = owner.has_password
            if self.failures < 2:
                self.failures = 0
        if (
            owner.has_password
            and type(version) is int
            and 0 <= version < 2**32
            and version != self.password_version
        ):
            self.password_version = version
            self.failures = 0
            self.access = ""
            self.state = "pending"
        self.invalid_password = False


class Schedule:
    def __init__(self, settings, now):
        self.config = settings
        self.evidence = OrderedDict()
        self.cooldowns = OrderedDict()
        self.targets = {key: Target(False) for key in settings["targets"]}
        self.stopped = set()
        self.owner_generation = 0
        self.started = self.hold_from = now
        self.last_poll = self.first_claim = self.last_answer = 0
        self.plan = Plan()

    def refresh(self, plan, now):
        if plan.blocked(now) or self.plan.blocked(now):
            self.hold_from = now
        self.last_answer = now
        cfg = self.config
        keys = plan.targets(cfg["targets"], cfg["limit"], cfg["requests"])
        # Keep envelopes only for accepted, non-stopped, non-manual assignments.
        entries = {}
        for key in keys:
            if key in plan.nodes:
                entry = plan.nodes[key]
                if key in cfg["targets"]:
                    entry = replace(entry, envelope=None, has_password=False)
                elif key in self.stopped:
                    entry = replace(entry, envelope=None)
                entries[key] = entry
        self.plan = replace(plan, nodes=entries)
        self.targets = {
            key: self.targets.get(key, Target(key not in cfg["targets"])) for key in keys
        }
        for key, t in self.targets.items():
            if t.requested:
                t.awaiting_owner = False
                t.password_changed(self.plan.nodes[key])
            if plan.role(key) == "standby":
                t.standby_since = t.standby_since or now
            else:
                t.standby_since = 0

    def expire(self, now):
        if self.config["url"] and self.last_answer and now - self.last_answer > 1800:
            self.last_answer = 0
            self.plan.nodes.clear()
            self.targets = {k: v for k, v in self.targets.items() if not v.requested}

    def heard(self, key, radio, now, snr):
        if self.config["radio"] and radio != self.config["radio"]:
            return
        self.evidence[key] = (
            now,
            round(min(30, max(-30, snr)), 1)
            if isinstance(snr, (float, int)) and math.isfinite(snr)
            else None,
        )
        self.evidence.move_to_end(key)
        if len(self.evidence) > 512:
            self.evidence.popitem(last=False)

    def direct(self, key, now):
        return key in self.evidence and 0 <= now - self.evidence[key][0] <= 86400

    def claimed(self, now):
        self.first_claim = self.first_claim or now

    def waiting(self, now):
        if not self.config["url"]:
            return ""
        gate = self.plan.blocked(now)
        if gate:
            return gate
        # A stale owner list never authorizes an analyzer-selected transmission.
        if not self.last_answer or not 0 <= now - self.last_answer <= 1800:
            return "waiting for coordinator"
        if not self.first_claim or (
            self.last_answer <= self.first_claim and now - self.started < 1260
        ):
            return "waiting for assignment after claim"
        return ""

    def eligible(self, key, now):
        if (
            key not in self.targets
            or key in self.stopped
            or not self.direct(key, now)
            or self.waiting(now)
            or self.plan.role(key) == "excluded"
        ):
            return False
        t = self.targets[key]
        owner = self.plan.nodes.get(key, Owner())
        if t.requested and (
            t.awaiting_owner
            or not owner.requested
            or t.invalid_password
            or (owner.has_password and t.failures >= 2)
        ):
            return False
        return True

    def due(self, key, now):
        if not self.eligible(key, now):
            return False
        t = self.targets[key]
        owner = self.plan.nodes.get(key, Owner())
        window = self.plan.window(key)
        period = max(self.config["interval_minutes"] * 60, window)
        if now < max(t.blocked_until, t.last_attempt + period, self.cooldowns.get(key, 0)):
            return False
        if owner.role == "standby":
            if now - self.last_answer > 900:
                return False
            base = max(self.hold_from, owner.latest or t.standby_since)
            return now >= base + period + self.plan.grace * owner.rank
        return not owner.latest or now >= owner.latest + window

    def pick(self, now):
        if now - self.last_poll < 60:
            return None
        return min(
            (k for k in self.targets if self.due(k, now)),
            key=lambda k: self.targets[k].last_attempt,
            default=None,
        )

    def begin(self, key, now):
        t = self.targets[key]
        self.last_poll = t.last_attempt = now
        self.cooldowns[key] = now + max(self.plan.window(key), self.config["interval_minutes"] * 60)
        self.cooldowns.move_to_end(key)
        if len(self.cooldowns) > 512:
            self.cooldowns.popitem(last=False)
        if now - t.last_status >= self.config["status_hours"] * 3600:
            t.last_status = now
            return "status"
        return "telemetry"

    def finish(self, key, status, now, sample):
        t = self.targets[key]
        t.state = status if status != "send_failed" else "no_reply"
        if status == "ok" and sample:
            t.misses = 0
            # Guest success after envelope removal says nothing about the
            # rejected password. Keep that version latched until replacement.
            if t.has_password:
                t.failures = 0
            t.last_ok = now
            t.access = sample.get("access", "")
            t.floods = (
                t.floods + 1 if sample.get("flooded") or (sample.get("reply_hops") or 0) > 0 else 0
            )
            if sample.get("battery_mv") == 0 or t.floods >= 2:
                t.blocked_until = self.cooldowns[key] = now + 86400
        else:
            t.misses = min(t.misses + 1, 255)
            t.access = ""
            if t.requested and self.plan.nodes[key].has_password:
                if status == "login_failed":
                    t.failures += 1
                    # Beacon treats login_failed as a reason to retire the
                    # password. A single lost reply is not enough evidence.
                    if t.failures < 2:
                        t.state = "no_reply"
                elif status == "no_reply":
                    # The login succeeded; the subsequent data request timed out.
                    t.failures = 0

    def state(self, key, now):
        if key in self.stopped:
            return "admin_stop"
        if self.targets[key].failures >= 2:
            return "login_failed"
        if not self.direct(key, now):
            return "not_direct"
        return self.targets[key].state

    def claim_nodes(self, now):
        nodes = []
        for key, t in self.targets.items():
            if key in self.plan.excluded:
                continue
            owner = self.plan.nodes.get(key, Owner())
            item = dict(
                node_id=key,
                key="password" if t.requested and owner.has_password else "own",
                state=self.state(key, now),
                misses=t.misses,
            )
            if self.direct(key, now):
                item["reply_hops"] = 0
                if self.evidence[key][1] is not None:
                    item["snr"] = self.evidence[key][1]
            if t.requested:
                item["requested"] = True
            if t.access:
                item["access"] = t.access
            if t.last_attempt:
                item["last_attempt"] = iso(t.last_attempt)
            if t.last_ok:
                item["last_ok"] = iso(t.last_ok)
            nodes.append(item)
        return nodes
