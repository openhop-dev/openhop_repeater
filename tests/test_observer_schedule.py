from repeater.observer_polling import control, settings
from repeater.observer_polling.schedule import Schedule

A, B = "aa" * 32, "bb" * 32
NOW = 1800000000


def make(**overrides):
    return Schedule(settings.parse({"targets": [A], **overrides}), NOW)


def test_direct_on_selected_radio_only_and_bounded_interval():
    s = make(radio="r1", targets=[A, B])
    assert s.pick(NOW) is None
    s.heard(A, "r0", NOW, 3)
    assert s.pick(NOW) is None
    s.heard(A, "r1", NOW, 3)
    assert s.pick(NOW) == A
    assert s.begin(A, NOW) == "status"
    s.finish(A, "ok", NOW, {"battery_mv": 4000, "access": "guest"})
    s.heard(B, "r1", NOW, 4)
    assert s.pick(NOW + 59) is None
    assert s.pick(NOW + 60) == B
    s.begin(B, NOW + 60)
    s.finish(B, "ok", NOW + 60, {"battery_mv": 0})
    assert s.pick(NOW + 3599) is None
    assert s.pick(NOW + 3600) == A
    assert s.begin(A, NOW + 3600) == "telemetry"
    assert not s.direct(A, NOW + 86401)
    assert s.pick(NOW + 86401) is None


def test_auto_prefers_recent_links_and_sticks_to_close_successes_until_a_miss():
    s = make()
    s.heard(A, "north", NOW - 7200, 12)
    s.heard(A, "south", NOW, 3)
    assert s.radio_for(A, NOW) == "south"
    s.begin(A, NOW, radio="south")
    s.finish(A, "ok", NOW + 2, {"battery_mv": 4000})
    s.heard(A, "north", NOW + 5, 4)
    assert s.radio_for(A, NOW + 3600) == "south"
    s.heard(A, "north", NOW + 3601, 10)
    assert s.radio_for(A, NOW + 3601) == "north"
    s.begin(A, NOW + 3601, radio="north")
    s.finish(A, "no_reply", NOW + 3615, None)
    assert s.pick(NOW + 3680) is None
    assert s.pick(NOW + 7201) == A
    assert s.radio_for(A, NOW + 7201) == "south"
    assert s.radio_for(A, NOW + 86401) == "north"
    assert s.radio_for(A, NOW + 90002) is None


def test_auto_is_per_target_with_unknown_snr_and_out_of_order_history():
    s = make(targets=[A, B])
    s.heard(A, "left", NOW - 1, 0)
    s.heard(A, "left", NOW - 30, -20)  # late startup readback
    s.heard(A, "right", NOW, float("nan"))
    s.heard(B, "right", NOW - 86401, 8)
    assert s.radio_for(A, NOW) == "left"
    assert s.claim_nodes(NOW)[0]["snr"] == 0
    assert s.radio_for(B, NOW) is None
    assert not s.direct(B, NOW)


def test_coordinated_hold_exclusion_standby_and_expiry():
    s = make(url="https://test.example", requests=True)
    for key in (A, B):
        s.heard(key, "", NOW, 3)
    assert s.pick(NOW) is None
    plan = control.Plan(
        nodes={A: control.Owner("excluded"), B: control.Owner("standby", requested=True)},
        direct=1800,
        grace=600,
    )
    s.refresh(plan, NOW)
    assert s.pick(NOW) is None
    s.claimed(NOW)
    assert s.pick(NOW + 1) is None
    for delta in [600, 1200, 1800, 2400]:
        s.refresh(plan, NOW + delta)
        assert s.pick(NOW + delta) is None
    s.refresh(plan, NOW + 4200)
    assert s.pick(NOW + 4200) == B
    s.expire(NOW + 6001)
    assert B not in s.targets and s.pick(NOW + 6001) is None
    assert not s.plan.nodes


def test_guest_login_silence_is_not_a_credential_failure_even_after_repeated_misses():
    for requested in (False, True):
        s = make(url="https://test.example", requests=True, targets=[] if requested else [A])
        plan = control.Plan(nodes={A: control.Owner(requested=requested)})
        s.heard(A, "east", NOW, -2)
        s.claimed(NOW)
        for index in range(4):
            at = NOW + 1 + index * 3600
            s.refresh(plan, at)
            assert s.pick(at) == A
            s.begin(A, at, radio="east")
            s.finish(A, "login_timeout", at + 10, None)
            (row,) = s.claim_nodes(at + 10)
            assert row["state"] == "no_reply"
            assert row["key"] == "own" and row["misses"] == index + 1
            assert s.state(A, at + 10) == "login_timeout"
            assert bool(row.get("requested")) is requested
            assert s.pick(at + 11) is None


def test_envelope_version_latch_and_paused_plan():
    s = make(url="https://test.example", requests=True, targets=[])
    entry = control.Owner(requested=True, has_password=True, envelope={"ver": 2})
    p = control.Plan(nodes={A: entry})
    s.refresh(p, NOW)
    s.heard(A, "", NOW, 4)
    s.claimed(NOW)
    s.refresh(p, NOW + 1)
    assert s.pick(NOW + 2) == A
    for t in [NOW + 3, NOW + 3604]:
        s.begin(A, t)
        s.finish(A, "login_timeout", t, None)
    s.refresh(p, NOW + 7205)
    assert s.pick(NOW + 7205) is None
    entry.envelope = {"ver": 3}
    s.refresh(p, NOW + 7206)
    assert s.pick(NOW + 7206) == A
    p.gate = "paused"
    s.refresh(p, NOW + 7206)
    assert s.pick(NOW + 7206) is None
    p.gate = ""
    s.refresh(control.Plan(), NOW + 7210)
    assert not s.targets


def envelope_schedule():
    s = make(url="https://test.example", requests=True, targets=[])
    p = control.Plan(
        nodes={A: control.Owner(requested=True, has_password=True, envelope={"ver": 7})}
    )
    s.heard(A, "", NOW, 4)
    s.claimed(NOW)
    s.refresh(p, NOW + 1)
    return s, p


def test_envelope_claim_waits_for_two_unanswered_logins():
    s, p = envelope_schedule()
    for index, expected in enumerate(("no_reply", "login_failed")):
        at = NOW + 2 + index * 3600
        s.refresh(p, at)
        assert s.pick(at) == A
        s.begin(A, at)
        s.finish(A, "login_timeout", at, None)
        (row,) = s.claim_nodes(at)
        assert row["state"] == expected and row["misses"] == index + 1
        assert s.state(A, at) == ("login_timeout" if index == 0 else "password_paused")
        assert s.eligible(A, at) == (index == 0)


def test_success_without_password_does_not_rehabilitate_a_refused_version():
    s, p = envelope_schedule()
    for at in (NOW + 2, NOW + 3602):
        s.refresh(p, at)
        s.begin(A, at)
        s.finish(A, "login_timeout", at, None)
    guest = control.Plan(nodes={A: control.Owner(requested=True)})
    at = NOW + 7202
    s.refresh(guest, at)
    assert s.pick(at) == A
    s.begin(A, at)
    s.finish(A, "ok", at, {"access": "guest", "battery_mv": 4100})
    assert s.state(A, at) == "ok"
    assert s.targets[A].last_ok == at and s.claim_nodes(at)[0]["state"] == "login_failed"
    at += 3600
    s.refresh(p, at)
    assert not s.eligible(A, at) and s.claim_nodes(at)[0]["state"] == "login_failed"
    p.nodes[A].envelope = {"ver": 8}
    s.refresh(p, at + 1)
    assert s.pick(at + 1) == A and s.claim_nodes(at + 1)[0]["state"] == "pending"
    assert "access" not in s.claim_nodes(at + 1)[0]


def test_answered_login_breaks_the_failure_streak_even_when_data_times_out():
    s, p = envelope_schedule()
    for index, result in enumerate(("login_timeout", "no_reply", "login_timeout")):
        at = NOW + 2 + 3600 * index
        s.refresh(p, at)
        s.begin(A, at)
        s.finish(A, result, at, None)
    assert s.eligible(A, at) and s.claim_nodes(at)[0]["state"] == "no_reply"
