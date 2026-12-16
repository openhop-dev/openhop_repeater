"""Offline observer wire contracts; no broker, radio, or reference sources needed."""

import json
import os

import pytest
from nacl.signing import VerifyKey
from openhop_core.protocol import CryptoUtils, LocalIdentity

from repeater import __version__
from repeater.observer_polling import wire

NOW = 1_700_000_000.125
STAMP = "2023-11-14T22:13:20.125000+00:00"


def observer():
    # Real repeater keys use MeshCore's expanded form, not seed || public.
    return LocalIdentity(CryptoUtils.ed25519_expand_seed_to_meshcore_64(os.urandom(32)))


def verify(public_key, signature, line):
    VerifyKey(bytes.fromhex(public_key)).verify(line.encode("ascii"), bytes.fromhex(signature))


def test_binding_proves_both_identities_over_one_message():
    node, device = observer(), LocalIdentity()
    public, poll = node.get_public_key().hex(), device.get_public_key().hex()
    message = wire.binding(node, device, "North", NOW)
    assert message == {
        "v": 1,
        "origin": "North",
        "origin_id": public.upper(),
        "timestamp": STAMP,
        "plugin": f"openhop_repeater/{__version__}",
        "poll_key": poll,
        "poll_key_sig": message["poll_key_sig"],
        "sig": message["sig"],
    }
    line = f"corescope-poll-key/v1|{public}|{poll}|{STAMP}"
    verify(public, message["sig"], line)
    verify(poll, message["poll_key_sig"], line)


@pytest.mark.parametrize("which", ["observer", "device"])
def test_reject_unverified_signatures(monkeypatch, which):
    node, device = observer(), LocalIdentity()
    key = node if which == "observer" else device
    monkeypatch.setattr(key, "sign", lambda _: bytes(64))
    with pytest.raises(ValueError, match="signature"):
        wire.binding(node, device, "North", NOW)


def test_separate_device_key_required():
    node = observer()
    with pytest.raises(ValueError, match="poll_key"):
        wire.binding(node, node, "North", NOW)


def assert_size_limit(build, limit):
    overhead = len(json.dumps(build(""), separators=(",", ":")).encode())
    name = "x" * (limit - overhead)
    build(name)
    with pytest.raises(ValueError, match="size"):
        build(name + "x")


def test_binding_size_includes_signatures():
    node, device = observer(), LocalIdentity()
    assert_size_limit(lambda origin: wire.binding(node, device, origin, NOW), 1184)


FIRST = "ab" * 32
SECOND = "fe" * 32
POLL = LocalIdentity().get_public_key().hex()


def claim(node, nodes, *, origin="North", **changes):
    opts = {
        "poll_url": "https://Example.TEST:443/control",
        "poll_key": POLL,
        "accepts_requests": True,
        "max_slots": 5,
        "poll_interval": 60,
        "policy_version": "rev1",
    }
    return wire.claim(node, origin, NOW, nodes=nodes, **(opts | changes))


def test_signed_claim_uses_sorted_unique_ids_and_only_public_fields():
    node = observer()
    public = node.get_public_key().hex()
    targets = [
        {"node_id": SECOND, "state": "pending", "misses": 0, "key": "own", "requested": False},
        {
            "node_id": FIRST.upper(),
            "state": "ok",
            "misses": 2,
            "key": "password",
            "access": "read_only",
            "requested": True,
            "snr": 9.25,
            "last_attempt": STAMP,
            "last_ok": STAMP,
            "pw": {"private": True},
            "via": "ignore",
            "debug": True,
        },
    ]
    msg = claim(node, targets)
    assert next(reversed(msg)) == "sig"
    assert msg == {
        "v": 2,
        "origin": "North",
        "origin_id": public.upper(),
        "timestamp": STAMP,
        "plugin": f"openhop_repeater/{__version__}",
        "policy_version": "rev1",
        "community": True,
        "accepts_requests": True,
        "request_slots": 3,
        "max_slots": 5,
        "poll_interval": 60,
        "poll_url": "example.test:443",
        "poll_key": POLL,
        "sig": msg["sig"],
        "nodes": [
            {
                "node_id": FIRST,
                "reply_hops": 0,
                "via": None,
                "snr": 9.2,
                "state": "ok",
                "misses": 2,
                "key": "password",
                "access": "read_only",
                "requested": True,
                "last_attempt": STAMP,
                "last_ok": STAMP,
            },
            {
                "node_id": SECOND,
                "reply_hops": 0,
                "via": None,
                "snr": None,
                "state": "pending",
                "misses": 0,
                "key": "own",
                "last_attempt": None,
                "last_ok": None,
            },
        ],
    }
    assert targets[0]["node_id"] == SECOND
    verify(
        public,
        msg["sig"],
        (
            f"corescope-claim/v2|{public}|example.test:443|{STAMP}|true|true|3|5|{POLL}|"
            f"{FIRST}:ok:2:1:password:read_only,{SECOND}:pending:0:0:own:"
        ),
    )


def test_claim_seats_withdrawal_and_size_bound():
    node = observer()
    msg = claim(node, [], accepts_requests=False)
    public = node.get_public_key().hex()
    verify(
        public,
        msg["sig"],
        f"corescope-claim/v2|{public}|example.test:443|{STAMP}|true|false|0|5|{POLL}|",
    )
    assert msg["request_slots"] == 0
    assert claim(node, [], max_slots=8)["request_slots"] == 8
    full = [
        {"node_id": f"{n:064x}", "state": "not_direct", "key": "own", "misses": 255}
        for n in range(8)
    ]
    assert claim(node, full, max_slots=1)["request_slots"] == 0
    assert_size_limit(lambda origin: claim(node, full, origin=origin), 3648)


@pytest.mark.parametrize(
    "changes",
    [
        {"node_id": "a" * 63},
        {"state": "ok:1"},
        {"key": "shared"},
        {"access": "unknown"},
        {"misses": True},
        {"misses": 256},
        {"misses": -1},
        {"requested": 1},
        {"last_attempt": "yesterday"},
        {"last_ok": "2023-02-30T00:00:00Z"},
        {"snr": float("nan")},
        {"snr": True},
    ],
)
def test_invalid_target_is_not_signed(changes):
    target = {"node_id": FIRST, "key": "own", "state": "ok", "misses": 0}
    with pytest.raises(ValueError):
        claim(observer(), [target | changes])


def test_reject_duplicate_or_too_many_targets():
    target = {"node_id": FIRST, "key": "own", "state": "ok", "misses": 0}
    with pytest.raises(ValueError):
        claim(observer(), [target, target | {"node_id": FIRST.upper()}])
    with pytest.raises(ValueError):
        claim(observer(), [target | {"node_id": f"{n:064x}"} for n in range(9)])


@pytest.mark.parametrize(
    "changes",
    [
        {"poll_url": ""},
        {"poll_url": "https://bad_host"},
        {"poll_url": "https://user@host"},
        {"poll_url": "http://example.test"},
        {"accepts_requests": "false"},
        {"max_slots": True},
        {"max_slots": 0},
        {"max_slots": 9},
        {"poll_interval": 10},
        {"poll_key": "ab"},
        {"policy_version": {"extra": "not public"}},
    ],
)
def test_no_claim_on_malformed_envelope_fields(changes):
    with pytest.raises(ValueError):
        claim(observer(), [], **changes)


@pytest.mark.parametrize("timestamp", [float("nan"), float("inf"), True, "bad"])
def test_bad_epoch_not_sent(timestamp):
    """Only finite epoch seconds can name an envelope."""
    with pytest.raises(ValueError):
        wire.binding(observer(), LocalIdentity(), "North", timestamp)


def test_missing_signature_cannot_return_a_binding(monkeypatch):
    node = observer()
    monkeypatch.setattr(node, "sign", lambda _: None)
    with pytest.raises(ValueError, match="signature"):
        wire.binding(node, LocalIdentity(), "North", NOW)


def test_claim_version_uses_at_most_fifteen_utf8_bytes():
    node = observer()
    assert claim(node, [], policy_version="α" * 9)["policy_version"] == "α" * 7
    assert claim(node, [], policy_version="v" * 20)["policy_version"] == "v" * 15


def test_no_nested_origin_data_or_identity_reuse():
    node = observer()
    with pytest.raises(ValueError):
        claim(node, [], origin={"debug": "private"})
    with pytest.raises(ValueError):
        claim(node, [], poll_key=node.get_public_key().hex())


SAMPLED = "2023-11-14T22:13:19.000000+00:00"
SAMPLE = {
    "node_id": FIRST.upper(),
    "method": "telemetry",
    "sampled_at": "2023-11-14T22:13:19Z",
    "tag": 109,
    "packet_hash": "aabbccddeeff0011",
}


def test_telemetry_signature_binds_only_allowed_fields_at_wire_precision():
    node = observer()
    public = node.get_public_key().hex()
    sample = dict(
        SAMPLE,
        battery_mv=4220,
        snr=-9.25,
        rssi=-108,
        temperature_c=21.5,
        reply_hops=0,
        lpp="017401A6016700D7",
        requested=True,
        access="guest",
        key="password",
        source="fake",
        poll_key=FIRST,
        pw="ignored",
        latitude=48,
        poll_key_sig="ignored",
        debug={},
        stats={"last_snr": 1.0},
    )
    msg = wire.reading(node, "North", NOW, POLL, sample)
    assert next(reversed(msg)) == "sig"
    assert next(reversed(msg["readings"][0])) == "requested"
    assert msg == {
        "v": 2,
        "origin": "North",
        "origin_id": public.upper(),
        "timestamp": STAMP,
        "plugin": f"openhop_repeater/{__version__}",
        "sig": msg["sig"],
        "readings": [
            {
                "node_id": FIRST,
                "method": "telemetry",
                "source": "poll",
                "sampled_at": SAMPLED,
                "battery_mv": 4220,
                "reply_hops": 0,
                "temperature_c": 21.5,
                "snr": -9.2,
                "rssi": -108,
                "lpp": "017401a6016700d7",
                "tag": 109,
                "packet_hash": "AABBCCDDEEFF0011",
                "poll_key": POLL,
                "access": "guest",
                "key": "password",
                "requested": True,
            }
        ],
    }
    verify(
        public,
        msg["sig"],
        (
            f"corescope-reading/v2|2|{public}|{STAMP}|{FIRST}|telemetry|{SAMPLED}|4220|215|"
            f"-92|-108|0|109|aabbccddeeff0011|017401a6016700d7||1|{POLL}|guest|password"
        ),
    )
    assert sample["poll_key"] == FIRST


GPS = "0388" + "be" * 9


def test_only_explicit_gps_consent_includes_position_and_redaction_precedes_signing():
    node = observer()
    public = node.get_public_key().hex()
    # Humidity (type 104) occupies ONE byte. A two-byte skip can leak a GPS record.
    sample = dict(SAMPLE, lpp="026864" + GPS + "0167fffc" + GPS, temperature_c=-0.4)
    msg = wire.reading(node, "North", NOW, POLL, sample)
    row = msg["readings"][0]
    assert row["lpp"] == "0268640167fffc"
    assert row["requested"] is False
    assert {"reply_hops", "access", "key", "battery_mv"}.isdisjoint(row)
    verify(
        public,
        msg["sig"],
        (
            f"corescope-reading/v2|2|{public}|{STAMP}|{FIRST}|telemetry|{SAMPLED}||-4||||"
            f"109|aabbccddeeff0011|0268640167fffc||0|{POLL}||"
        ),
    )
    unfiltered = wire.reading(node, "North", NOW, POLL, sample, gps=True)
    assert unfiltered["readings"][0]["lpp"] == "026864" + GPS + "0167fffc" + GPS
    assert unfiltered["sig"] != msg["sig"]


@pytest.mark.parametrize("suffix", ["01ff" + GPS, "00" + GPS, "0288ff", "01f0" + GPS, "0167", "01"])
def test_unknown_or_truncated_lpp_never_resumes_guessing(suffix):
    sample = dict(SAMPLE, lpp="017401a6" + suffix)
    msg = wire.reading(observer(), "North", NOW, POLL, sample)
    assert msg["readings"][0]["lpp"] == "017401a6"


def test_status_preserves_zero_and_signs_only_sorted_status_fields():
    node = observer()
    public = node.get_public_key().hex()
    stats = {"uptime_secs": 0, "last_snr": -1.25, "last_rssi": -87, "vendor": "private"}
    sample = dict(
        SAMPLE,
        method="status",
        stats=stats,
        snr=55,
        battery_mv=0,
        lpp=GPS,
        access="read_write",
        key="own",
        rssi=-100,
        reply_hops=1,
    )
    msg = wire.reading(node, "North", NOW, POLL, sample, gps=True)
    stats.clear()
    row = msg["readings"][0]
    assert row["stats"] == {"last_rssi": -87, "last_snr": -1.25, "uptime_secs": 0}
    assert row["battery_mv"] == 0 and row["snr"] == 30.0
    assert "lpp" not in row
    verify(
        public,
        msg["sig"],
        (
            f"corescope-reading/v2|2|{public}|{STAMP}|{FIRST}|status|{SAMPLED}|0||300|-100|1|"
            f"109|aabbccddeeff0011||last_rssi=-87,last_snr=-125,uptime_secs=0|0|{POLL}|read_write|own"
        ),
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"method": "unknown"},
        {"node_id": FIRST + "x"},
        {"sampled_at": "2024-03-01"},
        {"packet_hash": "aa" * 9},
        {"packet_hash": "fx" * 8},
        {"packet_hash": None},
        {"tag": True},
        {"tag": 2**32},
        {"tag": -1},
        {"battery_mv": 0.2},
        {"battery_mv": -1},
        {"temperature_c": float("inf")},
        {"temperature_c": -10000},
        {"snr": float("nan")},
        {"reply_hops": -1},
        {"reply_hops": True},
        {"rssi": "-90"},
        {"requested": 1},
        {"access": "guest"},
        {"key": "own"},
        {"access": "guest", "key": "shared"},
        {"access": "unknown", "key": "own"},
        {"method": "status", "stats": []},
        {"method": "status", "stats": {"uptime_secs": False}},
        {"method": "status", "stats": {"last_snr": 10000}},
        {"method": "status", "stats": {"last_rssi": "bad"}},
    ],
)
def test_invalid_samples_never_signed(changes):
    with pytest.raises(ValueError):
        wire.reading(observer(), "North", NOW, POLL, SAMPLE | changes)


@pytest.mark.parametrize("gps", [True, False])
@pytest.mark.parametrize("lpp", ["aa" * 161, "0", "01 74 01 a6", "zz", 4])
def test_lpp_shape_and_length_are_checked_even_with_gps_enabled(gps, lpp):
    with pytest.raises(ValueError):
        wire.reading(observer(), "North", NOW, POLL, dict(SAMPLE, lpp=lpp), gps=gps)


def test_sampled_at_keeps_fractional_seconds_and_rejects_bad_utc_offsets():
    node = observer()
    sample = dict(SAMPLE, sampled_at="2023-11-14T21:13:20.12-01:00")
    row = wire.reading(node, "North", NOW, POLL, sample)["readings"][0]
    assert row["sampled_at"] == "2023-11-14T22:13:20.120000+00:00"
    sample["sampled_at"] = "2023-11-14T22:13:20+00:61"
    with pytest.raises(ValueError):
        wire.reading(node, "North", NOW, POLL, sample)


def test_exact_lpp_size_and_compact_reading_size():
    node = observer()
    sample = dict(SAMPLE, lpp="017401a6" * 40)
    msg = wire.reading(node, "North", NOW, POLL, sample)
    assert msg["readings"][0]["lpp"] == sample["lpp"]
    assert_size_limit(lambda origin: wire.reading(node, origin, NOW, POLL, sample), 1800)


def test_claim_preserves_protocol_safety_stop_state():
    node = observer()
    target = {"node_id": FIRST, "key": "own", "state": "admin_stop", "misses": 1}
    message = claim(node, [target])
    assert message["nodes"][0]["state"] == "admin_stop"
