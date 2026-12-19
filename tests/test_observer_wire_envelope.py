"""Synthetic Beacon envelope interoperability cases, generated off-line.

The firmware's test/test_poll_pw_envelope/gen_vectors.py (seal_block) is
only a development oracle. These freshly generated cases use counting bytes
0..31 for the observer seed, 32..63 for the ephemeral seed, and target ab*32.
"""

import pytest
from openhop_core.protocol import CryptoUtils, LocalIdentity

from repeater.observer_polling import wire

TARGET = "ab" * 32
EPK = "29acbae141bccaf0b22e1a94d34d0bc7361e526d0bfe12c89794bc9322966dd7"


def synthetic_observer():
    expanded = CryptoUtils.ed25519_expand_seed_to_meshcore_64(bytes(range(32)))
    return LocalIdentity(expanded)


ONE = {
    "epk": EPK,
    "ct": "c5beb6bb00bf22e6eded0c423b86f901",
    "tag": "d33f1fe78580244605f38d57971a9a126029c462872d5e57ae1e8430f4e0efc4",
}
FULL = {
    "epk": EPK,
    "ct": "f586f2482b80754a6c515301c9c3433e",
    "tag": "dee525ef241a3eb35229507b38b94d3ee6088048afbad50e73a2020b25537279",
    "ver": 4294967295,
}


def test_one_to_fifteen_nonzero_bytes_and_full_unsigned_version():
    node = synthetic_observer()
    assert wire.open_password(node, TARGET, ONE) == bytes([255])
    assert wire.open_password(node, TARGET, dict(ONE, ver=0)) == bytes([255])
    assert wire.open_password(node, TARGET.upper(), FULL) == bytes(range(1, 16))
    assert wire.open_password(LocalIdentity(bytes(range(32))), TARGET, FULL) == bytes(range(1, 16))


def test_authentication_binds_target_observer_version_and_entire_tag_before_aes(monkeypatch):
    node = synthetic_observer()
    mutated_tag = (int(ONE["tag"], 16) ^ 1).to_bytes(32, "big").hex()
    mutated_ct = (int(ONE["ct"], 16) ^ 1).to_bytes(16, "big").hex()
    monkeypatch.setattr(
        "Crypto.Cipher.AES.new", lambda *_: pytest.fail("unauthenticated decryption")
    )
    for identity, target, envelope in [
        (node, "ac" * 32, ONE),
        (LocalIdentity(), TARGET, ONE),
        (node, TARGET, dict(ONE, ver=1)),
        (node, TARGET, dict(ONE, tag=mutated_tag)),
        (node, TARGET, dict(ONE, ct=mutated_ct)),
        (node, TARGET, dict(ONE, epk=LocalIdentity().get_public_key().hex())),
    ]:
        with pytest.raises(ValueError):
            wire.open_password(identity, target, envelope)


@pytest.mark.parametrize(
    "block",
    [
        {
            "ct": "e587a66e4f947657107de58ac3505bcc",
            "tag": "3f0bbdd9b5f25eb7ea6b96dd31c0301b7d3b5a70f643c097e0b774f3d398488f",
            "ver": 15,
        },
        {
            "ct": "9eb753bc2e4242afc2689e0f81179683",
            "tag": "ed0056676d5ac76f9fac060fee490f7360215ef4fbb5d8366b24204e29033d26",
            "ver": 15,
        },
        {
            "ct": "19f64351c3b9478f684c7e4c82c6dbd1",
            "tag": "cb76867b01f0a9bdac68ad2faf9aaf3f04017d045b74b60d4da908224a85a80f",
            "ver": 15,
        },
    ],
    ids=["empty", "unterminated", "nonzero-padding"],
)
def test_authenticated_block_still_requires_1_to_15_bytes_and_clean_padding(block):
    with pytest.raises(ValueError):
        wire.open_password(synthetic_observer(), TARGET, dict(block, epk=EPK))


@pytest.mark.parametrize(
    "changes",
    [
        {"epk": "00" * 32},
        {"epk": "01" + "00" * 31},
        {"epk": EPK + "00"},
        {"epk": "xx" * 32},
        {"ct": ONE["ct"] + "00"},
        {"ct": None},
        {"tag": ONE["tag"][:-2]},
        {"tag": " " + ONE["tag"]},
        {"ver": True},
        {"ver": "0"},
        {"ver": None},
        {"ver": 0.0},
        {"ver": -1},
        {"ver": 2**32},
    ],
)
def test_reject_invalid_fields_without_echoing_envelope(changes):
    with pytest.raises(ValueError) as exc:
        wire.open_password(synthetic_observer(), TARGET, ONE | changes)
    assert ONE["ct"] not in str(exc.value)


@pytest.mark.parametrize("envelope", [None, "invalid", [], {}])
def test_envelope_must_be_an_object_with_required_fields(envelope):
    with pytest.raises(ValueError):
        wire.open_password(synthetic_observer(), TARGET, envelope)


def test_refuse_zero_secret_before_key_derivation(monkeypatch):
    node = synthetic_observer()
    monkeypatch.setattr(wire.Identity, "calc_shared_secret", lambda *_: bytes(32))
    monkeypatch.setattr(wire.hmac, "digest", lambda *_: pytest.fail("derived from zero secret"))
    with pytest.raises(ValueError):
        wire.open_password(node, TARGET, ONE)
