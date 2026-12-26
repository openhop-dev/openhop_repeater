import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml
from openhop_core.protocol.constants import PAYLOAD_TYPE_GRP_TXT
from openhop_core.protocol.identity import LocalIdentity
from openhop_core.protocol.packet_builder import PacketBuilder

import repeater.policy_engine as policy_module
from repeater.policy_engine import PolicyEngine


class _DummyPacket:
    def __init__(
        self,
        payload=b"\x01\x02",
        path_hashes=None,
        transport_codes=None,
        payload_type=None,
    ):
        self.payload = bytearray(payload)
        self.transport_codes = transport_codes or [0, 0]
        self._path_hashes = path_hashes or []
        self._payload_type = payload_type

    def get_path_hashes_hex(self):
        return self._path_hashes

    def get_payload_type(self):
        return self._payload_type


def test_policy_engine_disabled_allows():
    engine = PolicyEngine({"enabled": False, "rules": []})
    pkt = _DummyPacket()

    decision = engine.evaluate(pkt, {"hop_count": 3})

    assert decision.action == "allow"
    assert decision.matched is False


def test_policy_engine_first_match_wins_drop():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "rules": [
                {
                    "id": 10,
                    "enabled": True,
                    "if": {"all": [{"field": "hop_count", "op": "greater_than", "value": 2}]},
                    "then": {"action": "drop"},
                },
                {
                    "id": 20,
                    "enabled": True,
                    "if": {"all": [{"field": "hop_count", "op": "greater_than", "value": 1}]},
                    "then": {"action": "allow"},
                },
            ],
        }
    )
    pkt = _DummyPacket()

    decision = engine.evaluate(pkt, {"hop_count": 3})

    assert decision.action == "drop"
    assert decision.matched is True
    assert decision.rule_id == 10


def test_policy_engine_default_action_applies_when_no_match():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "drop",
            "rules": [
                {
                    "id": 1,
                    "enabled": True,
                    "if": {"all": [{"field": "route_type", "op": "equals", "value": 1}]},
                    "then": {"action": "allow"},
                }
            ],
        }
    )
    pkt = _DummyPacket()

    decision = engine.evaluate(pkt, {"route_type": 2})

    assert decision.action == "drop"
    assert decision.matched is False


@pytest.mark.parametrize("group", ["all", "any"])
@pytest.mark.parametrize(
    "condition",
    [
        {"any": [{"field": "hop_count", "op": "equals", "value": 1}]},
        {},
        {"field": None},
        {"field": ""},
        {"field": 1},
    ],
)
def test_policy_engine_condition_without_valid_field_does_not_drop(group, condition):
    engine = PolicyEngine(
        {
            "enabled": True,
            "rules": [{"id": 2, "if": {group: [condition]}, "then": {"action": "drop"}}],
        }
    )

    decision = engine.evaluate(_DummyPacket(), {"hop_count": 2})

    assert decision.action == "allow"
    assert decision.matched is False


@pytest.mark.parametrize("group", ["all", "any"])
@pytest.mark.parametrize("conditions", [[], None, "not-a-list"])
def test_policy_engine_empty_or_invalid_condition_group_does_not_match(group, conditions):
    engine = PolicyEngine(
        {
            "enabled": True,
            "rules": [{"id": 3, "if": {group: conditions}, "then": {"action": "drop"}}],
        }
    )

    decision = engine.evaluate(_DummyPacket(), {"hop_count": 2})

    assert decision.action == "allow"
    assert decision.matched is False


@pytest.mark.parametrize(
    "if_block",
    [
        {
            "all": [{"field": "hop_count", "op": "equals", "value": 2}],
            "any": [{"field": "hop_count", "op": "equals", "value": 9}],
        },
        {
            "all": [{"field": "hop_count", "op": "equals", "value": 9}],
            "any": [{"field": "hop_count", "op": "equals", "value": 2}],
        },
        {
            "all": [],
            "any": [{"field": "hop_count", "op": "equals", "value": 2}],
        },
    ],
)
def test_policy_engine_rule_with_both_all_and_any_does_not_match(if_block):
    engine = PolicyEngine(
        {
            "enabled": True,
            "rules": [{"id": 4, "if": if_block, "then": {"action": "drop"}}],
        }
    )

    decision = engine.evaluate(_DummyPacket(), {"hop_count": 2})

    assert decision.action == "allow"
    assert decision.matched is False


def test_policy_engine_any_group_matches_when_one_condition_matches():
    engine = PolicyEngine(
        {
            "enabled": True,
            "rules": [
                {
                    "id": 5,
                    "if": {
                        "any": [
                            {"field": "hop_count", "op": "equals", "value": 9},
                            {"field": "hop_count", "op": "equals", "value": 2},
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )

    decision = engine.evaluate(_DummyPacket(), {"hop_count": 2})

    assert decision.action == "drop"
    assert decision.matched is True


def test_policy_engine_log_only_action_is_returned_when_rule_matches():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "rules": [
                {
                    "id": 11,
                    "enabled": True,
                    "if": {"all": [{"field": "route_type", "op": "equals", "value": 1}]},
                    "then": {"action": "log_only"},
                }
            ],
        }
    )
    pkt = _DummyPacket()

    decision = engine.evaluate(pkt, {"route_type": 1})

    assert decision.matched is True
    assert decision.action == "log_only"


def test_load_config_reads_sibling_policy_yaml(tmp_path):
    from repeater.config import load_config

    config_path = tmp_path / "config.yaml"
    policy_path = tmp_path / "policy.yaml"

    config_path.write_text(
        yaml.safe_dump(
            {
                "repeater": {
                    "node_name": "test",
                    "security": {
                        "max_clients": 1,
                        "admin_password": "a",
                        "guest_password": "g",
                        "allow_read_only": False,
                        "jwt_secret": "x",
                        "jwt_expiry_minutes": 60,
                    },
                },
                "radio": {"frequency": 869618000, "bandwidth": 62500},
            }
        ),
        encoding="utf-8",
    )

    policy_path.write_text(
        yaml.safe_dump(
            {
                "policy_engine": {
                    "enabled": True,
                    "default_action": "allow",
                    "rules": [
                        {
                            "id": 1,
                            "enabled": True,
                            "if": {
                                "all": [
                                    {
                                        "field": "hop_count",
                                        "op": "greater_than",
                                        "value": 4,
                                    }
                                ]
                            },
                            "then": {"action": "drop"},
                        }
                    ],
                }
            }
        ),
        encoding="utf-8",
    )

    with patch("repeater.config._load_or_create_identity_key", return_value=b"k" * 32):
        cfg = load_config(str(config_path))

    assert cfg["policy_engine"]["enabled"] is True
    assert len(cfg["policy_engine"]["rules"]) == 1
    assert cfg["policy_file_path"].endswith("policy.yaml")


def test_load_config_missing_policy_yaml_uses_safe_defaults(tmp_path):
    from repeater.config import load_config

    config_path = tmp_path / "config.yaml"
    config_path.write_text(
        yaml.safe_dump(
            {
                "repeater": {
                    "node_name": "test",
                    "security": {
                        "max_clients": 1,
                        "admin_password": "a",
                        "guest_password": "g",
                        "allow_read_only": False,
                        "jwt_secret": "x",
                        "jwt_expiry_minutes": 60,
                    },
                },
                "radio": {"frequency": 869618000, "bandwidth": 62500},
            }
        ),
        encoding="utf-8",
    )

    with patch("repeater.config._load_or_create_identity_key", return_value=b"k" * 32):
        cfg = load_config(str(config_path))

    assert cfg["policy_engine"]["enabled"] is False
    assert cfg["policy_engine"]["rules"] == []


def test_policy_engine_path_hash_intersects_group_object():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {
                "channel_hash_groups": {
                    "ops_channels": ["0x42", "0xAA"],
                }
            },
            "rules": [
                {
                    "id": 101,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "path_hashes",
                                "op": "intersects",
                                "value": "@channel_hash_groups.ops_channels",
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )
    pkt = _DummyPacket(path_hashes=["0x10", "0x42"])

    decision = engine.evaluate(pkt, {"hop_count": 2})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_in_operator_for_scalar_vs_group_list():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {"allow_modes": {"prod_modes": ["forward", "monitor"]}},
            "rules": [
                {
                    "id": 202,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "mode",
                                "op": "in",
                                "value": "@allow_modes.prod_modes",
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )
    pkt = _DummyPacket()

    decision = engine.evaluate(pkt, {"mode": "forward"})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_matches_decrypted_channel_message_body_from_policy_objects():
    channel_secret = (b"policy-channel-secret" + b"\x00" * 32)[:32].hex()
    packet = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="hello mesh from channel",
        sender_name="Alice",
        channels_config=[{"name": "ops", "secret": channel_secret}],
    )

    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {
                "channels": {
                    "ops": {
                        "secret": channel_secret,
                    }
                }
            },
            "rules": [
                {
                    "id": 303,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_message_body",
                                "op": "contains",
                                "value": "hello mesh",
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )

    decision = engine.evaluate(packet, {"payload_type": packet.get_payload_type()})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_matches_decrypted_channel_sender_from_policy_objects():
    channel_secret = (b"policy-channel-secret" + b"\x00" * 32)[:32].hex()
    packet = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="hello mesh from channel",
        sender_name="Alice",
        channels_config=[{"name": "ops", "secret": channel_secret}],
    )

    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {
                "channels": {
                    "ops": {
                        "secret": channel_secret,
                    }
                }
            },
            "rules": [
                {
                    "id": 304,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_sender",
                                "op": "equals",
                                "value": "Alice",
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )

    decision = engine.evaluate(packet, {"payload_type": packet.get_payload_type()})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_path_hashes_intersects_normalized_literal_list():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "rules": [
                {
                    "id": 404,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "path_hashes",
                                "op": "intersects",
                                "value": ["0x002A", "00AA"],
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )
    pkt = _DummyPacket(path_hashes=["002A", "00AA"])

    decision = engine.evaluate(pkt, {"hop_count": 2})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_path_hashes_do_not_match_different_byte_lengths():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "rules": [
                {
                    "id": 405,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "path_hashes",
                                "op": "contains",
                                "value": "0x42",
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )
    pkt = _DummyPacket(path_hashes=["0042"])

    decision = engine.evaluate(pkt, {"hop_count": 2})

    assert decision.matched is False
    assert decision.action == "allow"


def test_policy_engine_path_hashes_reject_mixed_literal_byte_lengths():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "rules": [
                {
                    "id": 406,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "path_hashes",
                                "op": "intersects",
                                "value": ["42", "0042"],
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )
    pkt = _DummyPacket(path_hashes=["42"])

    decision = engine.evaluate(pkt, {"hop_count": 2})

    assert decision.matched is False
    assert decision.action == "allow"


def test_policy_engine_channel_hash_in_group_object():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {
                "channel_hash_groups": {
                    "ops_channels": ["0x42", "0x99"],
                }
            },
            "rules": [
                {
                    "id": 407,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_hash",
                                "op": "in",
                                "value": "@channel_hash_groups.ops_channels",
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )
    pkt = _DummyPacket(payload=b"\x42\xaa\xbb\xcc", payload_type=PAYLOAD_TYPE_GRP_TXT)

    decision = engine.evaluate(pkt, {"hop_count": 2})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_channel_hash_rejects_oversized_literal():
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "rules": [
                {
                    "id": 408,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_hash",
                                "op": "equals",
                                "value": "0x8B3387E9C5CDE8000000000000000000",
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )
    pkt = _DummyPacket(payload=b"\x11\xaa\xbb\xcc", payload_type=PAYLOAD_TYPE_GRP_TXT)

    decision = engine.evaluate(pkt, {"hop_count": 2})

    assert decision.matched is False
    assert decision.action == "allow"


def test_policy_engine_channel_hash_accepts_full_secret_literal():
    public_secret = "8b3387e9c5cdea6ac9e5edbaa115cd72"
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "rules": [
                {
                    "id": 409,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_hash",
                                "op": "equals",
                                "value": public_secret,
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )
    # Derived hash for the secret above is 0x11.
    pkt = _DummyPacket(payload=b"\x11\xaa\xbb\xcc", payload_type=PAYLOAD_TYPE_GRP_TXT)

    decision = engine.evaluate(pkt, {"hop_count": 2})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_channel_decryptable_true_with_matching_secret():
    channel_secret = (b"policy-channel-secret" + b"\x00" * 32)[:32].hex()
    packet = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="decryptable test",
        sender_name="Alice",
        channels_config=[{"name": "ops", "secret": channel_secret}],
    )

    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {
                "channels": {
                    "ops": {
                        "secret": channel_secret,
                    }
                }
            },
            "rules": [
                {
                    "id": 410,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_decryptable",
                                "op": "equals",
                                "value": True,
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )

    decision = engine.evaluate(packet, {"payload_type": packet.get_payload_type()})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_channel_decryptable_false_with_non_matching_secret():
    packet_secret = (b"packet-channel-secret" + b"\x00" * 32)[:32].hex()
    wrong_secret = (b"wrong-channel-secret" + b"\x00" * 32)[:32].hex()
    packet = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="undecryptable test",
        sender_name="Alice",
        channels_config=[{"name": "ops", "secret": packet_secret}],
    )

    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {
                "channels": {
                    "ops": {
                        "secret": wrong_secret,
                    }
                }
            },
            "rules": [
                {
                    "id": 411,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_decryptable",
                                "op": "equals",
                                "value": False,
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )

    decision = engine.evaluate(packet, {"payload_type": packet.get_payload_type()})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_channel_decryptable_accepts_channels_list_with_psk():
    channel_secret = (b"policy-channel-secret" + b"\x00" * 32)[:32].hex()
    packet = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="list schema decryptable test",
        sender_name="Alice",
        channels_config=[{"name": "ops", "secret": channel_secret}],
    )

    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {
                "channels": [
                    {
                        "name": "ops",
                        "psk": channel_secret,
                    }
                ]
            },
            "rules": [
                {
                    "id": 412,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_decryptable",
                                "op": "equals",
                                "value": True,
                            }
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )

    decision = engine.evaluate(packet, {"payload_type": packet.get_payload_type()})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_channel_decryptable_uses_inline_channel_hash_secret_literal():
    channel_secret = (b"policy-channel-secret" + b"\x00" * 32)[:32].hex()
    packet = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="inline secret decryptable test",
        sender_name="Alice",
        channels_config=[{"name": "ops", "secret": channel_secret}],
    )

    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {"channels": {}},
            "rules": [
                {
                    "id": 413,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_hash",
                                "op": "equals",
                                "value": channel_secret,
                            },
                            {
                                "field": "channel_decryptable",
                                "op": "equals",
                                "value": True,
                            },
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )

    decision = engine.evaluate(packet, {"payload_type": packet.get_payload_type()})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_channel_decryptable_uses_channel_hash_group_secret():
    channel_secret = (b"policy-channel-secret" + b"\x00" * 32)[:32].hex()
    packet = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="group secret decryptable test",
        sender_name="Alice",
        channels_config=[{"name": "ops", "secret": channel_secret}],
    )

    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {
                "channels": {},
                "channel_hash_groups": {
                    "ops_channels": [channel_secret],
                },
            },
            "rules": [
                {
                    "id": 414,
                    "enabled": True,
                    "if": {
                        "all": [
                            {
                                "field": "channel_hash",
                                "op": "in",
                                "value": "@channel_hash_groups.ops_channels",
                            },
                            {
                                "field": "channel_decryptable",
                                "op": "equals",
                                "value": True,
                            },
                        ]
                    },
                    "then": {"action": "drop"},
                }
            ],
        }
    )

    decision = engine.evaluate(packet, {"payload_type": packet.get_payload_type()})

    assert decision.matched is True
    assert decision.action == "drop"


def test_policy_engine_decrypt_cache_does_not_leak_across_evaluations():
    # Regression for #520 (from PR #413): id() is reused once a packet is freed.
    channel_secret = (b"cache-secret" + b"\x00" * 32)[:32].hex()
    other_secret = (b"cache-other" + b"\x00" * 32)[:32].hex()
    decryptable = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="hello from cache test",
        sender_name="Alice",
        channels_config=[{"name": "ops", "secret": channel_secret}],
    )
    undecryptable = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="different payload",
        sender_name="Eve",
        channels_config=[{"name": "ops", "secret": other_secret}],
    )
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "objects": {"channels": {"ops": {"secret": channel_secret}}},
            "rules": [
                {
                    "id": 1,
                    "enabled": True,
                    "if": {"all": [{"field": "channel_sender", "op": "equals", "value": "Alice"}]},
                    "then": {"action": "drop"},
                }
            ],
        }
    )

    with patch("repeater.policy_engine.id", create=True, return_value=424242):
        first = engine.evaluate(undecryptable, {"payload_type": undecryptable.get_payload_type()})
        second = engine.evaluate(decryptable, {"payload_type": decryptable.get_payload_type()})

    assert first.matched is False
    assert second.matched is True
    assert second.action == "drop"


def _regex_matches(op, pattern, actual, field="channel_message_body"):
    condition = {"field": field, "op": op, "value": pattern}
    engine = PolicyEngine(
        {"enabled": True, "rules": [{"id": 1, "if": condition, "then": {"action": "drop"}}]}
    )
    return engine.evaluate(_DummyPacket(), {field: actual}).matched


@pytest.mark.parametrize(
    "pattern, actual, expected",
    [
        (r"\b(spam|test)\b", "a test message", True),
        (r"\b(spam|test)\b", "testing", False),
        (r"(?i)SPAM", "some spam", True),
        (r"^\d+", "42 is it", True),
        (r"^\d+", "is it 42", False),
        (r"^(ping|pong)$", "pong", True),
        (r"^(ping|pong)$", "pong!", False),
        (r"@bot.help", "hi @bot help", True),
    ],
)
def test_policy_engine_regex_operators(pattern, actual, expected):
    assert _regex_matches("matches_regex", pattern, actual) is expected
    assert _regex_matches("not_matches_regex", pattern, actual) is not expected


@pytest.mark.parametrize("op", ["matches_regex", "not_matches_regex"])
@pytest.mark.parametrize(
    "pattern, actual", [(r".*", None), (r"(", "("), (r"(", "x"), (None, "x"), (r"(?V1)a", "a")]
)
def test_policy_engine_regex_never_matches_without_value_or_valid_pattern(op, pattern, actual):
    assert _regex_matches(op, pattern, actual) is False


def test_policy_engine_regex_matches_any_list_element():
    hashes = ["FF", "A1"]
    assert _regex_matches("matches_regex", "^A[0-9]$", hashes, field="path_hashes") is True
    assert _regex_matches("not_matches_regex", "^A[0-9]$", hashes, field="path_hashes") is False


@pytest.mark.parametrize("op", ["matches_regex", "not_matches_regex"])
@pytest.mark.parametrize("invalid_first", [True, False])
def test_policy_regex_invalid_value_cannot_poison_valid_string_cache(op, invalid_first):
    invalid_rule = {
        "id": 1,
        "if": {"field": "channel_message_body", "op": op, "value": 123},
        "then": {"action": "drop"},
    }
    valid_rule = {
        "id": 2,
        "if": {"field": "channel_sender", "op": op, "value": "123"},
        "then": {"action": "drop"},
    }
    rules = [invalid_rule, valid_rule] if invalid_first else [valid_rule, invalid_rule]
    engine = PolicyEngine({"enabled": True, "rules": rules})
    valid_matches = invalid_first
    valid_text = "123" if valid_matches == (op == "matches_regex") else "other"
    invalid_text = "123" if op == "matches_regex" else "other"
    decision = engine.evaluate(
        _DummyPacket(), {"channel_sender": valid_text, "channel_message_body": invalid_text}
    )
    assert decision.matched is invalid_first
    assert decision.action == ("drop" if invalid_first else "allow")
    assert decision.rule_id == (2 if invalid_first else None)


@pytest.mark.parametrize("op", ["matches_regex", "not_matches_regex"])
def test_policy_regex_exhausted_list_budget_never_matches(monkeypatch, op):
    # The second element arrives after the condition's budget, without a timing-sensitive sleep.
    clock = iter([0.0, 0.0, 1.0])
    monkeypatch.setattr(policy_module, "monotonic", lambda: next(clock, 1.0), raising=False)
    values = ["B", "A"] if op == "matches_regex" else ["B", "B"]
    assert _regex_matches(op, "^A$", values, field="path_hashes") is False


@pytest.mark.parametrize("op", ["matches_regex", "not_matches_regex"])
def test_policy_regex_slow_input_is_bounded_and_later_rules_still_work(op):
    # Isolate the real matcher so a regression cannot hang the pytest process.
    code = r"""
import json
import sys
from time import monotonic
from types import SimpleNamespace
from repeater.policy_engine import PolicyEngine

op = sys.argv[1]
engine = PolicyEngine({"enabled": True, "rules": [
    {"id": 1, "if": {"field": "channel_message_body", "op": op, "value": "(a|aa)+$"}, "then": {"action": "drop"}},
    {"id": 2, "if": {"field": "hop_count", "op": "equals", "value": 1}, "then": {"action": "log_only"}},
]})
packet = SimpleNamespace()
context = {"channel_message_body": "a" * 80 + "!", "hop_count": 1}
started = monotonic()
first = engine.evaluate(packet, context)
second = engine.evaluate(packet, context)
elapsed = monotonic() - started
context["channel_message_body"] = "a" if op == "matches_regex" else "b"
after = engine.evaluate(packet, context)
print(json.dumps({"first": first.rule_id, "second": second.rule_id, "after": after.rule_id, "action": first.action, "elapsed": elapsed}))
"""
    try:
        result = subprocess.run(
            [sys.executable, "-c", code, op],
            cwd=Path(__file__).resolve().parents[1],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("Policy regex evaluation blocked instead of returning within its budget")
    data = json.loads(result.stdout)
    assert data["first"] == 2
    assert data["second"] == 2
    assert data["action"] == "log_only"
    assert data["after"] == 1, "a timeout must not disable the pattern for later messages"
    assert data["elapsed"] < 0.5
    assert result.stderr.count("timed out") == 1, "repeated timeouts must not flood the logs"


@pytest.mark.parametrize(
    "actual, expected, matched",
    [
        (["AA", "BB", "AA"], ["0xaa", "bb", "AA"], True),
        (["BB", "AA", "AA"], ["AA", "BB", "AA"], False),
        (["AA", "BB"], ["AA", "BB", "AA"], False),
        (["AA", "BB", "CC"], ["AA", "BB"], False),
        (["00AA", "00BB"], ["00aa", "0x00bb"], True),
        (["0000AA", "0000BB"], ["0000aa", "0000bb"], True),
        (["00AA"], ["AA"], False),
        ([], [], True),
        (["AA"], [], False),
    ],
)
def test_policy_engine_exact_ordered_path_uses_existing_list_equality(actual, expected, matched):
    engine = PolicyEngine(
        {
            "enabled": True,
            "rules": [
                {
                    "if": {"field": "path_hashes", "op": "equals", "value": expected},
                    "then": {"action": "drop"},
                }
            ],
        }
    )
    assert engine.evaluate(_DummyPacket(path_hashes=actual), {}).matched is matched
