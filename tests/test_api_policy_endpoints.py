from types import SimpleNamespace

import cherrypy
import yaml

from repeater.web.api_endpoints import APIEndpoints


def _make_api(config=None, config_path="/tmp/config.yaml", daemon=None):
    api = APIEndpoints.__new__(APIEndpoints)
    api.config = config or {}
    api.daemon_instance = daemon
    api.send_advert_func = None
    api.event_loop = None
    api.stats_getter = None
    api._config_path = config_path
    api.config_manager = None
    return api


def _set_request(monkeypatch, method="GET", payload=None):
    request = SimpleNamespace(method=method, params={}, json=payload or {})
    response = SimpleNamespace(headers={}, status=200)
    monkeypatch.setattr(cherrypy, "request", request, raising=False)
    monkeypatch.setattr(cherrypy, "response", response, raising=False)
    return request, response


def test_policy_get_returns_defaults_when_file_missing(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("repeater: {node_name: test}\n", encoding="utf-8")
    api = _make_api(config={}, config_path=str(cfg_path))

    _set_request(monkeypatch, method="GET")
    result = api.policy()

    assert result["success"] is True
    assert result["data"]["exists"] is False
    assert result["data"]["policy_engine"]["enabled"] is False
    assert result["data"]["policy_file"].endswith("policy.yaml")


def test_policy_post_saves_file_and_applies_runtime(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("repeater: {node_name: test}\n", encoding="utf-8")

    repeater_handler = SimpleNamespace(policy_engine=None)
    daemon = SimpleNamespace(repeater_handler=repeater_handler)
    api = _make_api(config={}, config_path=str(cfg_path), daemon=daemon)

    payload = {
        "policy_engine": {
            "enabled": True,
            "default_action": "allow",
            "rules": [
                {
                    "id": 10,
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
    _set_request(monkeypatch, method="POST", payload=payload)

    result = api.policy()

    assert result["success"] is True
    assert result["restart_required"] is False
    assert result["data"]["policy_engine"]["enabled"] is True

    policy_path = tmp_path / "policy.yaml"
    assert policy_path.exists()

    loaded = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    assert loaded["policy_engine"]["enabled"] is True
    assert len(loaded["policy_engine"]["rules"]) == 1

    assert api.config["policy_engine"]["enabled"] is True
    assert repeater_handler.policy_engine is not None


def test_policy_validate_returns_normalized_payload(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("repeater: {node_name: test}\n", encoding="utf-8")
    api = _make_api(config={}, config_path=str(cfg_path))

    payload = {
        "enabled": 1,
        "default_action": "allow",
        "rules": [{"id": 1, "enabled": True, "if": {"all": []}, "then": {"action": "drop"}}],
    }
    _set_request(monkeypatch, method="POST", payload=payload)

    result = api.policy_validate()

    assert result["success"] is True
    assert result["data"]["valid"] is True
    assert result["data"]["normalized"]["enabled"] is True
    assert result["data"]["effective"]["rule_count"] == 1


def test_policy_groups_create_and_add_channel_hash_entries(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("repeater: {node_name: test}\n", encoding="utf-8")
    api = _make_api(config={}, config_path=str(cfg_path))

    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "kind": "channel_hashes",
            "group_id": "ops_channels",
            "friendly_name": "Ops Channels",
            "description": "Operational channel hash group",
        },
    )
    group_create = api.policy_groups()
    assert group_create["success"] is True
    assert group_create["data"]["group"]["friendly_name"] == "Ops Channels"

    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "kind": "channel_hashes",
            "group_id": "ops_channels",
            "value": "0x9CD8FCF22A47333B591D96A2B848B73F",
            "friendly_name": "Ops Primary",
        },
    )
    entry_create = api.policy_group_entries()
    assert entry_create["success"] is True
    assert entry_create["data"]["entry"]["value"] == "0x9CD8FCF22A47333B591D96A2B848B73F"
    assert entry_create["data"]["entry"]["friendly_name"] == "Ops Primary"

    policy_path = tmp_path / "policy.yaml"
    loaded = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    groups = loaded["groups"]
    assert groups["channel_hashes"][0]["id"] == "ops_channels"
    assert (
        groups["channel_hashes"][0]["entries"][0]["value"] == "0x9CD8FCF22A47333B591D96A2B848B73F"
    )

    projected = loaded["policy_engine"]["objects"]["channel_hash_groups"]
    assert projected["ops_channels"] == ["0x9CD8FCF22A47333B591D96A2B848B73F"]


def test_policy_groups_delete_accepts_query_params(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("repeater: {node_name: test}\n", encoding="utf-8")
    api = _make_api(config={}, config_path=str(cfg_path))

    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "kind": "channel_hashes",
            "group_id": "ops_channels",
            "friendly_name": "Ops Channels",
        },
    )
    assert api.policy_groups()["success"] is True

    request, _ = _set_request(monkeypatch, method="DELETE", payload={})
    request.params = {"kind": "channel_hashes", "group_id": "ops_channels"}

    result = api.policy_groups()

    assert result["success"] is True
    assert result["data"]["group_id"] == "ops_channels"


def test_policy_groups_create_and_add_pubkey_entries(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("repeater: {node_name: test}\n", encoding="utf-8")
    api = _make_api(config={}, config_path=str(cfg_path))

    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "kind": "pubkeys",
            "group_id": "trusted_relays",
            "friendly_name": "Trusted Relays",
        },
    )
    group_create = api.policy_groups()
    assert group_create["success"] is True

    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "kind": "pubkeys",
            "group_id": "trusted_relays",
            "value": "aabbccdd",
            "friendly_name": "Relay Alpha",
        },
    )
    entry_create = api.policy_group_entries()
    assert entry_create["success"] is True
    assert entry_create["data"]["entry"]["value"] == "0xaabbccdd"
    assert entry_create["data"]["entry"]["friendly_name"] == "Relay Alpha"

    _set_request(monkeypatch, method="GET")
    policy_get = api.policy()
    assert policy_get["success"] is True
    pubkey_groups = policy_get["data"]["groups"]["pubkeys"]
    assert len(pubkey_groups) == 1
    assert pubkey_groups[0]["friendly_name"] == "Trusted Relays"
    assert pubkey_groups[0]["entries"][0]["friendly_name"] == "Relay Alpha"


def test_policy_post_preserves_existing_groups(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("repeater: {node_name: test}\n", encoding="utf-8")
    api = _make_api(config={}, config_path=str(cfg_path))

    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "kind": "channel_hashes",
            "group_id": "group_one",
            "friendly_name": "Group One",
        },
    )
    create_group = api.policy_groups()
    assert create_group["success"] is True

    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "enabled": True,
            "default_action": "allow",
            "rules": [],
        },
    )
    update_policy = api.policy()
    assert update_policy["success"] is True
    assert update_policy["data"]["policy_engine"]["enabled"] is True
    assert len(update_policy["data"]["groups"]["channel_hashes"]) == 1


def test_policy_rejects_invalid_regex_without_saving(tmp_path, monkeypatch):
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text("repeater: {node_name: test}\n", encoding="utf-8")
    api = _make_api(config={}, config_path=str(cfg_path))

    def payload(pattern):
        condition = {
            "field": "channel_message_body",
            "op": "matches_regex",
            "value": pattern,
        }
        rule = {"id": 1, "name": "Spam", "if": {"all": [condition]}, "then": {"action": "drop"}}
        return {"policy_engine": {"enabled": True, "rules": [rule]}}

    _set_request(monkeypatch, method="POST", payload=payload("("))
    validated = api.policy_validate()
    assert validated["data"]["valid"] is False
    assert "Spam" in validated["data"]["error"]
    result = api.policy()
    assert result["success"] is False
    assert "invalid regular expression" in result["error"]
    assert not (tmp_path / "policy.yaml").exists()

    _set_request(monkeypatch, method="POST", payload=payload("spam|test"))
    assert api.policy_validate()["data"]["valid"] is True
    assert api.policy()["success"] is True
    saved = yaml.safe_load((tmp_path / "policy.yaml").read_text(encoding="utf-8"))
    assert saved["policy_engine"]["rules"][0]["if"]["all"][0]["op"] == "matches_regex"


def _preview_api(tmp_path, monkeypatch):
    import json
    from openhop_core.protocol.packet import Packet
    from repeater.data_acquisition.sqlite_handler import SQLiteHandler

    (tmp_path / "history").mkdir()
    history = SQLiteHandler(tmp_path / "history")
    now = 1_800_000_000
    for age, original, forwarded in [
        (30, ["01"], ["01", "FF"]),
        (60, ["01", "02"], ["01", "02", "FF"]),
        (7200, ["01", "02"], None),
    ]:
        packet = Packet()
        packet.header = (5 << 2) | 1
        packet.payload = bytearray.fromhex("11aabb")
        packet.payload_len = 3
        packet.set_path(bytes.fromhex("".join(forwarded or original)))
        history._connect().execute(
            "INSERT INTO packets(timestamp,type,route,length,transmitted,is_duplicate,rssi,snr,"
            "original_path,forwarded_path,raw_packet) VALUES (?,5,1,10,0,0,-100,5,?,?,?)",
            (
                now - age,
                json.dumps(original),
                json.dumps(forwarded) if forwarded else None,
                packet.write_to().hex(),
            ),
        )
    history._connect().execute(
        "INSERT INTO packets(timestamp,type,route,length,transmitted,is_duplicate) VALUES (?,5,1,10,0,0)",
        (now - 90,),
    )
    history._connect().commit()
    policy_path = tmp_path / "policy.yaml"
    policy_path.write_text("policy_engine: {enabled: false, rules: []}\n")
    config = {"policy_engine": {"enabled": False, "rules": []}}
    api = _make_api(
        config=config,
        config_path=str(tmp_path / "config.yaml"),
        daemon=SimpleNamespace(
            repeater_handler=SimpleNamespace(storage=SimpleNamespace(sqlite_handler=history)),
        ),
    )
    monkeypatch.setattr("repeater.web.api_endpoints.time.time", lambda: now)
    return api, history, policy_path


def test_policy_preview_counts_original_paths_without_saving_or_enabling(tmp_path, monkeypatch):
    api, history, policy = _preview_api(tmp_path, monkeypatch)
    before = policy.read_bytes(), policy.stat().st_mtime_ns
    rule = {
        "id": 1,
        "enabled": False,
        "if": {"all": [{"field": "hop_count", "op": "greater_than", "value": 1}]},
        "then": {"action": "drop"},
    }
    _set_request(monkeypatch, method="POST", payload={"rule": rule, "hours": 1})
    result = api.policy_preview()
    assert result["success"] is True
    data = result["data"]
    assert (data["total"], data["scanned"], data["checked"], data["matched"], data["skipped"]) == (
        3,
        3,
        2,
        1,
        1,
    )
    assert data["limited"] is False
    assert (policy.read_bytes(), policy.stat().st_mtime_ns) == before
    assert api.config["policy_engine"] == {"enabled": False, "rules": []}
    assert rule["enabled"] is False
    assert history._connect().execute("SELECT COUNT(*) FROM packets").fetchone()[0] == 4


def test_policy_preview_uses_unsaved_groups(tmp_path, monkeypatch):
    api, _, _ = _preview_api(tmp_path, monkeypatch)
    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "rule": {
                "if": {"field": "channel_hash", "op": "in", "value": "@channel_hash_groups.new"},
                "then": {"action": "drop"},
            },
            "groups": {
                "channel_hashes": [
                    {
                        "id": "new",
                        "friendly_name": "Draft",
                        "entries": [{"id": "one", "friendly_name": "One", "value": "0x11"}],
                    }
                ]
            },
            "hours": 1,
        },
    )
    data = api.policy_preview()["data"]
    assert (data["checked"], data["matched"]) == (2, 2)


def test_policy_preview_marks_row_cap_as_partial(tmp_path, monkeypatch):
    api, _, _ = _preview_api(tmp_path, monkeypatch)
    monkeypatch.setattr("repeater.web.policy_preview.MAX_PREVIEW_ROWS", 1)
    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "rule": {"if": {"field": "hop_count", "op": "greater_than", "value": 0}},
            "hours": 1,
        },
    )
    data = api.policy_preview()["data"]
    assert (data["total"], data["scanned"], data["checked"], data["matched"]) == (3, 1, 1, 1)
    assert data["limited"] is True and data["limit_reason"] == "row_limit"


def test_policy_preview_rejects_unrecorded_fields(tmp_path, monkeypatch):
    api, _, _ = _preview_api(tmp_path, monkeypatch)
    _set_request(
        monkeypatch,
        method="POST",
        payload={"rule": {"if": {"field": "mode", "value": "forward"}}, "hours": 1},
    )
    result = api.policy_preview()
    assert result["success"] is False
    assert "not recorded" in result["error"]


def test_policy_preview_stops_on_regex_timeout_without_reporting_a_false_match(
    tmp_path, monkeypatch
):
    from openhop_core.protocol.packet import Packet

    api, history, _ = _preview_api(tmp_path, monkeypatch)
    packet = Packet()
    packet.header = (5 << 2) | 1
    packet.payload = bytearray(b"\xaa" * 40 + b"\xff")
    packet.payload_len = len(packet.payload)
    packet.set_path(b"\x01")
    conn = history._connect()
    conn.execute(
        "UPDATE packets SET raw_packet=? WHERE timestamp=1800000000-30", (packet.write_to().hex(),)
    )
    conn.commit()
    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "rule": {
                "if": {"field": "payload_hex", "op": "not_matches_regex", "value": "(a|aa)+$"},
                "then": {"action": "drop"},
            },
            "hours": 1,
        },
    )
    data = api.policy_preview()["data"]
    assert (data["checked"], data["matched"], data["skipped"]) == (0, 0, 1)
    assert data["limited"] is True and data["limit_reason"] == "regex_timeout"


def test_policy_preview_time_budget_returns_explicit_partial_result(tmp_path, monkeypatch):
    api, _, _ = _preview_api(tmp_path, monkeypatch)
    monkeypatch.setattr("repeater.web.policy_preview.PREVIEW_SECONDS", 0)
    _set_request(
        monkeypatch,
        method="POST",
        payload={"rule": {"if": {"field": "hop_count", "value": 1}}, "hours": 1},
    )
    data = api.policy_preview()["data"]
    assert (data["total"], data["checked"], data["matched"]) == (3, 0, 0)
    assert data["limited"] is True and data["limit_reason"] == "time_limit"


def test_policy_preview_serializes_requests_without_waiting(tmp_path, monkeypatch):
    from repeater.web.policy_preview import _PREVIEW_LOCK

    api, _, _ = _preview_api(tmp_path, monkeypatch)
    _set_request(
        monkeypatch,
        method="POST",
        payload={"rule": {"if": {"field": "hop_count", "value": 1}}, "hours": 1},
    )
    assert _PREVIEW_LOCK.acquire(blocking=False)
    try:
        result = api.policy_preview()
        assert result["success"] is False
        assert "already running" in result["error"]
    finally:
        _PREVIEW_LOCK.release()


def test_policy_preview_decrypts_stored_channel_text_with_supplied_keys(tmp_path, monkeypatch):
    from openhop_core.protocol.identity import LocalIdentity
    from openhop_core.protocol.packet_builder import PacketBuilder

    api, history, _ = _preview_api(tmp_path, monkeypatch)
    secret = (b"preview-test-secret" + b"\x00" * 32)[:32].hex()
    packet = PacketBuilder.create_group_datagram(
        group_name="ops",
        local_identity=LocalIdentity(),
        message="hello mesh",
        sender_name="Alice",
        channels_config=[{"name": "ops", "secret": secret}],
    )
    conn = history._connect()
    conn.execute(
        "UPDATE packets SET raw_packet=?, original_path='[]', forwarded_path=NULL WHERE timestamp=1800000000-30",
        (packet.write_to().hex(),),
    )
    conn.commit()
    _set_request(
        monkeypatch,
        method="POST",
        payload={
            "rule": {
                "if": {
                    "field": "channel_message_body",
                    "op": "matches_regex",
                    "value": "^hello mesh$",
                }
            },
            "objects": {"channels": {"ops": {"secret": secret}}},
            "hours": 1,
        },
    )
    data = api.policy_preview()["data"]
    assert (data["checked"], data["matched"], data["skipped"]) == (2, 1, 1)


def test_policy_preview_samples_explain_original_values_and_all_or_short_circuit(
    tmp_path, monkeypatch
):
    api, _, policy = _preview_api(tmp_path, monkeypatch)
    before = policy.read_bytes()
    conditions = [
        {"field": "hop_count", "op": "greater_than", "value": 1},
        {"field": "path_hashes", "op": "contains", "value": "02"},
    ]
    _set_request(
        monkeypatch, method="POST", payload={"hours": 1, "rule": {"if": {"all": conditions}}}
    )
    data = api.policy_preview()["data"]
    sample = data["samples"][0]
    assert len(data["samples"]) == 1
    assert sample["id"] == 2 and sample["timestamp"] == 1_800_000_000 - 60
    assert sample["path"] == ["01", "02"]  # Excludes our forwarded hop.
    assert sample["conditions"] == [
        {"index": 0, "actual": 2, "truncated": False},
        {"index": 1, "actual": ["01", "02"], "truncated": False},
    ]
    _set_request(
        monkeypatch, method="POST", payload={"hours": 1, "rule": {"if": {"any": conditions}}}
    )
    sample = api.policy_preview()["data"]["samples"][0]
    assert sample["conditions"] == [{"index": 0, "actual": 2, "truncated": False}]
    assert policy.read_bytes() == before


def test_policy_preview_caps_samples_without_capping_match_count(tmp_path, monkeypatch):
    api, history, _ = _preview_api(tmp_path, monkeypatch)
    conn = history._connect()
    for _ in range(9):
        conn.execute(
            "INSERT INTO packets(timestamp,type,route,length,transmitted,is_duplicate,rssi,snr,original_path,raw_packet) "
            "SELECT timestamp,type,route,length,transmitted,is_duplicate,rssi,snr,original_path,raw_packet "
            "FROM packets WHERE id=1"
        )
    conn.commit()
    _set_request(
        monkeypatch,
        method="POST",
        payload={"hours": 1, "rule": {"if": {"field": "rssi", "value": -100}}},
    )
    data = api.policy_preview()["data"]
    assert data["matched"] == 11
    assert len(data["samples"]) == 5
    assert [s["id"] for s in data["samples"]] == [13, 12, 11, 10, 9]
    assert all(
        s["conditions"] == [{"index": 0, "actual": -100.0, "truncated": False}]
        for s in data["samples"]
    )


def test_policy_preview_explanation_does_not_repeat_regex_and_marks_truncated_values(monkeypatch):
    from repeater.policy_engine import PolicyEngine
    from repeater.web.policy_preview import _PreviewEngine

    condition = {"field": "channel_message_body", "op": "matches_regex", "value": "^hello"}
    engine = _PreviewEngine({"if": condition}, {}, [condition])
    calls = []
    original = PolicyEngine._regex_condition_matches

    def check_once(self, *args):
        calls.append(True)
        return original(self, *args)

    monkeypatch.setattr(PolicyEngine, "_regex_condition_matches", check_once)
    text = "hello " + "a" * 600
    assert engine.evaluate(object(), {"channel_message_body": text}).matched
    assert len(calls) == 1
    assert engine.explanations == [{"index": 0, "actual": text[:512], "truncated": True}]


def test_policy_preview_exact_ordered_path_checks_received_sequence_not_forwarded(
    tmp_path, monkeypatch
):
    api, _, policy = _preview_api(tmp_path, monkeypatch)
    before = policy.read_bytes()
    for path, count in [(["01", "02"], 1), (["02", "01"], 0), (["01", "02", "FF"], 0)]:
        _set_request(
            monkeypatch,
            method="POST",
            payload={
                "hours": 1,
                "rule": {
                    "if": {"field": "path_hashes", "op": "equals", "value": path},
                },
            },
        )
        data = api.policy_preview()["data"]
        assert data["matched"] == count
        if count:
            assert data["samples"][0]["conditions"][0]["actual"] == ["01", "02"]
    assert policy.read_bytes() == before
