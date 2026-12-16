from types import SimpleNamespace
from unittest.mock import Mock
from openhop_core.protocol import LocalIdentity
from repeater.data_acquisition.mqtt_handler import MeshCoreToMqttPusher


def pusher():
    brokers = [
        dict(
            name=k,
            host=k + ".example.org",
            enabled=True,
            port=1883,
            transport="tcp",
            format="meshcoretomqtt",
        )
        for k in ["BOS", "CON"]
    ]
    config = {
        "mqtt_brokers": {"iata_code": "BOS", "brokers": brokers},
        "repeater": {"node_name": "test"},
    }
    p = MeshCoreToMqttPusher(LocalIdentity(), config)
    for conn in p.connections:
        conn.client.publish = Mock(return_value=SimpleNamespace(rc=0))
        conn._on_connect_callback = None  # isolate session change from periodic status
        conn._running = True
    return p


def test_one_existing_broker_retained_binding_before_each_session():
    p = pusher()
    first, other = p.connections
    assert p.polling_slot("", ["CON.example.org"]) is other
    assert p.polling_slot("BOS", []) is first
    assert p.polling_slot("", []) is None
    assert p.polling_slot("unknown", ["CON.example.org"]) is None

    def send():
        return p.publish_polling(first, "telemetry", {"v": 2}, {"poll_key": "a" * 64})

    assert send() and send()
    first._on_connect(first.client, None, {}, 0)
    assert send()
    assert other.client.publish.call_count == 0
    calls = first.client.publish.call_args_list
    assert [c.args[0].split("/")[-1] for c in calls] == [
        "pollkey",
        "telemetry",
        "telemetry",
        "pollkey",
        "telemetry",
    ]
    assert all(
        c.kwargs["qos"] == 1 and c.kwargs["retain"] == c.args[0].endswith("pollkey") for c in calls
    )
    first.client.publish.return_value.rc = 4
    first._on_connect(first.client, None, {}, 0)
    assert not send() and first.client.publish.call_count == 6
    assert not p.publish_polling(first, "telemetry", {})
    assert not p.publish_polling(first, "packets", {})
    first._running = False
    assert not p.publish_polling(first, "polling", {})
    first.format = "mqtt"
    assert p.polling_slot("BOS", []) is None
