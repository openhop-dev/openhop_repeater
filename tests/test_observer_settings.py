import pytest
from repeater.observer_polling import settings

KEY = "ab" * 32


def test_disabled_by_default_and_target_normalization():
    base = settings.parse({})
    assert not base["enabled"] and not base["requests"] and not base["gps"]
    assert settings.parse({"broker": "BOS", "enabled": True, "targets": [KEY.upper()]})[
        "targets"
    ] == [KEY]
    for bad in (
        {"enabled": "false"},
        {"enabled": True},
        {"requests": True},
        {"interval_minutes": 29},
        {"limit": True},
        {"status_hours": 5},
        {"url": "https://host/a?x=1"},
        {"url": "https://u:pw@host"},
        {"url": "http://host"},
        {"url": "https://foo/bar/../api"},
        {"targets": [KEY, KEY.upper()]},
        {"targets": [KEY[:-1]]},
        {"targets": [KEY, "bc" * 32], "limit": 1},
        {"password": "no"},
    ):
        with pytest.raises(ValueError):
            settings.parse(bad)


def test_narrow_save_and_stale_revision(tmp_path):
    import yaml
    from repeater.config_manager import ConfigManager

    f = tmp_path / "config.yaml"
    f.write_text("unrelated: {a: 1}\n")
    runtime = {"unrelated": {"a": 2}}
    manager = ConfigManager(str(f), runtime)
    old = settings.revision(settings.parse({}))
    data = settings.parse({"url": "https://example.org", "requests": True, "enabled": True})
    settings.persist(manager, old, data)
    assert yaml.safe_load(f.read_text()) == {
        "unrelated": {"a": 1},
        "mqtt_brokers": {"polling": data},
    }
    assert runtime["mqtt_brokers"]["polling"] == data and runtime["unrelated"]["a"] == 2
    with pytest.raises(settings.Conflict):
        settings.persist(manager, old, settings.parse({}))
    f.write_text("unrelated: {a: 2}\n")
    with pytest.raises(settings.Conflict):
        settings.persist(manager, settings.revision(data), data)


def test_separate_durable_key_tag_and_latch(tmp_path):
    from repeater.observer_polling.state import State

    s = State(tmp_path, lambda prefix: False)
    assert s.next_tag(1800000000) == 1800000000
    s.stop(KEY)
    t = State(tmp_path, lambda prefix: False)
    assert t.stopped == [KEY] and t.device.get_public_key() == s.device.get_public_key()
    assert t.next_tag(1799999999) == 1800000001
    assert t.path.stat().st_mode & 0o077 == 0
    t.reset(KEY)
    assert not State(tmp_path, lambda prefix: False).stopped
    t.path.write_bytes(b"bad")
    with pytest.raises(ValueError):
        State(tmp_path, lambda prefix: False)
