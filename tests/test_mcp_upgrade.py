"""First-upgrade delivery and MCP-only defaults; no installers or live services."""

import copy
import errno
import os
import shutil
import stat
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from email import message_from_bytes
from pathlib import Path
from threading import Event
from zipfile import ZipFile

import pytest
import yaml
from packaging.requirements import Requirement

from repeater.mcp.config import MCPSettings

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def wheel_metadata(tmp_path_factory):
    # A clean, disposable source copy avoids setuptools state in the worktree.
    project = tmp_path_factory.mktemp("mcp-upgrade-wheel")
    for name in ("pyproject.toml", "setup.py", "README.md", "LICENSE"):
        shutil.copy2(ROOT / name, project / name)
    shutil.copytree(
        ROOT / "repeater", project / "repeater", ignore=shutil.ignore_patterns("__pycache__")
    )
    environment = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    environment["SETUPTOOLS_SCM_PRETEND_VERSION_FOR_OPENHOP_REPEATER"] = "1.2.3"
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from setuptools.build_meta import build_wheel; build_wheel('dist')",
        ],
        cwd=project,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    (project / "build-stdout.log").write_text(result.stdout)
    (project / "build-stderr.log").write_text(result.stderr)
    assert result.returncode == 0, result.stderr
    wheels = list((project / "dist").glob("*.whl"))
    assert len(wheels) == 1
    with ZipFile(wheels[0]) as archive:
        names = [name for name in archive.namelist() if name.endswith(".dist-info/METADATA")]
        assert len(names) == 1
        return message_from_bytes(archive.read(names[0]))


def test_legacy_webui_hardware_request_delivers_sdk_on_first_upgrade(wheel_metadata):
    # Frozen selection used by BOTH the already-running old WebUI and its
    # already-installed root helper. Neither can acquire a new extra mid-upgrade.
    old_request = Requirement(
        "openhop_repeater[hardware] @ git+https://github.com/openhop-dev/openhop_repeater.git@dev"
    )
    assert old_request.extras == {"hardware"}
    requirements = [Requirement(value) for value in wheel_metadata.get_all("Requires-Dist")]
    selected = {
        dependency.name: str(dependency.specifier)
        for dependency in requirements
        if dependency.marker is None
        or any(dependency.marker.evaluate({"extra": extra}) for extra in old_request.extras)
    }
    assert selected.get("mcp") == "==2.3.0"
    assert selected.get("uvicorn") == "==0.54.0"
    assert wheel_metadata["Requires-Python"] == ">=3.10"


def test_base_wheel_selection_remains_sdk_free(wheel_metadata):
    selected = {
        dependency.name
        for value in wheel_metadata.get_all("Requires-Dist")
        if (dependency := Requirement(value)).marker is None
        or dependency.marker.evaluate({"extra": ""})
    }
    assert not {"mcp", "uvicorn", "fastmcp"} & selected


def expected_defaults():
    settings = asdict(MCPSettings())
    settings.pop("origin")
    return yaml.safe_load(yaml.safe_dump(settings))


def test_entrypoint_populates_missing_mcp_before_daemon_construction(tmp_path, monkeypatch):
    import repeater.main as main

    path = tmp_path / "config.yaml"
    saved = {
        "radio_type": None,
        "repeater": {"node_name": "synthetic", "identity_key": "00" * 32},
        "logging": {"level": "WARNING"},
        "pymc_tcp": {"host": "synthetic.invalid", "unknown_transport_key": 7},
        "operator_extension": {"unknown": [False, None, 0]},
    }
    path.write_text(yaml.safe_dump(saved))
    constructed = []

    class DaemonBoundary:
        # Only stop at daemon/hardware construction. The real loader, startup
        # caller, YAML persistence and all ConfigManager file operations run.
        def __init__(self, config, radio):
            assert radio is None
            assert yaml.safe_load(path.read_text()) == {**saved, "mcp": expected_defaults()}
            assert config["mcp"] == expected_defaults()
            assert config["logging"]["level"] == "DEBUG"
            self.config = config
            constructed.append(self)

        async def run(self):
            assert self.config_path == str(path)

    monkeypatch.setattr(main, "RepeaterDaemon", DaemonBoundary)
    monkeypatch.setattr(sys, "argv", ["repeater", "--config", str(path), "--log-level", "DEBUG"])
    main.main()
    assert len(constructed) == 1
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("enabled", [False, True])
def test_partial_mcp_adds_only_missing_values_and_is_idempotent(tmp_path, enabled):
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    saved = {
        "repeater": {"node_name": "operator", "unknown": {"stay": None}},
        "mcp": {
            "enabled": enabled,
            "host": "192.168.44.55",
            "port": 8123,
            "path": "/private-tools",
            "public_url": "http://192.168.44.55:8123/private-tools",
            "allowed_origins": ["http://node.lan"],
            "permissions": {"monitoring": False, "operator_extension": {"a": 0}},
            "limits": {"max_rows": 17, "max_pending_calls": 0, "unknown_limit": None},
            "unknown_mcp": [False, 0, None, ""],
        },
        "operator_extension": {"unknown": [False, None, 0]},
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(saved))
    config = copy.deepcopy(saved)
    unrelated_reference = config["repeater"]
    expected_mcp = expected_defaults()
    expected_mcp.update(saved["mcp"])
    expected_mcp["permissions"] = {
        **expected_defaults()["permissions"],
        **saved["mcp"]["permissions"],
    }
    expected_mcp["limits"] = {**expected_defaults()["limits"], **saved["mcp"]["limits"]}
    assert sync_missing_mcp_defaults(str(path), config) is True
    assert yaml.safe_load(path.read_text()) == {**saved, "mcp": expected_mcp}
    assert config == {**saved, "mcp": expected_mcp}
    assert config["repeater"] is unrelated_reference
    assert "origin" not in config["mcp"]
    first_bytes = path.read_bytes()
    first_stat = path.stat()
    assert sync_missing_mcp_defaults(str(path), config) is False
    second_stat = path.stat()
    assert path.read_bytes() == first_bytes
    assert (
        second_stat.st_ino,
        second_stat.st_size,
        second_stat.st_mtime_ns,
        second_stat.st_ctime_ns,
    ) == (first_stat.st_ino, first_stat.st_size, first_stat.st_mtime_ns, first_stat.st_ctime_ns)
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.parametrize("variable", ["OPENHOP_REPEATER_CONFIG", "PYMC_REPEATER_CONFIG"])
def test_entrypoint_syncs_the_same_environment_selected_config(tmp_path, monkeypatch, variable):
    import repeater.main as main
    import repeater.mcp.defaults as defaults

    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({"radio_type": None, "repeater": {"identity_key": "00" * 32}}))
    monkeypatch.delenv("OPENHOP_REPEATER_CONFIG", raising=False)
    monkeypatch.delenv("PYMC_REPEATER_CONFIG", raising=False)
    monkeypatch.setenv(variable, str(path))
    if variable == "OPENHOP_REPEATER_CONFIG":
        monkeypatch.setenv("PYMC_REPEATER_CONFIG", str(tmp_path / "must-not-read.yaml"))
    sync = defaults.sync_missing_mcp_defaults
    observed = []

    def checked_sync(config_path, config):
        # Guard before any I/O: the RED must not inspect /etc or other real data.
        assert config_path == str(path)
        observed.append(config_path)
        return sync(config_path, config)

    class DaemonBoundary:
        def __init__(self, config, radio):
            assert config["mcp"] == expected_defaults()
            self.config_path = None

        async def run(self):
            assert self.config_path == str(path)

    monkeypatch.setattr(defaults, "sync_missing_mcp_defaults", checked_sync)
    monkeypatch.setattr(main, "RepeaterDaemon", DaemonBoundary)
    monkeypatch.setattr(sys, "argv", ["repeater"])
    main.main()
    assert observed == [str(path)]
    assert yaml.safe_load(path.read_text())["mcp"] == expected_defaults()


def test_default_sync_does_not_mutate_unrelated_yaml_aliases(tmp_path):
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    path = tmp_path / "config.yaml"
    path.write_text("operator_extension: &shared {limits: {max_rows: 19}}\nmcp: *shared\n")
    saved = yaml.safe_load(path.read_text())
    config = copy.deepcopy(saved)
    unrelated_reference = config["operator_extension"]
    assert config["mcp"] is unrelated_reference
    assert sync_missing_mcp_defaults(str(path), config) is True
    result = yaml.safe_load(path.read_text())
    assert result["operator_extension"] == {"limits": {"max_rows": 19}}
    assert result["mcp"] == {
        **expected_defaults(),
        "limits": {**expected_defaults()["limits"], "max_rows": 19},
    }
    assert config["operator_extension"] is unrelated_reference
    assert config["operator_extension"] == {"limits": {"max_rows": 19}}


def test_additive_sync_does_not_extend_unknown_mcp_alias_values(tmp_path):
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    path = tmp_path / "config.yaml"
    path.write_text("mcp:\n  limits: &shared {max_rows: 19}\n  unknown_mcp_field: *shared\n")
    config = yaml.safe_load(path.read_text())
    assert sync_missing_mcp_defaults(str(path), config) is True
    result = yaml.safe_load(path.read_text())
    assert result["mcp"]["unknown_mcp_field"] == {"max_rows": 19}
    assert result["mcp"]["limits"] == {**expected_defaults()["limits"], "max_rows": 19}
    assert config == result


def test_defaults_are_derived_from_schema_and_match_the_canonical_example():
    from repeater.mcp.defaults import mcp_defaults

    defaults = mcp_defaults()
    assert defaults == expected_defaults()
    assert defaults == yaml.safe_load((ROOT / "config.yaml.example").read_text())["mcp"]
    assert defaults["enabled"] is False
    assert defaults["public_url"] == ""
    defaults["limits"]["max_rows"] = 1
    defaults["allowed_origins"].append("http://synthetic.lan")
    assert mcp_defaults() == expected_defaults()


def test_startup_sync_uses_saved_data_not_stale_loader_state(tmp_path):
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    path = tmp_path / "config.yaml"
    config = {
        "repeater": {"node_name": "stale"},
        "pymc_tcp": {"host": "loader-only.invalid"},
        "policy_file_path": "loader-only",
        "mcp": {"enabled": False, "port": 9999},
    }
    current = {
        "repeater": {"node_name": "new-on-disk", "new_operator_field": [0, False]},
        "pymc_tcp": {"host": "saved.invalid", "preserve_alias": True},
        "mcp": {"enabled": True, "port": 8123},
        "unknown_saved_field": None,
    }
    path.write_text(yaml.safe_dump(current))
    stale_section = config["repeater"]
    assert sync_missing_mcp_defaults(str(path), config) is True
    expected = {**expected_defaults(), **current["mcp"]}
    assert yaml.safe_load(path.read_text()) == {**current, "mcp": expected}
    assert config["mcp"] == expected
    assert config["repeater"] is stale_section
    assert config["repeater"] == {"node_name": "stale"}


@pytest.mark.parametrize("value", [None, False, "", [], "invalid"])
def test_explicit_nonmapping_mcp_is_not_repaired_or_rewritten(tmp_path, value):
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    path = tmp_path / "config.yaml"
    config = {"mcp": value, "unknown": {"a": False}}
    path.write_text("# operator comment\n" + yaml.safe_dump(config))
    original = path.read_bytes()
    info = path.stat()
    assert sync_missing_mcp_defaults(str(path), config) is False
    assert path.read_bytes() == original
    assert path.stat().st_ino == info.st_ino
    assert config == {"mcp": value, "unknown": {"a": False}}


@pytest.mark.parametrize("value", [None, False, "", []])
def test_explicit_nonmapping_nested_values_are_not_replaced(tmp_path, value):
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    path = tmp_path / "config.yaml"
    config = {"mcp": {"enabled": False, "limits": value, "permissions": value}}
    path.write_text(yaml.safe_dump(config))
    assert sync_missing_mcp_defaults(str(path), config) is True
    assert config["mcp"] == {**expected_defaults(), "limits": value, "permissions": value}
    assert yaml.safe_load(path.read_text()) == config


@pytest.mark.parametrize("failure", ["dump", "fsync", "fchmod", "replace"])
@pytest.mark.parametrize("mcp", [None, {"enabled": False, "limits": {"max_rows": 17}}])
def test_write_failures_leave_yaml_metadata_and_shared_state_unchanged(
    tmp_path, monkeypatch, failure, mcp
):
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    path = tmp_path / "config.yaml"
    config = {"repeater": {"unknown": {"preserve": [0, False, None]}}}
    if mcp is not None:
        config["mcp"] = copy.deepcopy(mcp)
    path.write_text("# preserve on failure\n" + yaml.safe_dump(config))
    path.chmod(0o640)
    original = path.read_bytes()
    original_config = copy.deepcopy(config)
    original_info = path.stat()
    section = config["repeater"]
    entered = []

    def fail(*args, **kwargs):
        entered.append(True)
        if failure == "dump":
            args[1].write("partial: ")
        assert config == original_config
        raise OSError("synthetic persistence failure")

    target = "yaml.safe_dump" if failure == "dump" else "os." + failure
    monkeypatch.setattr("repeater.config_manager." + target, fail)
    assert sync_missing_mcp_defaults(str(path), config) is False
    assert entered
    assert path.read_bytes() == original
    assert path.stat().st_ino == original_info.st_ino
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    assert config == original_config
    assert config["repeater"] is section
    assert list(tmp_path.iterdir()) == [path]


def test_sync_preserves_symlink_ownership_mode_and_user_metadata(tmp_path):
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    target = tmp_path / "operator.yaml"
    target.write_text("unknown: {operator: [0, false, null]}\n")
    target.chmod(0o640)
    info = target.stat()
    link = tmp_path / "config.yaml"
    link.symlink_to(target.name)
    link_info = link.lstat()
    if not all(hasattr(os, name) for name in ("setxattr", "getxattr")):
        pytest.skip("extended attributes unavailable")
    try:
        os.setxattr(target, "user.mcp_upgrade_fixture", b"preserve")
    except OSError as exc:
        if exc.errno in (errno.ENOTSUP, errno.EOPNOTSUPP):
            pytest.skip("filesystem does not support user attributes")
        raise
    config = yaml.safe_load(target.read_text())
    assert sync_missing_mcp_defaults(str(link), config) is True
    assert link.is_symlink()
    assert link.lstat().st_ino == link_info.st_ino
    after = target.stat()
    assert (after.st_uid, after.st_gid, stat.S_IMODE(after.st_mode)) == (
        info.st_uid,
        info.st_gid,
        0o640,
    )
    assert os.getxattr(target, "user.mcp_upgrade_fixture") == b"preserve"
    assert yaml.safe_load(target.read_text()) == {
        "unknown": {"operator": [0, False, None]},
        "mcp": expected_defaults(),
    }
    assert set(tmp_path.iterdir()) == {target, link}


@pytest.mark.parametrize("content", [None, "mcp: [private-fixture-marker", "- not-a-mapping\n"])
def test_unreadable_or_invalid_config_is_not_created_or_logged(tmp_path, caplog, content):
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    path = tmp_path / "config.yaml"
    if content is not None:
        path.write_text(content)
    config = {"unknown": {"memory": False}}
    assert sync_missing_mcp_defaults(str(path), config) is False
    assert config == {"unknown": {"memory": False}}
    if content is None:
        assert not path.exists()
        assert not list(tmp_path.iterdir())
    else:
        assert path.read_text() == content
    assert "private-fixture-marker" not in caplog.text


def test_startup_sync_serializes_with_other_config_manager_writers(tmp_path, monkeypatch):
    from repeater.config_manager import ConfigManager
    from repeater.mcp.defaults import sync_missing_mcp_defaults

    path = tmp_path / "config.yaml"
    config = {"repeater": {"node_name": "before"}}
    path.write_text(yaml.safe_dump(config))
    entered, release, requested, second_dump = Event(), Event(), Event(), Event()
    dump = yaml.safe_dump
    expected = expected_defaults()
    manager = ConfigManager(str(path), config)

    def paused_dump(data, *args, **kwargs):
        if data["repeater"]["node_name"] == "before":
            entered.set()
            assert release.wait(5)
        else:
            second_dump.set()
        return dump(data, *args, **kwargs)

    def other_update():
        requested.set()
        return manager.update_and_save({"repeater": {"node_name": "after"}}, live_update=False)

    monkeypatch.setattr("repeater.config_manager.yaml.safe_dump", paused_dump)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(sync_missing_mcp_defaults, str(path), config)
        try:
            assert entered.wait(5)
            second = pool.submit(other_update)
            assert requested.wait(5)
            assert not second_dump.wait(0.1)
            assert "mcp" not in config
        finally:
            release.set()
        assert first.result(timeout=5) is True
        assert second.result(timeout=5)["saved"] is True
    assert config == {"repeater": {"node_name": "after"}, "mcp": expected}
    assert yaml.safe_load(path.read_text()) == config


def test_cold_default_sync_does_not_import_sdk_or_create_service_state(tmp_path):
    probe = """
import asyncio, importlib.abc, pathlib, sys
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
class RejectOptional(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'mcp', 'uvicorn', 'starlette'}:
            raise AssertionError('optional SDK imported during default population')
sys.meta_path.insert(0, RejectOptional())
from repeater.mcp.defaults import sync_missing_mcp_defaults
from repeater.mcp import OptionalMCPService
config = {'operator_extension': {'retain': False}}
path = pathlib.Path('config.yaml')
path.write_text('operator_extension: {retain: false}\\n')
assert sync_missing_mcp_defaults(str(path), config)
assert config['mcp']['enabled'] is False
assert config['mcp']['public_url'] == ''
async def check():
    service = OptionalMCPService(SimpleNamespace(config=config))
    await service.start()
    assert service.health() == {'state': 'disabled', 'reason': 'disabled'}
    await service.stop()
asyncio.run(check())
assert set(pathlib.Path('.').iterdir()) == {path}
"""
    environment = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    result = subprocess.run(
        [sys.executable, "-B", "-c", probe, str(ROOT)],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr
