import io
import subprocess
from unittest.mock import MagicMock

import pytest

from repeater import service_utils as su


def _allocator_host(monkeypatch, tmp_path, environment=""):
    """Keep real drop-in I/O private; replace only the host systemd boundary."""
    target = tmp_path / "openhop-repeater.service.d" / "00-openhop-allocator-default.conf"
    monkeypatch.setattr(su, "_ALLOCATOR_DEFAULT_DROPIN", target, raising=False)
    monkeypatch.setattr(su.os, "geteuid", lambda: 0)
    state = {"environment": environment, "passed_environment": "", "reload_failure": False}

    def systemctl(command, **kwargs):
        if command == [
            "/usr/bin/systemctl",
            "show",
            "openhop-repeater.service",
            "--property=Environment",
            "--value",
        ]:
            return subprocess.CompletedProcess(command, 0, stdout=state["environment"])
        if command == [
            "/usr/bin/systemctl",
            "show",
            "openhop-repeater.service",
            "--property=PassEnvironment",
            "--value",
        ]:
            return subprocess.CompletedProcess(command, 0, stdout=state["passed_environment"])
        assert command == ["/usr/bin/systemctl", "daemon-reload"]
        if state["reload_failure"]:
            raise subprocess.CalledProcessError(1, command)
        state["environment"] = "MALLOC_ARENA_MAX=2"
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(su.subprocess, "run", systemctl)
    return target, state


def test_allocator_default_is_private_to_repeater_and_idempotent(tmp_path, monkeypatch):
    target, state = _allocator_host(monkeypatch, tmp_path, 'OTHER="value with spaces"')
    target.parent.mkdir()
    custom = target.parent / "90-operator.conf"
    custom.write_text("[Service]\nEnvironment=OTHER=preserved\n")
    assert su.ensure_native_allocator_default() is True
    assert target.read_text().splitlines()[-2:] == [
        "[Service]",
        "Environment=MALLOC_ARENA_MAX=2",
    ]
    assert target.stat().st_mode & 0o777 == 0o644
    previous = target.stat()
    assert su.ensure_native_allocator_default() is False
    assert target.stat().st_ino == previous.st_ino
    assert target.stat().st_mtime_ns == previous.st_mtime_ns
    assert custom.read_text() == "[Service]\nEnvironment=OTHER=preserved\n"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["openhop-repeater.service.d"]


@pytest.mark.parametrize(
    "environment",
    [
        "MALLOC_ARENA_MAX=0",
        "MALLOC_ARENA_MAX=8",
        "MALLOC_ARENA_MAX=",
        'GLIBC_TUNABLES="glibc.malloc.arena_max=4:glibc.malloc.tcache_count=3"',
    ],
)
def test_allocator_default_preserves_explicit_operator_setting(tmp_path, monkeypatch, environment):
    target, _ = _allocator_host(monkeypatch, tmp_path, environment)
    assert su.ensure_native_allocator_default() is False
    assert not target.parent.exists()


@pytest.mark.parametrize("symlink", [False, True])
def test_allocator_default_preserves_existing_file_or_symlink(tmp_path, monkeypatch, symlink):
    target, _ = _allocator_host(monkeypatch, tmp_path)
    target.parent.mkdir()
    protected = tmp_path / "operator.conf"
    protected.write_text("[Service]\nEnvironment=MALLOC_ARENA_MAX=8\n")
    if symlink:
        target.symlink_to(protected)
    else:
        target.write_bytes(protected.read_bytes())
    before = protected.read_bytes()
    assert su.ensure_native_allocator_default() is False
    assert protected.read_bytes() == before
    assert target.read_bytes() == before
    assert target.is_symlink() is symlink


def test_allocator_default_retries_reload_without_rewriting_file(tmp_path, monkeypatch):
    target, state = _allocator_host(monkeypatch, tmp_path)
    state["reload_failure"] = True
    with pytest.raises(subprocess.CalledProcessError):
        su.ensure_native_allocator_default()
    initial = target.stat()
    state["reload_failure"] = False
    su.ensure_native_allocator_default()
    assert state["environment"] == "MALLOC_ARENA_MAX=2"
    assert target.stat().st_ino == initial.st_ino
    assert target.stat().st_mtime_ns == initial.st_mtime_ns


def test_allocator_default_requires_root_before_host_access(tmp_path, monkeypatch):
    target, _ = _allocator_host(monkeypatch, tmp_path)
    monkeypatch.setattr(su.os, "geteuid", lambda: 1000)
    with pytest.raises(PermissionError):
        su.ensure_native_allocator_default()
    assert not target.parent.exists()


@pytest.mark.parametrize("variable", ["MALLOC_ARENA_MAX", "GLIBC_TUNABLES"])
def test_allocator_default_preserves_manager_environment_opt_in(tmp_path, monkeypatch, variable):
    target, state = _allocator_host(monkeypatch, tmp_path)
    state["passed_environment"] = variable
    assert su.ensure_native_allocator_default() is False
    assert not target.parent.exists()


def test_allocator_default_failed_creation_can_retry(tmp_path, monkeypatch):
    target, _ = _allocator_host(monkeypatch, tmp_path)
    real_fchmod = su.os.fchmod

    def fail_mode(*_args):
        raise OSError("simulated mode failure after exclusive creation")

    monkeypatch.setattr(su.os, "fchmod", fail_mode)
    with pytest.raises(OSError):
        su.ensure_native_allocator_default()
    assert not target.exists()
    monkeypatch.setattr(su.os, "fchmod", real_fchmod)
    assert su.ensure_native_allocator_default() is True
    assert "Environment=MALLOC_ARENA_MAX=2" in target.read_text()


def test_is_buildroot_via_metadata_file(monkeypatch):
    monkeypatch.setattr(su.os.path, "exists", lambda p: p == su.BUILDROOT_METADATA_PATH)
    assert su.is_buildroot() is True


def test_is_buildroot_via_os_release(monkeypatch):
    monkeypatch.setattr(
        su.os.path,
        "exists",
        lambda p: p == "/etc/os-release",
    )
    monkeypatch.setattr(
        "builtins.open",
        lambda *args, **kwargs: io.StringIO("NAME=x\nID=buildroot\n"),
    )
    assert su.is_buildroot() is True


def test_get_buildroot_image_info_parse_and_error(monkeypatch):
    monkeypatch.setattr(
        "builtins.open",
        lambda *args, **kwargs: io.StringIO("\nfoo=bar\ninvalid\nimage_version=1.2.3\n"),
    )
    info = su.get_buildroot_image_info()
    assert info["foo"] == "bar"
    assert info["image_version"] == "1.2.3"
    assert su.get_buildroot_image_version() == "1.2.3"

    def _raise(*_args, **_kwargs):
        raise OSError("nope")

    monkeypatch.setattr("builtins.open", _raise)
    assert su.get_buildroot_image_info() == {}


def test_is_container_detection_paths(monkeypatch):
    # /.dockerenv path
    monkeypatch.setattr(su.os.path, "exists", lambda p: p == "/.dockerenv")
    monkeypatch.delenv("container", raising=False)
    assert su.is_container() is True

    # env var path
    monkeypatch.setattr(su.os.path, "exists", lambda _p: False)
    monkeypatch.setenv("container", "docker")
    assert su.is_container() is True


@pytest.mark.parametrize(
    "environ_bytes,cgroup_text,host_path,expected",
    [
        (b"abc\x00container=docker\x00", "", False, True),
        (b"abc", "1:name=systemd:/docker/abc", False, True),
        (b"abc", "1:name=systemd:/", True, True),
        (b"abc", "1:name=systemd:/", False, False),
    ],
)
def test_is_container_proc_and_host_paths(
    monkeypatch, environ_bytes, cgroup_text, host_path, expected
):
    monkeypatch.setattr(
        su.os.path, "exists", lambda p: p == "/run/host/container-manager" and host_path
    )
    monkeypatch.delenv("container", raising=False)

    def _open(path, mode="r", encoding=None):
        if path == "/proc/1/environ":
            return io.BytesIO(environ_bytes)
        if path == "/proc/1/cgroup":
            return io.StringIO(cgroup_text)
        raise OSError("unexpected")

    monkeypatch.setattr("builtins.open", _open)
    assert su.is_container() is expected


def test_get_container_restart_message():
    msg = su.get_container_restart_message()
    assert "Container restart initiated" in msg
    assert "Docker or Home Assistant" in msg


def test_restart_service_container_path(monkeypatch):
    monkeypatch.setattr(su, "is_container", lambda: True)
    sched = MagicMock()
    monkeypatch.setattr(su, "_schedule_container_exit", sched)

    ok, msg = su.restart_service()
    assert ok is True
    assert "Container restart initiated" in msg
    sched.assert_called_once()


def test_restart_service_buildroot_paths(monkeypatch):
    monkeypatch.setattr(su, "is_container", lambda: False)
    monkeypatch.setattr(su, "is_buildroot", lambda: True)

    # missing init script
    monkeypatch.setattr(su.os.path, "exists", lambda _p: False)
    ok, msg = su.restart_service()
    assert ok is False
    assert "init script not found" in msg

    # popen success
    monkeypatch.setattr(su.os.path, "exists", lambda p: p == su.INIT_SCRIPT)
    monkeypatch.setattr(su.subprocess, "Popen", MagicMock())
    ok, msg = su.restart_service()
    assert ok is True
    assert "Service restart initiated" in msg

    # popen failure
    def _raise(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(su.subprocess, "Popen", _raise)
    ok, msg = su.restart_service()
    assert ok is False
    assert "Restart failed" in msg


@pytest.mark.parametrize(
    "error, expected",
    [
        (FileNotFoundError("systemd-run"), "scheduler unavailable"),
        (RuntimeError("bad"), "Restart command failed"),
    ],
)
def test_restart_scheduler_launch_errors(monkeypatch, error, expected):
    monkeypatch.setattr(su, "is_container", lambda: False)
    monkeypatch.setattr(su, "is_buildroot", lambda: False)

    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(su.subprocess, "run", fail)
    ok, message = su.restart_service()
    assert ok is False
    assert expected in message


def test_start_http_server_lazily_initializes_from_daemon(monkeypatch):
    monkeypatch.setattr(su, "_is_cherrypy_engine_running", lambda: False)
    started = []

    class FakeDaemon:
        def __init__(self):
            self.http_server = None
            self.ensure_calls = 0

        def ensure_http_server(self):
            self.ensure_calls += 1
            self.http_server = MagicMock()
            self.http_server.start.side_effect = lambda: started.append(True)
            return self.http_server

    daemon = FakeDaemon()
    ok, msg = su.start_http_server(daemon)
    assert ok is True
    assert msg == "HTTP server started"
    assert daemon.ensure_calls == 1
    assert started == [True]


def test_start_http_server_handles_lazy_init_failure_and_missing_hook(monkeypatch):
    monkeypatch.setattr(su, "_is_cherrypy_engine_running", lambda: False)

    stub = MagicMock(spec=["http_server"])
    stub.http_server = None
    ok, msg = su.start_http_server(stub)
    assert ok is False
    assert msg == "HTTP server not initialized"

    failing = MagicMock()
    failing.http_server = None
    failing.ensure_http_server.side_effect = RuntimeError("init boom")
    ok, msg = su.start_http_server(failing)
    assert ok is False
    assert "Failed to initialize HTTP server: init boom" in msg
