import io
from unittest.mock import MagicMock

import pytest

from repeater import service_utils as su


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
