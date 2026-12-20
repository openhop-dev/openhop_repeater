"""No updater execution: inspect templates and run only benign Python lookup probes."""

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from zipfile import ZipFile

import pytest

from repeater.web import update_endpoints as ue

ROOT = Path(__file__).resolve().parents[1]


def wrappers():
    return re.findall(
        r"<<'UPGRADEEOF'\n(.*?)\nUPGRADEEOF", (ROOT / "manage.sh").read_text(), re.DOTALL
    )


@pytest.mark.parametrize("wrapper", wrappers(), ids=["install", "upgrade"])
def test_wrapper_isolates_every_python_invocation(wrapper, tmp_path):
    commands = [
        line.strip()
        for line in wrapper.splitlines()
        if re.match(r'(python3|/usr/bin/python3|"\$VENV_PYTHON") ', line.strip())
    ]
    assert commands
    for line in commands:
        args = shlex.split(line.rstrip("\\"))
        assert args[1] == "-I", line
    # Reproduce module lookup only, never run pip or the updater.
    (tmp_path / "pip.py").write_text("raise AssertionError('must not import caller module')\n")
    env = dict(os.environ, PYTHONPATH=str(tmp_path), PYTHONHOME=str(tmp_path))
    probe = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            "import importlib.util; spec = importlib.util.find_spec('pip'); "
            "print(spec.origin if spec else 'pip-not-installed')",
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert str(tmp_path) not in probe.stdout


@pytest.mark.parametrize("wrapper", wrappers(), ids=["install", "upgrade"])
def test_wrapper_cleans_environment_and_requires_trusted_paths(wrapper):
    assert wrapper.startswith("#!/bin/bash -p\n")
    assert "/usr/bin/env -i" in wrapper
    assert "cd /" in wrapper
    assert "require_root_owned" in wrapper
    assert re.search(r"-perm (?:/?022|-022)", wrapper)
    assert '[[ "$#" -le 2 ]]' in wrapper


@pytest.mark.parametrize("wrapper", wrappers(), ids=["install", "upgrade"])
def test_wrapper_provisions_packaged_service_after_success(wrapper):
    install = wrapper.index("# ---- Install openhop_repeater from git ----")
    provision = wrapper.index("plugins/openhop-plugin-manager.service", install)
    assert provision > install
    assert "install -o root -g root -m 0644" in wrapper[install:]
    assert "systemctl enable openhop-plugin-manager" in wrapper[install:]
    assert "systemctl restart openhop-plugin-manager" in wrapper[install:]
    assert 'if [[ -f "$PLUGIN_UNIT" ]]; then' in wrapper[provision:]
    assert "does not ship a plugin-manager unit" in wrapper[provision:]


def test_built_wheel_contains_service_without_checkout(tmp_path):
    # Build locally with installed build tools only: no pip, network or install.
    project = tmp_path / "project"
    project.mkdir()
    for name in ("pyproject.toml", "setup.py", "README.md", "LICENSE"):
        shutil.copy2(ROOT / name, project / name)
    shutil.copytree(
        ROOT / "repeater", project / "repeater", ignore=shutil.ignore_patterns("__pycache__")
    )
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "from setuptools.build_meta import build_wheel; build_wheel('dist')",
        ],
        cwd=project,
        env=dict(os.environ, SETUPTOOLS_SCM_PRETEND_VERSION_FOR_OPENHOP_REPEATER="1.2.3"),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    wheel = next((project / "dist").glob("*.whl"))
    with ZipFile(wheel) as archive:
        notes = archive.read("repeater/release_notes.json")
        assert notes == (ROOT / "repeater/release_notes.json").read_bytes()
        assert json.loads(notes)["schema_version"] == 1
        assert (
            archive.read("repeater/plugins/openhop-plugin-manager.service")
            == (ROOT / "openhop-plugin-manager.service").read_bytes()
        )
        # A UI-source merge is insufficient: native upgrades consume this wheel.
        prefix = "repeater/web/html/"
        manifest_bytes = (ROOT / prefix / "frontend-build.json").read_bytes()
        assert archive.read(prefix + "frontend-build.json") == manifest_bytes
        expected = json.loads(manifest_bytes)["files"]
        packaged = {
            name.removeprefix(prefix)
            for name in archive.namelist()
            if name.startswith(prefix) and not name.endswith("/")
        }
        assert packaged == set(expected) | {"frontend-build.json"}
        for name, digest in expected.items():
            assert hashlib.sha256(archive.read(prefix + name)).hexdigest() == digest, name


def test_package_delivers_identical_service_template():
    resource = ROOT / "repeater/plugins/openhop-plugin-manager.service"
    assert resource.is_file()
    assert resource.read_bytes() == (ROOT / "openhop-plugin-manager.service").read_bytes()
    assert '"plugins/*.service"' in (ROOT / "pyproject.toml").read_text()


def test_unprivileged_helper_never_provisions_services(monkeypatch):
    monkeypatch.setattr(ue.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(ue.os.path, "isfile", lambda path: True)

    def forbidden(*args, **kwargs):
        pytest.fail("Unprivileged HTTP helper must not install or manage system units")

    monkeypatch.setattr(ue.shutil, "copy2", forbidden)
    monkeypatch.setattr(ue.subprocess, "run", forbidden)
    ue._ensure_plugin_manager_service()


def test_root_helper_reads_service_from_new_distribution(monkeypatch):
    monkeypatch.setattr(ue.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ue, "is_container", lambda: False)
    monkeypatch.setattr(ue, "is_buildroot", lambda: False)
    calls = []

    def run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return type("Result", (), {"returncode": 0})()

    monkeypatch.setattr(ue.subprocess, "run", run)
    assert ue._ensure_plugin_manager_service() is True
    cmd, kwargs = calls[0]
    assert cmd[:3] == ["/opt/openhop_repeater/venv/bin/python", "-I", "-c"]
    assert "plugins/openhop-plugin-manager.service" in cmd[3]
    assert kwargs["cwd"] == "/"
    assert kwargs["env"]["HOME"] == "/root"


def test_root_helper_reports_service_provision_failure(monkeypatch):
    monkeypatch.setattr(ue.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ue, "is_container", lambda: False)
    monkeypatch.setattr(ue, "is_buildroot", lambda: False)
    monkeypatch.setattr(
        ue.subprocess, "run", lambda *a, **kw: type("Result", (), {"returncode": 1})()
    )
    assert ue._ensure_plugin_manager_service() is False


def test_wrapper_templates_are_identical():
    assert len(wrappers()) == 2
    assert wrappers()[0] == wrappers()[1]


@pytest.mark.parametrize("enabled, expected", [(False, 1), (True, 0), (None, 0)])
def test_service_condition_respects_plugin_opt_out(tmp_path, enabled, expected):
    unit = (ROOT / "openhop-plugin-manager.service").read_text()
    condition = next(
        (line for line in unit.splitlines() if line.startswith("ExecCondition=")), None
    )
    assert condition is not None, "disabled plugins must not become a failed service"
    args = shlex.split(condition.split("=", 1)[1])
    config = tmp_path / "synthetic.yaml"
    config.write_text(
        "plugins:\n  enabled: " + {False: "false", True: "true", None: "null"}[enabled]
    )
    # Only run the condition against synthetic data, not systemd or the manager.
    result = subprocess.run(
        [sys.executable, *args[1:-1], str(config)], capture_output=True, check=False
    )
    assert result.returncode == expected, result.stderr


def test_trusted_path_guard_accepts_system_python():
    wrapper = wrappers()[0]
    guard = wrapper[wrapper.index("require_root_owned() {") : wrapper.index("\nfor path in")]
    # Exercise just the read-only path guard, never the wrapper body.
    result = subprocess.run(
        ["/bin/bash", "-c", guard + "\nrequire_root_owned /usr/bin/python3"],
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def _allocator_package_probe(tmp_path, with_helper):
    """Run installed helper source in a child; fake only root/systemctl boundaries."""
    package = tmp_path / "repeater"
    package.mkdir()
    (package / "__init__.py").write_text("")
    events = tmp_path / "events"
    dropin = tmp_path / "units" / "00-openhop-allocator-default.conf"
    helper = ""
    if with_helper:
        helper = (ROOT / "repeater/service_utils.py").read_text()
        helper += f"""
os.geteuid = lambda: 0
_ALLOCATOR_DEFAULT_DROPIN = Path({str(dropin)!r})
def _probe_systemctl(command, **kwargs):
    if command == [_SUDO_SYSTEMCTL_BIN, 'show', 'openhop-repeater.service',
                   '--property=Environment', '--value']:
        return subprocess.CompletedProcess(command, 0, stdout='', stderr='')
    if command == [_SUDO_SYSTEMCTL_BIN, 'show', 'openhop-repeater.service',
                   '--property=PassEnvironment', '--value']:
        return subprocess.CompletedProcess(command, 0, stdout='', stderr='')
    if command == [_SUDO_SYSTEMCTL_BIN, 'daemon-reload']:
        with open({str(events)!r}, 'a') as stream:
            stream.write('reload\\n')
        return subprocess.CompletedProcess(command, 0)
    raise AssertionError('Unexpected privileged command')
subprocess.run = _probe_systemctl
"""
    (package / "service_utils.py").write_text(helper)
    probe = tmp_path / "probe.py"
    probe.write_text(f"import sys\nsys.path.insert(0, {str(tmp_path)!r})\nexec(sys.argv[1])\n")
    return probe, events, dropin


@pytest.mark.parametrize("wrapper", wrappers(), ids=["install", "upgrade"])
@pytest.mark.parametrize("pip_status, with_helper", [(0, True), (0, False), (1, True)])
def test_wrapper_provisions_allocator_only_from_successfully_installed_package(
    wrapper, tmp_path, pip_status, with_helper
):
    probe, events, dropin = _allocator_package_probe(tmp_path, with_helper)
    # Execute the real post-install branch only. No updater, pip, network,
    # installation paths or systemd commands may reach the host.
    branch = wrapper.split("# ---- Install openhop_repeater from git ----", 1)[1]
    branch = branch.split("\nCLEANENV", 1)[0]
    shell = r"""
set -eu
VENV_PYTHON=python_probe
CHANNEL=dev
python_probe() {
    [ "$1" = -I ] || return 99
    if [ "$2" = -m ]; then
        printf 'pip\n' >> "$PROBE_EVENTS"
        return "$PROBE_PIP_STATUS"
    fi
    [ "$2" = -c ] || return 99
    case "$3" in
        *locate_file*)
            [ "$PROBE_EXPECT_DEFAULT" = 0 ] || [ -f "$PROBE_DEFAULT_DROPIN" ] || return 98
            printf 'lookup\n' >> "$PROBE_EVENTS"
            printf '%s\n' "$PROBE_MISSING_UNIT"
            ;;
        *) "$PROBE_PYTHON" -I "$PROBE_SCRIPT" "$3" ;;
    esac
}
mkdir() { :; }
wget() { :; }
install() { return 99; }
systemctl() { return 99; }
require_root_owned() { return 99; }
"""
    env = dict(
        os.environ,
        PROBE_EVENTS=str(events),
        PROBE_PIP_STATUS=str(pip_status),
        PROBE_MISSING_UNIT=str(tmp_path / "missing.service"),
        PROBE_PYTHON=sys.executable,
        PROBE_SCRIPT=str(probe),
        PROBE_DEFAULT_DROPIN=str(dropin),
        PROBE_EXPECT_DEFAULT=str(int(with_helper)),
    )
    env.pop("BASH_ENV", None)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc"],
        input=shell + branch,
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert result.returncode == pip_status, result.stdout + result.stderr
    expected = ["pip"]
    if not pip_status:
        if with_helper:
            expected.append("reload")
        expected.append("lookup")
    assert events.read_text().splitlines() == expected
    assert dropin.exists() is (with_helper and pip_status == 0)
    if dropin.exists():
        assert "[Service]\nEnvironment=MALLOC_ARENA_MAX=2\n" in dropin.read_text()
        assert dropin.stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("with_helper", [True, False])
def test_root_web_update_uses_new_allocator_helper_and_accepts_older_packages(
    monkeypatch, tmp_path, with_helper
):
    probe, events, dropin = _allocator_package_probe(tmp_path, with_helper)
    monkeypatch.setattr(ue.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ue, "is_container", lambda: False)
    monkeypatch.setattr(ue, "is_buildroot", lambda: False)
    from repeater import service_utils

    monkeypatch.setattr(
        service_utils,
        "ensure_native_allocator_default",
        lambda: pytest.fail("Must use the newly installed helper, not the imported old one"),
    )
    real_run = subprocess.run

    def run(cmd, **kwargs):
        assert cmd[:3] == ["/opt/openhop_repeater/venv/bin/python", "-I", "-c"]
        assert kwargs["cwd"] == "/"
        # Run the real provisioning prefix against the synthetic new package;
        # leave existing privileged plugin-unit installation to its own tests.
        prefix = cmd[3].split("unit = Path(", 1)[0]
        return real_run(
            [sys.executable, "-I", str(probe), prefix],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    monkeypatch.setattr(ue.subprocess, "run", run)
    assert ue._ensure_plugin_manager_service() is True
    assert (events.read_text().splitlines() if events.exists() else []) == (
        ["reload"] if with_helper else []
    )
    assert dropin.exists() is with_helper
    if dropin.exists():
        assert "[Service]\nEnvironment=MALLOC_ARENA_MAX=2\n" in dropin.read_text()
