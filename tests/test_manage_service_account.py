"""Run only account setup with shell fakes; never alter host accounts or files."""

import os
import re
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "manage.sh"


def _account_setup(flow):
    source = SCRIPT.read_text()
    helpers = "\n".join(
        re.findall(
            r"^ensure_service_(?:account|user_home)\(\) \{\n.*?^\}",
            source,
            re.MULTILINE | re.DOTALL,
        )
    )
    if flow == "install":
        setup = source.split('    echo ">>> Creating service user..."', 1)[1]
        setup = setup.split("    disable_legacy_services", 1)[0]
    else:
        setup = source.split('    echo "[2/9] Ensuring required directories..."', 1)[1]
        setup = setup.split('    echo "[3/9] Backing up configuration..."', 1)[0]
    return helpers + "\nsetup_account() {\n" + setup + "\n}\n"


@pytest.mark.parametrize("flow", ["install", "upgrade"])
@pytest.mark.parametrize(
    "user_exists,group_exists,groupadd_fails",
    [(0, 0, 0), (0, 1, 0), (1, 0, 0), (1, 1, 0), (1, 0, 1)],
)
def test_account_setup_supports_missing_or_existing_service_group(
    flow, user_exists, group_exists, groupadd_fails
):
    probe = r"""
set -eu
SERVICE_USER=repeater
DATA_DIR=/fake/repeater
INSTALL_DIR=/fake/install
CONFIG_DIR=/fake/config
LOG_DIR=/fake/log
primary_group=existing-primary
id() { [ "$1" = repeater ] && [ "$user_exists" = 1 ]; }
getent() {
    [ "$2" = repeater ] || return 1
    if [ "$1" = group ]; then [ "$group_exists" = 1 ];
    else printf 'repeater:x:123:456::/fake/repeater:/sbin/nologin\n'; fi
}
groupadd() {
    [ "$*" = '--system repeater' ] && [ "$group_exists" = 0 ] || return 1
    if [ "$groupadd_fails" = 1 ]; then
        echo 'simulated groupadd failure' >&2; return 1
    fi
    group_exists=1
}
useradd() {
    [ "${@: -1}" = repeater ] && [ "$user_exists" = 0 ] || return 1
    primary_group=default-other-group
    while [ "$#" -gt 0 ]; do
        if [ "$1" = --gid ]; then primary_group="$2"; break; fi
        shift
    done
    user_exists=1
}
mkdir() { :; }
usermod() { echo 'Unexpected existing-user change' >&2; return 1; }
chown() {
    [ "$user_exists" = 1 ] && [ "$group_exists" = 1 ] || {
        echo 'chown: invalid user or group: repeater:repeater' >&2; return 1;
    }
}
"""
    probe += _account_setup(flow)
    probe += '\nsetup_account\nsetup_account\nchown repeater:repeater /fake/config\nprintf "%s\\n" "$primary_group"\n'
    env = dict(
        os.environ,
        user_exists=str(user_exists),
        group_exists=str(group_exists),
        groupadd_fails=str(groupadd_fails),
    )
    env.pop("BASH_ENV", None)
    result = subprocess.run(
        ["bash", "--noprofile", "--norc"],
        input=probe,
        env=env,
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if groupadd_fails:
        assert result.returncode == 1
        assert result.stdout == ""
        assert result.stderr == "simulated groupadd failure\n"
        return
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == ""
    assert result.stdout.strip() == ("existing-primary" if user_exists else "repeater")
