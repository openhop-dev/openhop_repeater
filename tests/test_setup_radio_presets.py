"""Exercise only preset loading; never run the wizard or contact the API."""

import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("compact", [False, True], ids=["bundled", "compact-reordered"])
def test_offline_setup_loads_bundled_radio_presets(tmp_path, compact):
    presets = (ROOT / "radio-presets.json").read_text()
    data = json.loads(presets)
    if compact:
        presets = json.dumps(data, separators=(",", ":"), sort_keys=True)
    (tmp_path / "radio-presets.json").write_text(presets)

    # Only the external HTTP operation is replaced: simulate an offline install.
    curl = tmp_path / "curl"
    curl.write_text("#!/bin/sh\nexit 1\n")
    curl.chmod(0o755)
    script = (ROOT / "setup-radio-config.sh").read_text()
    loading = script.split("# Fetch config from API", 1)[1].split("# Display menu", 1)[0]
    result = subprocess.run(
        ["bash", "-c", "# Fetch config from API" + loading + '\nprintf "%s\\n" "$SETTINGS"'],
        cwd=tmp_path,
        env=dict(
            os.environ, SCRIPT_DIR=str(tmp_path), PATH=f"{tmp_path}{os.pathsep}{os.environ['PATH']}"
        ),
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    rows = [line for line in result.stdout.splitlines() if "|" in line]
    assert len(rows) == len(data["config"]["suggested_radio_settings"]["entries"])
    assert rows[0] == "Australia|915.800MHz / SF10 / BW250 / CR5|915.800|10|250|5"
    assert "EU/UK (Narrow)|869.618MHz / SF8 / BW62.5 / CR8|869.618|8|62.5|8" in rows
