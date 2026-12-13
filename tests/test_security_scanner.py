"""Run the declared security hook against real clean and unscannable files."""

import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("case", ["clean", "syntax_error", "finding"])
def test_security_hook_checks_files_and_fails_closed(tmp_path, case):
    source = tmp_path / "probe.py"
    source.write_text(
        {
            "clean": 'answer = "safe"\n',
            "syntax_error": "def invalid(:\n",
            "finding": 'import pickle\npickle.loads(b"untrusted")\n',
        }[case]
    )
    config = yaml.safe_load((ROOT / ".pre-commit-config.yaml").read_text())
    hook = next(h for repo in config["repos"] for h in repo["hooks"] if h["id"] == "bandit")
    command = shlex.split(hook.get("entry", "python -m bandit"))
    if command[0] == "python":
        command[0] = sys.executable
    result = subprocess.run(
        [*command, *hook.get("args", []), "-f", "json", str(source)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=20,
    )
    report = json.loads(result.stdout)
    if case == "syntax_error":
        assert report["errors"] and report["errors"][0]["filename"] == str(source)
        assert result.returncode != 0, "security hook accepted an unscanned file"
    elif case == "clean":
        assert result.returncode == 0 and not report["errors"] and not report["results"]
    else:
        assert result.returncode != 0 and report["results"] and not report["errors"]
