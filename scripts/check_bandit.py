"""Keep Bandit findings and scanner failures fatal to the security hook."""

import json

# The hook invokes the installed scanner with an argument array, never a shell.
import subprocess  # nosec B404
import sys


def main():
    result = subprocess.run(  # nosec B603
        [sys.executable, "-m", "bandit", *sys.argv[1:], "-f", "json"],
        capture_output=True,
        text=True,
        check=False,
    )
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    try:
        report = json.loads(result.stdout)
    except ValueError:
        return 1
    if not isinstance(report, dict) or not isinstance(report.get("errors"), list):
        return 1
    return 1 if report["errors"] else result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
