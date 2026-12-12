"""The offline notes route inherits the real /api authentication boundary."""

import json
import subprocess
import sys


def test_release_notes_authenticated_http_and_methods(tmp_path):
    script = r"""
import json, pathlib, socket, sys, urllib.request, urllib.error
import yaml
from repeater.web import http_server as hs
from repeater.web import update_endpoints as ue

def offline(*args, **kwargs):
    raise AssertionError("Release notes must never fetch GitHub")
ue._fetch_url = offline
root = pathlib.Path(sys.argv[1])
(root / "index.html").write_text("<html>UI</html>")
config = {"repeater": {"security": {"jwt_secret": "release-notes-test-only-secret-key"}},
          "storage": {"storage_dir": str(root / "storage")}, "web": {"web_path": str(root)}}
path = root / "config.yaml"
path.write_text(yaml.safe_dump(config))
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
hs.WEBSOCKET_AVAILABLE = False
server = hs.HTTPStatsServer(host="127.0.0.1", port=port, config=config, config_path=str(path))
base = f"http://127.0.0.1:{port}"
def call(route, token=None, method="GET"):
    headers = {"Authorization": "Bearer " + token} if token else {}
    request = urllib.request.Request(base + route, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
try:
    server.start()
    token = server.jwt_handler.create_jwt("admin", "test-client")
    route = "/api/update/release_notes"
    denied = call(route)[0]
    status, payload = call(route, token)
    parsed = json.loads(payload)
    methods = [call(route, token, method)[0] for method in
               ("OPTIONS", "POST", "PUT", "PATCH", "DELETE", "HEAD")]
    print(json.dumps({"denied": denied, "status": status,
                     "keys": sorted(parsed), "success": parsed["success"],
                     "installed_string": isinstance(parsed["installed"], str),
                     "applicable_bool": isinstance(parsed["applicable"], bool),
                     "methods": methods}))
finally:
    server.stop()
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    facts = json.loads(result.stdout.strip().splitlines()[-1])
    assert facts == {
        "denied": 401,
        "status": 200,
        "keys": ["applicable", "installed", "release", "success"],
        "success": True,
        "installed_string": True,
        "applicable_bool": True,
        "methods": [204, 405, 405, 405, 405, 405],
    }
