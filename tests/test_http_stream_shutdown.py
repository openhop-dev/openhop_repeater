"""Exercise CherryPy's worker join in a child so a stuck stream can't hang pytest."""

import subprocess
import sys


def test_http_stop_ends_open_event_streams(tmp_path):
    script = r"""
import http.client, pathlib, socket, sys, threading
from types import SimpleNamespace
from repeater.web import http_server as hs

root = pathlib.Path(sys.argv[1])
config = {"repeater": {"security": {"jwt_secret": "temporary-stream-test-secret-only"}},
          "storage": {"storage_dir": str(root)}}
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
hs.WEBSOCKET_AVAILABLE = False
server = hs.HTTPStatsServer(host="127.0.0.1", port=port, config=config,
                            config_path=str(root / "config.yaml"))
api = server.app.api
api.companion._get_bridge = lambda **kw: SimpleNamespace(get_public_key=lambda: bytes(32))
api.plugins._client_or_raise = lambda: SimpleNamespace(progress=lambda *a, **kw: {"state": "running"})
api.daemon_instance = SimpleNamespace(discovery_helper=SimpleNamespace(
    get_session_snapshot=lambda sid: {"id": sid}, get_events_since=lambda *a: {}))
headers = {"Authorization": "Bearer " + server.jwt_handler.create_jwt("admin", "test")}
server.start()
connections = []
responses = []
for endpoint in ("companion/events", "logs_stream", "gps_stream", "cad_calibration_stream",
                 "discover_neighbors_stream?session_id=test", "plugins/progress?id=test",
                 "update/progress"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connections.append(conn)
    conn.request("GET", "/api/" + endpoint, headers=headers)
    response = conn.getresponse()
    assert response.status == 200 and b"connected" in response.readline(), endpoint
    responses.append(response)

stop = threading.Thread(target=server.stop)
stop.start()
stop.join(3)  # RepeaterDaemon._shutdown's budget for HTTP
assert not stop.is_alive(), "HTTP stop still waiting for event streams"
assert not api.companion._sse_clients and not hs._log_buffer._subscribers
for response in responses:
    response.read()  # A clean end to the chunked response, not a dropped connection.
"""
    subprocess.run([sys.executable, "-c", script, str(tmp_path)], check=True, timeout=10)
