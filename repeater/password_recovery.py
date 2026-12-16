"""Diagnostics-only HTTP server used before any operational daemon exists."""

import html
import logging
from http.server import BaseHTTPRequestHandler, HTTPServer

logger = logging.getLogger(__name__)
_MESSAGES = {
    "blank_admin_password": "An administrator password containing only whitespace cannot be migrated safely. Set a valid password locally, or clear it explicitly for first-run setup.",  # nosec B105 # diagnostic text
    "password_conflict": "Use different passwords for administrator, guest and read-only roles. Correct the indicated field locally.",  # nosec B105 # diagnostic text
    "invalid_password": "A configured password must be text, fit within 15 UTF-8 bytes and contain no NUL. Correct the indicated field locally.",  # nosec B105 # diagnostic text
    "invalid_hash": "A configured password hash is invalid or uses unsupported parameters. Repair it locally using a supported verifier or a new compliant password.",
    "core_upgrade_required": "The installed OpenHop Core needs asynchronous login support. Upgrade Core before enabling hashed radio credentials.",
    "conflicting_credentials": "Inline and file-backed credentials disagree. Resolve the credential sources locally before restarting.",
}


def recovery_server(host, port, error):
    message = _MESSAGES.get(
        error.code,
        "Password storage could not be loaded or committed securely. Check the credential source, its permissions and configuration locally.",
    )
    # Only our explicit safe error fields enter HTML, never exception text.
    details = html.escape(f"{error.code}: {error.path}")
    page = (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>OpenHop — password storage error</title><style>"
        "body{margin:0;padding:24px;background:#090d16;color:#e9edf5;font:16px/1.6 system-ui}"
        "main{max-width:640px;margin:8vh auto;padding:clamp(20px,5vw,40px);background:#111827;border:1px solid #ef6868;border-radius:20px}"
        "h1{font-size:clamp(24px,5vw,32px);line-height:1.2}code{overflow-wrap:anywhere;color:#fca5a5}"
        "p{overflow-wrap:anywhere}</style><main><h1>Password storage requires attention</h1>"
        f"<p>{html.escape(message)}</p><p><code>{details}</code></p>"
        "<p>Repeater operation is stopped. No radio, login, application data or configuration controls are available on this page.</p>"
        "<p>Repair the configuration on the host, then restart OpenHop. Password hashing has not been disabled automatically.</p></main></html>"
    ).encode("utf-8")

    class RecoveryHandler(BaseHTTPRequestHandler):
        server_version = "OpenHop"
        sys_version = ""

        def handle(self):
            self.connection.settimeout(5)
            super().handle()

        def _reply(self, status, body=b""):
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
            )
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._reply(503, page) if self.path == "/" else self._reply(404)

        def do_POST(self):
            self._reply(405)

        do_PUT = do_POST
        do_DELETE = do_POST
        do_PATCH = do_POST
        do_OPTIONS = do_POST
        do_HEAD = do_POST

        def log_message(self, *args):
            # Never log attacker-supplied request URLs/headers.
            pass

    return HTTPServer((host, port), RecoveryHandler)


def serve_recovery(settings, error):
    logger.error("%s", error)
    if settings.get("enabled", True) is not True:
        raise SystemExit(1)
    host = str(settings.get("host") or "0.0.0.0")  # nosec B104 -- preserve configured LAN bind
    port = int(settings.get("port", 8000))
    with recovery_server(host, port, error) as server:
        logger.error("Serving restricted password diagnostics; repair locally and restart")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
