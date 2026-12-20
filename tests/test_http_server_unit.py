import io
import json
import logging
import sqlite3
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import cherrypy
import pytest

from repeater.web import http_server as hs


def _auth_server(storage_dir, daemon=None, config_path=None):
    server = hs.HTTPStatsServer.__new__(hs.HTTPStatsServer)
    server.config = {
        "repeater": {"security": {"jwt_secret": "test-shared-storage-secret"}},
        "storage": {"storage_dir": str(storage_dir)},
    }
    server.config_path = config_path
    server.daemon_instance = daemon
    return server


@pytest.mark.parametrize("alias", [False, True])
def test_auth_reuses_daemon_sqlite_handler(monkeypatch, tmp_path, alias):
    (tmp_path / "data").mkdir()
    shared = hs.SQLiteHandler(tmp_path / "data")
    storage_dir = shared.storage_dir
    if alias:
        storage_dir = tmp_path / "alias"
        storage_dir.symlink_to(shared.storage_dir, target_is_directory=True)
    server = _auth_server(storage_dir, SimpleNamespace(_get_sqlite_handler=lambda: shared))

    def unexpected_handler(*_args, **_kwargs):
        pytest.fail("Authentication constructed a duplicate SQLiteHandler")

    monkeypatch.setattr(hs, "SQLiteHandler", unexpected_handler)
    try:
        server._init_auth_handlers()
        assert server.sqlite_handler is shared
        assert server.token_manager.db is shared
        monkeypatch.setattr(hs, "WEBSOCKET_AVAILABLE", False)
        monkeypatch.setattr(cherrypy.engine, "exit", lambda: None)
        server.stop()
        assert shared.set_daemon_state("still-open", {"ok": True})
    finally:
        shared._connect().close()


@pytest.mark.parametrize(
    "mode", ["standalone", "missing_getter", "noncallable_getter", "no_storage", "other_path"]
)
def test_auth_sqlite_handler_fallback(monkeypatch, tmp_path, mode):
    if mode == "other_path":
        (tmp_path / "shared").mkdir()
    shared = hs.SQLiteHandler(tmp_path / "shared") if mode == "other_path" else None
    daemon = {
        "standalone": None,
        "missing_getter": SimpleNamespace(),
        "noncallable_getter": SimpleNamespace(_get_sqlite_handler=None),
        "no_storage": SimpleNamespace(_get_sqlite_handler=lambda: None),
        "other_path": SimpleNamespace(_get_sqlite_handler=lambda: shared),
    }[mode]
    server = _auth_server(tmp_path / "auth", daemon)
    created = []
    handler_type = hs.SQLiteHandler

    def create_handler(path):
        handler = handler_type(path)
        created.append(handler)
        return handler

    monkeypatch.setattr(hs, "SQLiteHandler", create_handler)
    try:
        server._init_auth_handlers()
        assert created == [server.sqlite_handler]
        assert server.token_manager.db is server.sqlite_handler
        assert server.sqlite_handler.sqlite_path == tmp_path / "auth" / "repeater.db"
        assert server.sqlite_handler is not shared
    finally:
        for handler in created:
            handler._connect().close()
        if shared is not None:
            shared._connect().close()


def test_shared_auth_storage_thread_isolation_and_revocation(tmp_path):
    shared = hs.SQLiteHandler(tmp_path)
    server = _auth_server(tmp_path, SimpleNamespace(_get_sqlite_handler=lambda: shared))
    try:
        server._init_auth_handlers()
        assert server.token_manager.db is shared
        token_id, key = server.token_manager.create_token("shared-test")
        ready = threading.Barrier(3, timeout=5)
        revoked = threading.Barrier(3, timeout=5)

        def worker(number):
            conn = shared._connect()
            try:
                assert server.token_manager.verify_token(key)["id"] == token_id
                assert not conn.in_transaction
                assert shared.get_recent_packets(1) == []
                assert conn.row_factory is sqlite3.Row
                assert shared.set_daemon_state(str(number), {"value": number})
                assert shared.get_daemon_state(str(number)) == {"value": number}
                assert server.token_manager.verify_token(key)["id"] == token_id
                assert server.token_manager.db._connect() is conn
                assert not conn.in_transaction
                ready.wait()
                revoked.wait()
                assert server.token_manager.verify_token(key) is None
                return id(conn)
            finally:
                conn.close()

        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(worker, number) for number in range(2)]
            ready.wait()
            assert server.token_manager.revoke_token(token_id)
            revoked.wait()
            connections = [future.result(timeout=10) for future in futures]
        assert len(set(connections)) == 2
        assert id(shared._connect()) not in connections
    finally:
        shared._connect().close()
        auth_handler = getattr(server, "sqlite_handler", shared)
        if auth_handler is not shared:
            auth_handler._connect().close()


def test_log_buffer_emit_collects_messages():
    buf = hs.LogBuffer(max_lines=2)
    rec1 = logging.LogRecord("x", logging.INFO, __file__, 1, "hello", (), None)
    rec2 = logging.LogRecord("x", logging.ERROR, __file__, 2, "boom", (), None)
    rec3 = logging.LogRecord("x", logging.WARNING, __file__, 3, "warn", (), None)

    buf.emit(rec1)
    buf.emit(rec2)
    buf.emit(rec3)

    assert len(buf.logs) == 2
    assert buf.logs[-1]["level"] == "WARNING"
    assert "warn" in buf.logs[-1]["message"]


def test_log_buffer_emit_redacts_sensitive_values():
    buf = hs.LogBuffer(max_lines=5)
    rec = logging.LogRecord(
        "auth",
        logging.DEBUG,
        __file__,
        10,
        "auth password=secret123 token=abc123 Authorization: Bearer deadbeef",
        (),
        None,
    )

    buf.emit(rec)

    assert len(buf.logs) == 1
    entry = buf.logs[0]
    assert "secret123" not in entry["message"]
    assert "abc123" not in entry["message"]
    assert "deadbeef" not in entry["message"]
    assert "[REDACTED]" in entry["message"]
    assert "raw_message" not in entry


def test_log_buffer_emit_includes_exception_text_without_crashing():
    buf = hs.LogBuffer(max_lines=5)
    try:
        raise RuntimeError("boom password=secret123")
    except RuntimeError:
        rec = logging.LogRecord(
            "x",
            logging.ERROR,
            __file__,
            20,
            "failure while sending advert",
            (),
            sys.exc_info(),
        )

    buf.emit(rec)

    assert len(buf.logs) == 1
    assert "exception" in buf.logs[0]
    assert "RuntimeError" in buf.logs[0]["exception"]
    assert "secret123" not in buf.logs[0]["exception"]


def test_doc_endpoint_routes_and_openapi_json_paths(monkeypatch):
    api = SimpleNamespace(docs=lambda: "docs-html")
    doc = hs.DocEndpoint(api)

    assert doc.index() == "docs-html"
    assert doc.docs() == "docs-html"

    monkeypatch.setattr(
        cherrypy, "response", SimpleNamespace(headers={}, status=200), raising=False
    )

    # success path
    monkeypatch.setattr("builtins.open", lambda *args, **kwargs: io.StringIO("openapi: 3.0.0\n"))
    out = doc.openapi_json()
    assert cherrypy.response.headers["Content-Type"] == "application/json"
    assert b"openapi" in out

    # not found
    def _missing(*_args, **_kwargs):
        raise FileNotFoundError

    monkeypatch.setattr("builtins.open", _missing)
    out = doc.openapi_json()
    assert cherrypy.response.status == 404
    assert b"not found" in out

    # generic error
    def _err(*_args, **_kwargs):
        raise RuntimeError("bad")

    monkeypatch.setattr("builtins.open", _err)
    out = doc.openapi_json()
    assert cherrypy.response.status == 500
    assert b"Error loading OpenAPI spec" in out


def test_stats_app_index_and_default_routing(monkeypatch, tmp_path):
    index_html = tmp_path / "index.html"
    index_html.write_text("<html>ok</html>", encoding="utf-8")

    fake_api = SimpleNamespace(config_manager=object(), docs=lambda: "d")
    monkeypatch.setattr(hs, "APIEndpoints", lambda *args, **kwargs: fake_api)

    app = hs.StatsApp(config={"web": {"web_path": str(tmp_path)}})

    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="GET"), raising=False)
    assert app.index() == "<html>ok</html>"

    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="OPTIONS"), raising=False)
    assert app.default("anything") == ""

    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="GET"), raising=False)
    with pytest.raises(cherrypy.NotFound):
        app.default("api")
    with pytest.raises(cherrypy.NotFound):
        app.default("api", "unknown")
    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="OPTIONS"), raising=False)
    with pytest.raises(cherrypy.NotFound):
        app.default("api")
    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="GET"), raising=False)

    assert app.default("ws", "packets") == ""
    assert app.default("plugins") == "<html>ok</html>"
    assert app.default("route") == "<html>ok</html>"


def test_root_sensor_api_aliases_are_not_exposed(monkeypatch, tmp_path):
    (tmp_path / "index.html").write_text("<html>ok</html>", encoding="utf-8")
    fake_api = SimpleNamespace(config_manager=object(), docs=lambda: "d")
    monkeypatch.setattr(hs, "APIEndpoints", lambda *args, **kwargs: fake_api)
    app = hs.StatsApp(config={"web": {"web_path": str(tmp_path)}})
    monkeypatch.setattr(cherrypy, "request", SimpleNamespace(method="GET"), raising=False)

    for name in ("sensors_config", "sensors_config_update", "sensors_types", "sensors_read"):
        assert not hasattr(app, name)
        with pytest.raises(cherrypy.NotFound):
            app.default(name)
    assert app.default("sensors") == "<html>ok</html>"


def test_stats_app_exposes_compiled_ui_favicon(monkeypatch, tmp_path):
    favicon = b"compiled-ui-favicon"
    (tmp_path / "favicon.ico").write_bytes(favicon)

    fake_api = SimpleNamespace(config_manager=object(), docs=lambda: "d")
    monkeypatch.setattr(hs, "APIEndpoints", lambda *args, **kwargs: fake_api)
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(headers={}), raising=False)

    app = hs.StatsApp(config={"web": {"web_path": str(tmp_path)}})

    assert app.favicon_ico() == favicon
    assert cherrypy.response.headers["Content-Type"] == "image/x-icon"


def test_stats_app_index_error_paths(monkeypatch, tmp_path):
    fake_api = SimpleNamespace(config_manager=object(), docs=lambda: "d")
    monkeypatch.setattr(hs, "APIEndpoints", lambda *args, **kwargs: fake_api)

    app = hs.StatsApp(config={"web": {"web_path": str(tmp_path)}})

    with pytest.raises(cherrypy.HTTPError):
        app.index()

    # Force generic open() exception branch
    def _explode(*_args, **_kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr("builtins.open", _explode)
    (tmp_path / "index.html").write_text("ignored", encoding="utf-8")
    with pytest.raises(cherrypy.HTTPError):
        app.index()


def test_stats_app_resolves_legacy_plugin_web_path(tmp_path, monkeypatch):
    plugins_root = tmp_path / "plugins"
    plugin_id = "waev.outpost"
    release = plugins_root / plugin_id / "releases" / "0.9.400"
    ui = release / "ui"
    ui.mkdir(parents=True)
    (ui / "index.html").write_text("<html>plugin</html>", encoding="utf-8")
    manifest = {
        "schema": 1,
        "id": plugin_id,
        "name": "Outpost",
        "version": "0.9.400",
        "description": "Outpost UI",
        "ui": {"type": "application", "entry": "ui/index.html"},
    }
    (release / "openhop-plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    (plugins_root / plugin_id / "state.json").write_text(
        json.dumps({"id": plugin_id, "version": "0.9.400", "enabled": True, "source": "catalogue"}),
        encoding="utf-8",
    )
    (plugins_root / plugin_id / "current").symlink_to(Path("releases/0.9.400"))

    fake_api = SimpleNamespace(config_manager=object(), docs=lambda: "d")
    monkeypatch.setattr(hs, "APIEndpoints", lambda *args, **kwargs: fake_api)

    legacy_cfg_path = plugins_root / plugin_id / "releases" / "0.9.386" / "ui"
    app = hs.StatsApp(
        config={"plugins": {"root": str(plugins_root)}, "web": {"web_path": str(legacy_cfg_path)}}
    )

    resolved = app._resolve_html_dir()
    assert resolved.endswith(f"{plugin_id}/current/ui")


def test_http_server_utility_methods(monkeypatch, tmp_path):
    def _fake_init_auth(self):
        self.jwt_handler = object()
        self.token_manager = object()

    monkeypatch.setattr(hs.HTTPStatsServer, "_init_auth_handlers", _fake_init_auth)
    monkeypatch.setattr(
        hs,
        "StatsApp",
        lambda *args, **kwargs: SimpleNamespace(api=SimpleNamespace(config_manager=object())),
    )
    monkeypatch.setattr(hs, "AuthEndpoints", lambda *args, **kwargs: object())
    monkeypatch.setattr(hs, "DocEndpoint", lambda *_args, **_kwargs: object())

    server = hs.HTTPStatsServer(
        config={"web": {"cors_enabled": False}}, config_path=str(Path(tmp_path) / "cfg.yml")
    )

    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(headers={}), raising=False)
    out = server._json_error_handler(401, "no", "", "")
    assert '"success": false' in out

    install_called = {"v": False}
    monkeypatch.setattr(hs.cherrypy_cors, "install", lambda: install_called.__setitem__("v", True))
    server._setup_server_cors()
    assert install_called["v"] is True

    exited = {"v": False}
    monkeypatch.setattr(
        cherrypy,
        "engine",
        SimpleNamespace(exit=lambda: exited.__setitem__("v", True)),
        raising=False,
    )
    server.stop()
    assert exited["v"] is True


def test_cors_response_headers_allow_bearer_preflight_without_credentials():
    headers = dict(hs._cors_response_headers())

    assert headers["Access-Control-Allow-Origin"] == "*"
    assert "OPTIONS" in headers["Access-Control-Allow-Methods"]
    assert "Authorization" in headers["Access-Control-Allow-Headers"]
    assert "Access-Control-Allow-Credentials" not in headers
