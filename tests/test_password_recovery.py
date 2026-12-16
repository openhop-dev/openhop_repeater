"""Restricted recovery must expose diagnostics alone, never operational APIs."""

import http.client
import threading

import pytest

from repeater.credential_store import PasswordStorageError


def test_restricted_server_has_no_login_config_or_radio_endpoints():
    from repeater.password_recovery import recovery_server

    error = PasswordStorageError("invalid_password", "repeater.security.admin_password")
    with recovery_server("127.0.0.1", 0, error) as server:
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            connection = http.client.HTTPConnection(*server.server_address, timeout=3)
            connection.request("GET", "/")
            response = connection.getresponse()
            page = response.read().decode()
            assert response.status == 503
            assert "15 UTF-8 bytes" in page and "restart" in page.lower()
            assert "<form" not in page and "<script" not in page
            for method, path in [
                ("GET", "/api/stats"),
                ("POST", "/auth/login"),
                ("POST", "/api/config_import"),
                ("GET", "/mcp"),
            ]:
                connection.request(method, path)
                response = connection.getresponse()
                response.read()
                assert response.status in (404, 405)
                assert response.getheader("Set-Cookie") is None
        finally:
            server.shutdown()
            thread.join(3)


@pytest.mark.parametrize(
    "password_field,encoded_field,error_code",
    [
        ("admin_password", None, "invalid_password"),
        ("guest_password", 4, "invalid_hash"),
        ("guest_password", 5, "invalid_hash"),
        ("ro_password", 4, "invalid_hash"),
        ("ro_password", 5, "invalid_hash"),
    ],
)
def test_startup_failure_never_constructs_daemon(
    tmp_path, monkeypatch, password_field, encoded_field, error_code
):
    import sys
    import yaml
    import repeater.main as main_module
    from repeater import password_recovery
    from repeater.passwords import hash_password

    security = {"hash_passwords": True, "admin_password": "test-admin"}
    if encoded_field is None:
        security[password_field] = "oversize-secret-password"
    else:
        record = hash_password("test-role")
        parts = record["argon2id"].split("$")
        parts[encoded_field] = parts[encoded_field][:-1] + "B"
        record["argon2id"] = "$".join(parts)
        security[password_field] = record

    path = tmp_path / "config.yaml"
    path.write_text(
        yaml.safe_dump(
            {
                "repeater": {"security": security},
                "http": {"enabled": True, "host": "127.0.0.1", "port": 0},
            }
        )
    )
    before = path.read_bytes()
    seen = []

    def forbidden_daemon(*args, **kwargs):
        pytest.fail("radio daemon constructed before password preflight")

    monkeypatch.setattr(main_module, "RepeaterDaemon", forbidden_daemon)
    monkeypatch.setattr(
        password_recovery,
        "serve_recovery",
        lambda settings, error: seen.append((settings, error.code)),
    )
    monkeypatch.setattr(sys, "argv", ["openhop-repeater", "--config", str(path)])
    main_module.main()
    assert seen == [({"enabled": True, "host": "127.0.0.1", "port": 0}, error_code)]
    assert path.read_bytes() == before
