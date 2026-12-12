"""Shared credential verification, safe parsing and adapter throttle boundaries."""

import io
import json
import secrets
import threading
from http.client import HTTPConnection
from types import SimpleNamespace
from wsgiref.simple_server import WSGIRequestHandler, make_server
from unittest.mock import Mock

import cherrypy
import pytest

from repeater.web.auth_endpoints import AuthEndpoints, _LoginThrottle


def _config():
    return {"repeater": {"security": {"admin_password": secrets.token_urlsafe(24)}}}


def _web_request(monkeypatch, username, password, *, forwarded="198.51.100.1"):
    monkeypatch.setattr(
        cherrypy,
        "request",
        SimpleNamespace(
            method="POST",
            headers={"X-Forwarded-For": forwarded},
            remote=SimpleNamespace(ip="203.0.113.7"),
            body=io.BytesIO(
                json.dumps(
                    {"username": username, "password": password, "client_id": "web-client"}
                ).encode()
            ),
        ),
    )
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(status=200, headers={}))


def test_forged_forwarded_header_cannot_reset_socket_peer_backoff(monkeypatch):
    throttle = _LoginThrottle(
        per_ip_threshold=1,
        per_user_threshold=99,
        global_threshold=99,
        base_backoff_sec=10,
        max_backoff_sec=10,
        time_fn=lambda: 1000.0,
    )
    jwt = SimpleNamespace(create_jwt=Mock(return_value="web-only-test-token"), expiry_minutes=60)
    config = _config()
    web = AuthEndpoints(config, jwt, None, login_throttle=throttle)
    _web_request(monkeypatch, "first-user", "incorrect", forwarded="198.51.100.1")
    assert json.loads(web.login())["success"] is False
    assert cherrypy.response.status == 429
    _web_request(
        monkeypatch,
        "admin",
        config["repeater"]["security"]["admin_password"],
        forwarded="198.51.100.2",
    )
    result = json.loads(web.login())
    assert cherrypy.response.status == 429
    assert result["retry_after"] == 10
    jwt.create_jwt.assert_not_called()


def test_shared_service_uses_live_credential_and_no_runtime_yaml_fields():
    from repeater.authentication import AuthResult, get_local_authentication

    config = _config()
    service = get_local_authentication(config)
    assert service is get_local_authentication(config)
    first = config["repeater"]["security"]["admin_password"]
    result = service.authenticate("admin", first, "203.0.113.8")
    assert isinstance(result, AuthResult)
    assert result.authenticated and result.subject == "local:admin" and result.configured
    assert result.retry_after == 0
    config["repeater"]["security"]["admin_password"] = secrets.token_urlsafe(24)
    assert not service.authenticate("admin", first, "203.0.113.8").authenticated
    assert service.authenticate(
        "admin", config["repeater"]["security"]["admin_password"], "203.0.113.8"
    ).authenticated
    assert set(config) == {"repeater"}
    assert set(config["repeater"]["security"]) == {"admin_password"}
    assert first not in repr(service) and first not in repr(result)


@pytest.mark.parametrize("value", [None, False, 123, [], {}, "", "\ud800"])
def test_unconfigured_or_malformed_credentials_fail_safe(value):
    from repeater.authentication import LocalAuthentication

    service = LocalAuthentication({"repeater": {"security": {"admin_password": value}}})
    assert not service.configured
    result = service.authenticate("admin", value, None)
    assert not result.authenticated and result.subject is None and not result.configured


@pytest.mark.parametrize("value", [None, False, 123, [], {}, object(), "\ud800"])
def test_malformed_inputs_do_not_raise_or_authenticate(value):
    from repeater.authentication import LocalAuthentication

    config = _config()
    service = LocalAuthentication(config)
    assert not service.authenticate(value, value, value).authenticated


def test_unicode_credentials_use_encoded_constant_time_comparison(monkeypatch):
    import hmac
    from repeater.authentication import LocalAuthentication

    config = _config()
    config["repeater"]["security"]["admin_password"] += "é"
    compare = Mock(wraps=hmac.compare_digest)
    monkeypatch.setattr(hmac, "compare_digest", compare)
    service = LocalAuthentication(config)
    assert service.authenticate(
        "admin", config["repeater"]["security"]["admin_password"], "203.0.113.8"
    ).authenticated
    assert compare.call_count >= 1
    assert all(isinstance(arg, bytes) for call in compare.call_args_list for arg in call.args)


def test_web_and_framework_neutral_adapter_share_backoff(monkeypatch):
    from repeater.authentication import get_local_authentication

    config = _config()
    web = AuthEndpoints(config, SimpleNamespace(expiry_minutes=60, create_jwt=Mock()), None)
    service = get_local_authentication(config)
    for _ in range(5):
        _web_request(monkeypatch, "admin", "incorrect")
        web.login()
    result = service.authenticate(
        "admin", config["repeater"]["security"]["admin_password"], "203.0.113.7"
    )
    assert not result.authenticated and result.retry_after > 0


@pytest.mark.parametrize(
    "payload",
    [
        [],
        None,
        {"username": None, "password": "incorrect", "client_id": "x"},
        {"username": "admin", "password": "incorrect", "client_id": None},
    ],
)
def test_web_malformed_required_fields_fail_safely_without_internal_error(monkeypatch, payload):
    jwt = SimpleNamespace(create_jwt=Mock(), expiry_minutes=60)
    web = AuthEndpoints(_config(), jwt, None)
    _web_request(monkeypatch, "admin", "incorrect")
    cherrypy.request.body = io.BytesIO(json.dumps(payload).encode())
    result = json.loads(web.login())
    assert result["error"] == "Missing required fields: username, password, client_id"
    assert cherrypy.response.status == 200
    jwt.create_jwt.assert_not_called()


class _QuietHandler(WSGIRequestHandler):
    def log_message(self, *args):
        pass


def test_real_web_dispatch_ignores_spoofed_forwarded_peer(monkeypatch):
    monkeypatch.setattr(cherrypy, "request", cherrypy._ThreadLocalProxy("request"))
    monkeypatch.setattr(cherrypy, "response", cherrypy._ThreadLocalProxy("response"))
    config = _config()
    jwt = SimpleNamespace(create_jwt=Mock(return_value="web-only-test-token"), expiry_minutes=60)
    throttle = _LoginThrottle(
        per_ip_threshold=1,
        per_user_threshold=99,
        global_threshold=99,
        base_backoff_sec=10,
        max_backoff_sec=10,
        time_fn=lambda: 1000.0,
    )
    web = AuthEndpoints(config, jwt, None, login_throttle=throttle)
    app = cherrypy.Application(SimpleNamespace(auth=web))
    with make_server("127.0.0.1", 0, app, handler_class=_QuietHandler) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
        try:
            for username, password, forwarded in (
                ("first-user", "incorrect", "198.51.100.1"),
                ("admin", config["repeater"]["security"]["admin_password"], "198.51.100.2"),
            ):
                connection.request(
                    "POST",
                    "/auth/login",
                    json.dumps(
                        {
                            "username": username,
                            "password": password,
                            "client_id": "real-web-client",
                        }
                    ),
                    {"Content-Type": "application/json", "X-Forwarded-For": forwarded},
                )
                response = connection.getresponse()
                result = json.loads(response.read())
                assert response.status == 429
                assert result["retry_after"] == 10
                assert response.headers["Retry-After"] == "10"
            jwt.create_jwt.assert_not_called()
        finally:
            connection.close()
            server.shutdown()
            worker.join(5)
        assert not worker.is_alive()


def test_shared_service_cache_retains_at_most_sixteen_config_identities():
    from repeater import authentication

    configs = [_config() for _ in range(20)]
    services = [authentication.get_local_authentication(config) for config in configs]
    assert len({id(service) for service in services}) == len(configs)
    assert len(authentication._SERVICES) <= 16
    assert authentication.get_local_authentication(configs[-1]) is services[-1]
