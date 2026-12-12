"""Credential rotation races through real handlers and private temporary configuration."""

import copy
import io
import json
import threading
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from types import SimpleNamespace

import cherrypy
import pytest
import yaml

from repeater.authentication import admin_credential_state
from repeater.config_manager import ConfigManager
from repeater.handler_helpers.mesh_cli import MeshCLI
from repeater.web.auth.jwt_handler import JWTHandler
from repeater.web.auth_endpoints import AuthEndpoints

OLD = "synthetic-old-password"
NEW = "synthetic-new-password"
SECRET = "synthetic-signing-key-at-least-32-bytes"


@pytest.fixture
def rotation(tmp_path, monkeypatch):
    config = {
        "setup_completed": True,
        "repeater": {"security": {"admin_password": OLD, "jwt_secret": SECRET}},
        "mcp": {"enabled": False},
    }
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    manager = ConfigManager(str(path), config)
    handler = JWTHandler(SECRET, credential_state=lambda: admin_credential_state(config))
    api_keys = SimpleNamespace(verify_token=lambda token: None)
    auth = AuthEndpoints(config, handler, api_keys, manager)
    response = SimpleNamespace(status=200, headers={})
    monkeypatch.setattr(cherrypy, "response", response)
    monkeypatch.setattr(cherrypy, "config", {"jwt_handler": handler, "token_manager": api_keys})

    def call(endpoint, body=None, token=None):
        response.status = 200
        request = SimpleNamespace(
            method="POST",
            headers={"Authorization": "Bearer " + token} if token else {},
            body=io.BytesIO(json.dumps(body or {}).encode()),
            params={},
            remote=SimpleNamespace(ip="203.0.113.8"),
        )
        monkeypatch.setattr(cherrypy, "request", request)
        result = json.loads(getattr(auth, endpoint)())
        return result, response.status

    def rotate():
        result = manager.update_and_save(
            {"repeater": {"security": {"admin_password": NEW, "jwt_secret": SECRET}}},
            live_update=False,
        )
        assert result["saved"] is True

    return SimpleNamespace(
        config=config,
        path=path,
        manager=manager,
        handler=handler,
        auth=auth,
        call=call,
        rotate=rotate,
    )


def test_login_does_not_bind_old_password_to_a_rotated_credential(rotation, monkeypatch):
    authenticate = rotation.auth.local_authentication.authenticate

    def checked_before_rotation(*args, **kwargs):
        result = authenticate(*args, **kwargs)
        assert result.authenticated
        rotation.rotate()
        return result

    monkeypatch.setattr(rotation.auth.local_authentication, "authenticate", checked_before_rotation)
    result, status = rotation.call(
        "login", {"username": "admin", "password": OLD, "client_id": "synthetic-client"}
    )
    assert rotation.config["repeater"]["security"]["admin_password"] == NEW
    assert result["success"] is False and status == 401 and "token" not in result
    monkeypatch.setattr(rotation.auth.local_authentication, "authenticate", authenticate)
    fresh, status = rotation.call(
        "login", {"username": "admin", "password": NEW, "client_id": "synthetic-client"}
    )
    assert fresh["success"] is True and status == 200
    assert rotation.handler.verify_jwt(fresh["token"])


def test_refresh_does_not_rebind_a_verified_session_after_rotation(rotation, monkeypatch):
    token = rotation.handler.create_jwt("admin", "synthetic-client")
    verify = rotation.handler.verify_jwt

    def checked_before_rotation(value):
        payload = verify(value)
        assert payload
        rotation.rotate()
        return payload

    monkeypatch.setattr(rotation.handler, "verify_jwt", checked_before_rotation)
    result, status = rotation.call("refresh", token=token)
    assert result["success"] is False and status == 401 and "token" not in result
    assert verify(token) is None


def test_failed_cli_password_commit_preserves_memory_disk_and_sessions(rotation, monkeypatch):
    cli = MeshCLI(str(rotation.path), rotation.config, rotation.manager)
    before = rotation.path.read_bytes()
    memory = copy.deepcopy(rotation.config)
    security = rotation.config["repeater"]["security"]
    token = rotation.handler.create_jwt("admin", "synthetic-client")

    def fail_replace(*args, **kwargs):
        raise OSError("synthetic replacement failure")

    monkeypatch.setattr("repeater.config_manager.os.replace", fail_replace)
    result = cli.handle_command(b"\0" * 32, "password " + NEW, is_admin=True, local=True)
    assert "Error" in result and rotation.path.read_bytes() == before
    assert rotation.config == memory
    assert rotation.config["repeater"]["security"] is security
    assert rotation.handler.verify_jwt(token)


@pytest.mark.parametrize("entrypoint", ["cli", "web"])
def test_password_candidate_is_private_until_persistence_commits(rotation, monkeypatch, entrypoint):
    observed = []

    def refuse_commit(candidate, **kwargs):
        observed.append(rotation.config["repeater"]["security"]["admin_password"])
        assert candidate["repeater"]["security"]["admin_password"] == NEW
        return False

    monkeypatch.setattr(rotation.manager, "_persist_config", refuse_commit)
    token = rotation.handler.create_jwt("admin", "synthetic-client")
    if entrypoint == "cli":
        cli = MeshCLI(str(rotation.path), rotation.config, rotation.manager)
        assert "Error" in cli._cmd_password("password " + NEW)
    else:
        result, status = rotation.call(
            "change_password", {"current_password": OLD, "new_password": NEW}, token
        )
        assert result["success"] is False and status == 500
    assert observed == [OLD]
    assert rotation.config["repeater"]["security"]["admin_password"] == OLD
    assert rotation.handler.verify_jwt(token)


def test_jwt_issuance_serializes_with_a_real_concurrent_rotation(rotation, monkeypatch):
    entered, release, rotating = threading.Event(), threading.Event(), threading.Event()
    create = rotation.handler.create_jwt

    def paused_create(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        return create(*args, **kwargs)

    def rotate():
        rotating.set()
        rotation.rotate()

    monkeypatch.setattr(rotation.handler, "create_jwt", paused_create)
    with ThreadPoolExecutor(max_workers=2) as pool:
        login = pool.submit(
            rotation.call,
            "login",
            {"username": "admin", "password": OLD, "client_id": "synthetic-client"},
        )
        changing = None
        try:
            assert entered.wait(2)
            changing = pool.submit(rotate)
            assert rotating.wait(2)
            with pytest.raises(FutureTimeoutError):
                changing.result(timeout=0.1)
        finally:
            release.set()
        result, status = login.result(timeout=3)
        assert changing is not None
        changing.result(timeout=3)
    assert result["success"] is True and status == 200
    # The token was issued first, then invalidated, never rebound to the new state.
    assert rotation.handler.verify_jwt(result["token"]) is None


def test_web_password_change_keeps_a_cli_credential_change_made_meanwhile(rotation, monkeypatch):
    """The web handler must not copy a security section a CLI save replaced."""
    import repeater.web.auth_endpoints as auth_endpoints

    rotation.config["repeater"]["security"]["ro_password"] = "readonly"
    cli = MeshCLI(str(rotation.path), rotation.config, rotation.manager)
    token = rotation.handler.create_jwt("admin", "synthetic-client")
    matches = auth_endpoints.password_matches

    def cli_clears_ro_password(*args):
        # Runs after the web handler read the section, before it takes the lock.
        assert cli.handle_command(b"\0" * 32, "set ro.password", is_admin=True, local=True) == "OK"
        return matches(*args)

    monkeypatch.setattr(auth_endpoints, "password_matches", cli_clears_ro_password)
    result, status = rotation.call(
        "change_password", {"current_password": OLD, "new_password": NEW}, token
    )
    assert result["success"] is True and status == 200
    saved = yaml.safe_load(rotation.path.read_text(encoding="utf-8"))["repeater"]["security"]
    for security in (saved, rotation.config["repeater"]["security"]):
        assert security["admin_password"] == NEW
        assert not security.get("ro_password")
