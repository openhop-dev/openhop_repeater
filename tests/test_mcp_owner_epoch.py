"""Current owner authority is required at each MCP mutation commit boundary."""

from types import SimpleNamespace
import threading
from concurrent.futures import ThreadPoolExecutor

import cherrypy
import pytest

from repeater.authentication import admin_credential_state
from repeater.mcp.config import parse_settings
from repeater.mcp.tokens import MCPTokenStore
from repeater.web.auth.cherrypy_tool import check_auth
from repeater.web.mcp_endpoints import MCPAdminAPI
from tests.test_auth_credential_rotation import rotation as rotation


@pytest.fixture
def owner(rotation, monkeypatch):
    profile = {"enabled": True, "host": "127.0.0.1", "public_url": "http://127.0.0.1:8001/mcp"}
    updates = {"mcp": profile, "storage": {"storage_dir": str(rotation.path.parent / "state")}}
    assert rotation.manager.update_and_save(updates, live_update=False)["saved"]
    settings = parse_settings(rotation.config)
    store = MCPTokenStore(
        rotation.path.parent / "state" / "mcp",
        lambda: admin_credential_state(rotation.config),
    )
    daemon = SimpleNamespace(
        config=rotation.config,
        mcp_service=SimpleNamespace(
            service=SimpleNamespace(settings=settings, store=store),
            health=lambda **kwargs: {
                "state": "running",
                "reason": "ready",
                "effective_endpoint": settings.endpoint,
            },
        ),
    )
    api = MCPAdminAPI(rotation.config, rotation.manager, daemon, str(rotation.path))
    token = rotation.handler.create_jwt("admin", "synthetic-owner")
    request = SimpleNamespace(
        method="POST",
        path_info="/api/mcp/create_token",
        params={},
        headers={"Authorization": "Bearer " + token},
        hooks=cherrypy._cprequest.HookMap(["before_finalize"]),
    )
    monkeypatch.setattr(cherrypy, "request", request)
    yield SimpleNamespace(
        api=api, store=store, settings=settings, request=request, token=token, rotation=rotation
    )
    store.close()


def prepare(owner, endpoint):
    request = owner.request
    request.path_info = "/api/mcp/" + endpoint
    request.json = {
        "create_token": {"name": "new-agent", "access": "read_write"},
        "settings": {"host": "127.0.0.2", "public_url": ""},
        "revoke_token": {"id": "synthetic-absent-token"},
    }[endpoint]
    check_auth()
    assert request.user["auth_type"] == "jwt"


@pytest.mark.parametrize("endpoint", ["create_token", "settings", "revoke_token"])
@pytest.mark.parametrize("phase", ["before_handler", "lock_wait"])
def test_rotated_owner_cannot_commit_mcp_mutation(owner, monkeypatch, endpoint, phase):
    prepare(owner, endpoint)
    rotation = owner.rotation
    if phase == "before_handler":
        rotation.rotate()
    else:
        import repeater.web.mcp_endpoints as endpoints
        from repeater.config_manager import _CONFIG_WRITE_LOCK

        class OvertakenLock:
            def __enter__(self):
                # A real committed writer wins just before this request acquires
                # its lock. ConfigManager still uses the original real RLock.
                rotation.rotate()
                assert rotation.handler.verify_jwt(owner.token) is None
                return _CONFIG_WRITE_LOCK.__enter__()

            def __exit__(self, *args):
                return _CONFIG_WRITE_LOCK.__exit__(*args)

        monkeypatch.setattr(endpoints, "_CONFIG_WRITE_LOCK", OvertakenLock())

    calls = []
    store_call = owner.api._store_call

    def observed(*args, **kwargs):
        calls.append(True)
        return store_call(*args, **kwargs)

    monkeypatch.setattr(owner.api, "_store_call", observed)
    response = getattr(owner.api, endpoint)()
    assert response["success"] is False
    assert response["error_code"] == "owner_session_required"
    assert cherrypy.response.status == 403
    assert rotation.handler.verify_jwt(owner.token) is None
    assert not calls
    assert owner.store.list_tokens() == []
    assert rotation.config["mcp"]["host"] == "127.0.0.1"
    assert owner.api._read_saved_config()["mcp"]["host"] == "127.0.0.1"


@pytest.mark.parametrize("endpoint", ["create_token", "settings", "revoke_token"])
def test_current_owner_can_commit_mcp_mutation(owner, endpoint):
    prepare(owner, endpoint)
    response = getattr(owner.api, endpoint)()
    assert response["success"] is True
    if endpoint == "create_token":
        assert owner.store.verify(response["data"]["token"], owner.settings.resource)


def test_current_owner_can_independently_revoke_while_disabled(owner):
    token = owner.store.issue("disabled-agent", owner.settings.resource, access="read_write")
    prepare(owner, "revoke_token")
    owner.request.json = {"id": token["token_info"]["id"]}
    owner.rotation.config["mcp"]["enabled"] = False
    owner.api.daemon.mcp_service = None
    response = owner.api.revoke_token()
    assert response == {"success": True, "data": {"revoked": True}}
    assert owner.store.verify(token["token"], owner.settings.resource) is None


@pytest.mark.parametrize("endpoint", ["create_token", "settings", "revoke_token"])
def test_waiting_owner_is_rejected_after_concurrent_writer_commits(owner, monkeypatch, endpoint):
    """Supplementary coverage uses the actual contended writer, not the lock adapter."""
    from repeater.config_manager import _CONFIG_WRITE_LOCK

    prepare(owner, endpoint)
    admitted = threading.Event()
    check_owner = owner.api._owner

    def observed_owner():
        result = check_owner()
        admitted.set()
        return result

    monkeypatch.setattr(owner.api, "_owner", observed_owner)
    with ThreadPoolExecutor(max_workers=1) as pool:
        with _CONFIG_WRITE_LOCK:
            result = pool.submit(getattr(owner.api, endpoint))
            assert admitted.wait(3)
            assert not result.done()
            owner.rotation.rotate()
            assert owner.rotation.handler.verify_jwt(owner.token) is None
        response = result.result(timeout=5)
    assert response["error_code"] == "owner_session_required"
    assert response["success"] is False
    assert owner.store.list_tokens() == []
    assert owner.rotation.config["mcp"]["host"] == "127.0.0.1"
