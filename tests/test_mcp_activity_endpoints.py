"""Owner history through real CherryPy dispatch; no listener or live radio."""

import pytest

from repeater.mcp.activity import ActivityStore
from tests.test_mcp_controls import controls as controls, public_result
from tests.test_mcp_admin_endpoints import (
    admin_http as admin_http,
    running_token_service as running_token_service,
)


def test_owner_absent_history_is_empty_without_initialization(admin_http):
    status, headers, result = admin_http.request("activity")
    assert status == 200
    assert headers["Cache-Control"] == "no-store"
    assert result == {
        "success": True,
        "data": {
            "entries": [],
            "has_more": False,
            "next_before_id": None,
            "recording": {
                "available": None,
                "unconfirmed_requests": 0,
                "basis": "current-listener",
            },
        },
    }
    assert not (admin_http.path.parent / "state").exists()


@pytest.mark.asyncio
async def test_owner_disabled_listener_reads_real_sdk_producer_page(
    admin_http, controls, monkeypatch
):
    async with controls.client() as session:
        for mode in ("monitor", "no_tx", "monitor"):
            public_result(await session.call_tool("set_repeater_mode", {"mode": mode}))
    monkeypatch.setattr(admin_http.api.mcp, "_directory", lambda: controls.store.directory)
    assert admin_http.config["mcp"]["enabled"] is False
    status, headers, response = admin_http.request("activity", query="?limit=2")
    assert status == 200 and headers["Cache-Control"] == "no-store"
    assert set(response) == {"success", "data"}
    first = response["data"]
    assert len(first["entries"]) == 2
    assert first["has_more"] is True
    assert first["next_before_id"] == first["entries"][-1]["id"]
    status, _, response = admin_http.request(
        "activity", query=f"?limit=2&before_id={first['next_before_id']}"
    )
    assert status == 200
    assert len(response["data"]["entries"]) == 2 and response["data"]["has_more"] is True
    collected = [*first["entries"], *response["data"]["entries"]]
    status, _, response = admin_http.request(
        "activity", query=f"?limit=2&before_id={response['data']['next_before_id']}"
    )
    assert status == 200 and len(response["data"]["entries"]) == 1
    assert response["data"]["has_more"] is False and response["data"]["next_before_id"] is None
    collected.extend(response["data"]["entries"])
    assert len(collected) == len({row["id"] for row in collected}) == 5
    assert sum(row["kind"] == "control" for row in collected) == 3
    assert sum(row["kind"] == "protocol" for row in collected) == 2
    entry = response["data"]["entries"][0]
    assert type(entry["created_at"]) is float and entry["created_at"] % 1 != 0
    assert entry["actor_id"] == controls.tokens["read_write"]["token_info"]["id"]
    assert set(entry) == {
        "id",
        "created_at",
        "updated_at",
        "actor_id",
        "actor_name",
        "actor_verified",
        "kind",
        "tool",
        "targets",
        "summary",
        "status",
        "saved",
        "applied",
        "scheduled",
        "restart_required",
        "error_code",
        "recording_state",
    }
    assert entry["recording_state"] == "durable"


@pytest.mark.parametrize(
    "query",
    [
        "?limit=0",
        "?limit=51",
        "?limit=true",
        "?limit=1.5",
        "?limit=",
        "?before_id=0",
        "?before_id=-1",
        "?before_id=1.1",
        "?before_id=9223372036854775808",
        "?unexpected=1",
        "?limit=1&limit=2",
    ],
)
def test_owner_invalid_bounds_rejected_before_storage(admin_http, monkeypatch, query):
    def forbidden():
        pytest.fail("invalid request accessed storage")

    monkeypatch.setattr(admin_http.api.mcp, "_directory", forbidden)
    assert admin_http.request("activity", query=query)[0] == 400


@pytest.mark.parametrize(
    "auth,query,method,status",
    [
        (None, "", "GET", 401),
        ("api", "", "GET", 403),
        ("ohmcp_agent_synthetic", "", "GET", 401),
        (None, "?token=synthetic-owner-session", "GET", 403),
        ("owner", "?token=synthetic-owner-session", "GET", 403),
        ("owner", "", "POST", 405),
        ("owner", "", "HEAD", 405),
        ("owner", "", "DELETE", 405),
    ],
)
def test_nonowner_or_nonget_rejected_before_storage(
    admin_http, monkeypatch, auth, query, method, status
):
    def forbidden():
        pytest.fail("rejected request accessed storage")

    monkeypatch.setattr(admin_http.api.mcp, "_directory", forbidden)
    actual, headers, _ = admin_http.request("activity", auth=auth, query=query, method=method)
    assert actual == status and headers["Cache-Control"] == "no-store"


def test_owner_existing_history_uses_query_only_without_cleanup_or_permission_repair(
    admin_http, running_token_service, monkeypatch
):
    token_store, settings = running_token_service
    issued = token_store.issue(
        "Synthetic owner reader fixture", settings.resource, access="read_write"
    )
    actor = token_store.verify(issued["token"], settings.resource)
    directory = token_store.directory / "activity"
    writer = ActivityStore(directory)
    identifier = writer.begin(actor, "restart_repeater", ["service"], ["action:restart"])
    writer.close()
    before = {
        path.name: (
            path.read_bytes(),
            path.stat().st_ino,
            path.stat().st_mtime_ns,
            path.stat().st_ctime_ns,
        )
        for path in directory.iterdir()
    }

    def forbidden(*args):
        pytest.fail("owner query attempted cleanup or credential synchronization")

    monkeypatch.setattr(ActivityStore, "_cleanup", forbidden)
    monkeypatch.setattr(ActivityStore, "_sync_credential", forbidden)
    status, _, result = admin_http.request("activity")
    assert status == 200
    assert result["data"]["entries"][0]["id"] == identifier
    after = {
        path.name: (
            path.read_bytes(),
            path.stat().st_ino,
            path.stat().st_mtime_ns,
            path.stat().st_ctime_ns,
        )
        for path in directory.iterdir()
    }
    assert before == after
    database = directory / ActivityStore.DB_NAME
    database.chmod(0o644)
    status, _, result = admin_http.request("activity")
    assert status == 503 and result["error_code"] == "activity_unavailable"
    assert database.stat().st_mode & 0o777 == 0o644
