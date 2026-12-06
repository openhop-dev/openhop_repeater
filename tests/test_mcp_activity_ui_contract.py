"""Actual native SDK -> private history -> owner HTTP -> UI producer contract.

Only synthetic temporary state, fake radio/advert/service ports are used. This
is a cross-boundary characterization, not a second implementation of the API.
"""

import json
import os
from pathlib import Path
from types import SimpleNamespace

from tests.test_mcp_activity import RESOURCE, raw_http, mutation_request

import pytest
import yaml

from tests.test_mcp_admin_endpoints import admin_http as admin_http
from tests.test_mcp_controls import controls as controls, public_result


@pytest.mark.asyncio
async def test_actual_owner_activity_page_is_the_ui_producer(controls, admin_http, monkeypatch):
    import repeater.service_utils as services

    # Both fixture families use tmp_path/config.yaml. Restore the native fixture
    # once, before its operations, and point the owner read at that same store.
    controls.path.write_text(yaml.safe_dump(controls.config))
    admin_http.config["storage"] = {"storage_dir": str(controls.store.directory.parent)}
    admin_http.daemon.mcp_service.service = SimpleNamespace(
        application=controls.app, store=controls.store
    )
    monkeypatch.setattr(services, "restart_service", lambda: (True, "Service restart initiated"))
    async with controls.client("read_write") as session:
        assert (
            public_result(await session.call_tool("set_repeater_mode", {"mode": "monitor"}))[
                "status"
            ]
            == "applied"
        )
        saved = public_result(
            await session.call_tool("update_radio_settings", {"settings": {"tx_power": 18}})
        )
        assert (
            saved["saved"] is True
            and saved["applied"] is False
            and saved["restart_required"] is True
        )

        async def uncertain_advert(*, advert_kind):
            controls.adverts.append(advert_kind)
            return None

        controls.daemon.send_advert = uncertain_advert
        assert (
            public_result(await session.call_tool("send_advert", {"mode": "direct"}))["status"]
            == "unknown"
        )
        assert public_result(await session.call_tool("restart_repeater"))["status"] == "scheduled"
    before = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        denial = await session.call_tool("set_repeater_mode", {"mode": "forward"})
        assert denial.is_error and denial.content[0].text == "forbidden"
        public_result(await session.call_tool("get_repeater_settings"))
    async with raw_http(controls, "read_only") as http:
        http.headers["Authorization"] = "Bearer synthetic-invalid-token"
        denied = await http.post(
            RESOURCE,
            json=mutation_request("get_repeater_settings", {}),
            headers={"mcp-name": "get_repeater_settings"},
        )
        assert denied.status_code == 401
    assert controls.path.read_bytes() == before
    assert not controls.retunes
    status, headers, response = admin_http.request("activity", query="?limit=20")
    assert status == 200 and response["success"] is True
    assert headers["Cache-Control"] == "no-store"
    page = response["data"]
    assert set(page) == {"entries", "has_more", "next_before_id", "recording"}
    assert page["recording"] == {
        "available": True,
        "unconfirmed_requests": 0,
        "basis": "current-listener",
    }
    assert page["has_more"] is False and page["next_before_id"] is None
    entries = page["entries"]
    control_entries = [entry for entry in entries if entry["kind"] == "control"]
    assert [entry["status"] for entry in control_entries] == [
        "rejected",
        "scheduled",
        "unknown",
        "saved",
        "applied",
    ]
    assert all(type(entry["created_at"]) is float for entry in entries)
    assert all(type(entry["updated_at"]) is float for entry in entries)
    assert control_entries[0]["actor_id"] == controls.tokens["read_only"]["token_info"]["id"]
    assert entries[0]["actor_verified"] is False
    assert any(entry["kind"] == "read" and entry["status"] == "completed" for entry in entries)
    assert any(entry["kind"] == "protocol" and entry["status"] == "completed" for entry in entries)
    assert entries[-1]["actor_id"] == controls.tokens["read_write"]["token_info"]["id"]
    assert all(entries[index]["id"] > entries[index + 1]["id"] for index in range(len(entries) - 1))
    wire = json.dumps(response)
    for issued in controls.tokens.values():
        assert issued["token"] not in wire
    assert "synthetic-only-secret" not in wire
    sample = os.environ.get("OPENHOP_SYNTHETIC_ACTIVITY_SAMPLE")
    if sample:
        destination = Path(sample)
        assert not destination.exists()
        destination.write_text(json.dumps(response, indent=2) + "\n")
