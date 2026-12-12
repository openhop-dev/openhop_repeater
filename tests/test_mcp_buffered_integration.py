"""Native SDK -> owner history buffering, with real temporary private SQLite."""

import json
import os
from pathlib import Path
import time
from types import SimpleNamespace

import pytest
import yaml

from tests.test_mcp_admin_endpoints import admin_http as admin_http
from tests.test_mcp_controls import controls as controls, CONTROL_ARGUMENTS, public_result
from tests.test_mcp_activity import RESOURCE, raw_http, mutation_request
from repeater.mcp.activity import ActivityStore
from repeater.mcp.tools import MonitoringOutput

pytestmark = pytest.mark.parametrize("controls", [{"buffered": True}], indirect=True)


@pytest.mark.asyncio
async def test_native_read_visible_pending_without_per_request_disk_write(controls, admin_http):
    controls.path.write_text(yaml.safe_dump(controls.config))
    admin_http.config["storage"] = {"storage_dir": str(controls.store.directory.parent)}
    admin_http.daemon.mcp_service.service = SimpleNamespace(
        application=controls.app, store=controls.store
    )
    async with raw_http(controls, "read_only") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("get_repeater_settings", {}),
            headers={"mcp-name": "get_repeater_settings"},
        )
    body = response.json()["result"]
    assert response.status_code == 200 and body.get("isError") is not True
    assert set(body["structuredContent"]) == set(MonitoringOutput.model_fields)
    assert set(json.loads(body["content"][0]["text"])) == set(MonitoringOutput.model_fields)
    assert response.headers["x-openhop-mcp-activity-recorded"] == "false", (
        "a routine read must not force a durable history transaction"
    )
    assert response.headers["x-openhop-mcp-activity-state"] == "pending"
    status, headers, reply = admin_http.request("activity")
    assert status == 200 and headers["Cache-Control"] == "no-store"
    entries = reply["data"]["entries"]
    assert len(entries) == 1
    row = entries[0]
    assert row["tool"] == "get_repeater_settings" and row["status"] == "completed"
    assert row["actor_verified"] is True and row["recording_state"] == "pending"
    assert reply["data"]["recording"]["unconfirmed_requests"] == 0
    sample = os.environ.get("OPENHOP_SYNTHETIC_BUFFER_SAMPLE")
    if sample:
        destination = Path(sample)
        assert not destination.exists()
        destination.write_text(json.dumps(reply, indent=2) + "\n")
    assert ActivityStore.existing_page(controls.store.directory / "activity")["entries"] == []
    buffer = controls.app.activity_buffer
    assert buffer.flush(row["id"], deadline=time.monotonic() + 2)
    durable = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert len(durable) == 1 and durable[0]["id"] == row["id"]
    assert durable[0]["status"] == "completed"
    assert not controls.reloads and not controls.adverts and not controls.retunes
    assert all(token["token"] not in json.dumps(reply) for token in controls.tokens.values())


@pytest.mark.asyncio
async def test_buffered_control_attempt_is_durable_before_domain_handoff(controls):
    observed = []

    def reload_config():
        entries = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
        row = next(e for e in entries if e["tool"] == "set_repeater_mode")
        assert row["actor_verified"] and row["actor_name"] == "read_write"
        assert row["status"] == "unknown"
        observed.append(row["id"])

    controls.daemon.repeater_handler.reload_runtime_config = reload_config
    async with raw_http(controls, "read_write") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("set_repeater_mode", {"mode": "monitor"}),
            headers={"mcp-name": "set_repeater_mode"},
        )
    body = response.json()["result"]
    assert response.status_code == 200 and body.get("isError") is not True
    result = body["structuredContent"]
    assert result["saved"] is True and result["status"] == "applied"
    assert "activity_id" not in result and "activity_recorded" not in result
    assert response.headers["x-openhop-mcp-activity-recorded"] == "true"
    assert response.headers["x-openhop-mcp-activity-state"] == "durable"
    assert len(observed) == 1
    durable = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert (
        len(durable) == 1 and durable[0]["id"] == observed[0] and durable[0]["status"] == "applied"
    )
    assert yaml.safe_load(controls.path.read_text())["repeater"]["mode"] == "monitor"
    assert not controls.retunes and not controls.adverts


@pytest.mark.asyncio
async def test_buffered_control_final_flush_failure_still_exposes_receipt(controls, monkeypatch):
    buffer = controls.app.activity_buffer
    original_flush = buffer.flush
    flushes = []

    def fail_second_flush(identifier, **kwargs):
        flushes.append(identifier)
        if len(flushes) == 1:
            return original_flush(identifier, **kwargs)
        return False

    monkeypatch.setattr(buffer, "flush", fail_second_flush)
    async with raw_http(controls, "read_write") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("set_repeater_mode", {"mode": "monitor"}),
            headers={"mcp-name": "set_repeater_mode"},
        )
    body = response.json()["result"]
    assert response.status_code == 200 and body.get("isError") is not True
    result = body["structuredContent"]
    assert result["saved"] is True and result["status"] == "applied"
    assert result["activity_recorded"] is False and type(result["activity_id"]) is int
    assert json.loads(body["content"][0]["text"]) == result
    assert response.headers["x-openhop-mcp-activity-recorded"] == "false"
    assert response.headers["x-openhop-mcp-activity-state"] == "pending"
    assert len(flushes) == 2
    durable = ActivityStore.existing_page(controls.store.directory / "activity")["entries"]
    assert len(durable) == 1 and durable[0]["id"] == result["activity_id"]
    assert durable[0]["status"] == "unknown"


@pytest.mark.asyncio
async def test_buffered_control_barrier_failure_denies_domain_handoff(controls, monkeypatch):
    before = controls.path.read_bytes()
    monkeypatch.setattr(controls.app.activity_buffer, "flush", lambda *args, **kwargs: False)
    async with raw_http(controls, "read_write") as http:
        response = await http.post(
            RESOURCE,
            json=mutation_request("set_repeater_mode", {"mode": "monitor"}),
            headers={"mcp-name": "set_repeater_mode"},
        )
    assert response.status_code == 200 and response.json()["result"]["isError"] is True
    assert controls.path.read_bytes() == before
    assert not controls.reloads and not controls.retunes and not controls.adverts


@pytest.mark.asyncio
@pytest.mark.parametrize("name,arguments", CONTROL_ARGUMENTS)
async def test_buffered_read_only_direct_controls_never_force_durability_or_mutate(
    controls, monkeypatch, name, arguments
):
    before = controls.path.read_bytes()

    def forbidden_flush(*args, **kwargs):
        raise AssertionError("RO denial must not force synchronous history writes")

    monkeypatch.setattr(controls.app.activity_buffer, "flush", forbidden_flush)
    async with controls.client("read_only") as session:
        reply = await session.call_tool(name, arguments)
        assert reply.is_error and reply.content[0].text == "forbidden"
    assert controls.path.read_bytes() == before
    assert not controls.reloads and not controls.adverts and not controls.retunes


@pytest.mark.asyncio
async def test_buffered_read_only_radio_topology_cannot_change_bridge(controls):
    before = controls.path.read_bytes()
    async with controls.client("read_only") as session:
        current = public_result(await session.call_tool("get_radio_configuration"))["data"]
        reply = await session.call_tool(
            "apply_radio_changes",
            {
                "expected_revision": current["revision"],
                "operations": [{"action": "rename", "id": "radio0", "new_id": "renamed"}],
            },
        )
        assert reply.is_error and reply.content[0].text == "forbidden"
    assert controls.path.read_bytes() == before
    assert not controls.reloads and not controls.adverts and not controls.retunes


@pytest.mark.asyncio
async def test_ten_native_reads_are_individually_visible_but_share_one_commit(
    controls, monkeypatch
):
    commits = []
    original = ActivityStore._commit_activity

    def counted(store, db):
        commits.append(True)
        return original(store, db)

    monkeypatch.setattr(ActivityStore, "_commit_activity", counted)
    async with raw_http(controls, "read_only") as http:
        for _ in range(10):
            response = await http.post(
                RESOURCE,
                json=mutation_request("get_repeater_settings", {}),
                headers={"mcp-name": "get_repeater_settings"},
            )
            assert (
                response.status_code == 200 and response.json()["result"].get("isError") is not True
            )
    rows = controls.app.activity_buffer.page()["entries"]
    assert len(rows) == len({r["id"] for r in rows}) == 10
    assert all(r["status"] == "completed" and r["recording_state"] == "pending" for r in rows)
    assert commits == []
    assert controls.app.activity_buffer.flush(None, deadline=time.monotonic() + 2)
    assert commits == [True]
