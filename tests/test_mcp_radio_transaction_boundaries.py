"""Coverage of native topology transaction failures; no device/service access."""

import copy
from pathlib import Path

import pytest
import yaml

from repeater.radio_configuration import RadioConfigurationError
from tests.test_mcp_controls import controls as controls, public_result
from tests.test_mcp_radio_management import tcp_controls as tcp_controls


OPERATIONS = [{"action": "update", "id": "radio0", "radio": {"tx_power": 18}}]


def test_owner_pending_conflict_body_is_documented_in_openapi():
    document = yaml.safe_load((Path(__file__).parents[1] / "repeater/web/openapi.yaml").read_text())
    for path in ("/update_radio_config", "/radio_frontend", "/config_import", "/save_cad_settings"):
        response = document["paths"][path]["post"]["responses"]["409"]
        assert response["content"]["application/json"]["schema"] == {
            "$ref": "#/components/schemas/ErrorResponse",
        }
    assert (
        document["components"]["schemas"]["ErrorResponse"]["properties"]["error_code"]["type"]
        == "string"
    )


@pytest.mark.asyncio
async def test_real_replace_failure_leaves_file_memory_and_metadata_unchanged(
    tcp_controls, monkeypatch
):
    import repeater.config_manager as persistence
    from repeater.mcp.activity import ActivityStore

    fixture = tcp_controls
    # Fault the real configuration transaction, not first-time audit setup.
    ActivityStore(fixture.store.directory / "activity").close()
    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)
    old_stat = fixture.path.stat()
    async with fixture.client() as session:
        preview = public_result(
            await session.call_tool(
                "preview_radio_changes",
                {
                    "operations": OPERATIONS,
                },
            )
        )["data"]

        def deny_replace(*args):
            raise OSError("synthetic-private-failure-marker")

        monkeypatch.setattr(persistence.os, "replace", deny_replace)
        result = public_result(
            await session.call_tool(
                "apply_radio_changes",
                {
                    "expected_revision": preview["revision"],
                    "operations": OPERATIONS,
                },
            )
        )
    assert result["status"] == "failed" and result["saved"] is False
    assert result["applied"] is False and result["error_code"] == "save_failed"
    assert fixture.path.read_bytes() == before and fixture.config == memory
    new_stat = fixture.path.stat()
    assert (
        new_stat.st_ino,
        new_stat.st_mtime_ns,
        new_stat.st_mode,
        new_stat.st_uid,
        new_stat.st_gid,
    ) == (
        old_stat.st_ino,
        old_stat.st_mtime_ns,
        old_stat.st_mode,
        old_stat.st_uid,
        old_stat.st_gid,
    )
    assert not list(fixture.path.parent.glob(".config-*"))
    assert not fixture.retunes and not fixture.adverts


@pytest.mark.asyncio
async def test_failed_readback_keeps_known_persistence_and_refresh_resolves_uncertainty(
    tcp_controls, monkeypatch
):
    fixture = tcp_controls
    service = fixture.runtime.radio_configuration
    original = service._saved
    calls = []

    def fail_post_commit_read():
        calls.append(True)
        if len(calls) == 2:
            raise RadioConfigurationError("configuration_unavailable")
        return original()

    async with fixture.client() as session:
        preview = public_result(
            await session.call_tool(
                "preview_radio_changes",
                {
                    "operations": OPERATIONS,
                },
            )
        )["data"]
        with monkeypatch.context() as patcher:
            patcher.setattr(service, "_saved", fail_post_commit_read)
            result = public_result(
                await session.call_tool(
                    "apply_radio_changes",
                    {
                        "expected_revision": preview["revision"],
                        "operations": OPERATIONS,
                    },
                )
            )
        assert result["status"] == "unknown" and result["saved"] is True
        assert result["applied"] is False and result["error_code"] == "save_unconfirmed"
        assert yaml.safe_load(fixture.path.read_text())["radio"]["tx_power"] == 18
        assert fixture.config["radio"]["tx_power"] == 14
        fresh = public_result(await session.call_tool("get_radio_configuration"))["data"]
        assert fresh["restart_required"] is True
        assert fresh["saved"]["radios"][0]["radio"]["tx_power"] == 18
        stale = await session.call_tool(
            "apply_radio_changes",
            {
                "expected_revision": preview["revision"],
                "operations": OPERATIONS,
            },
        )
        assert stale.is_error and stale.content[0].text == "configuration_changed"
    assert not fixture.retunes and not fixture.adverts


@pytest.mark.asyncio
async def test_revocation_after_validation_is_rechecked_before_persistence(
    tcp_controls, monkeypatch
):
    fixture = tcp_controls
    service = fixture.runtime.radio_configuration
    original = service._propose
    before, memory = fixture.path.read_bytes(), copy.deepcopy(fixture.config)

    async with fixture.client() as session:
        preview = public_result(
            await session.call_tool(
                "preview_radio_changes",
                {
                    "operations": OPERATIONS,
                },
            )
        )["data"]

        def revoke_after_proposal(saved, operations):
            proposal = original(saved, operations)
            assert fixture.store.revoke(fixture.tokens["read_write"]["token_info"]["id"])
            return proposal

        monkeypatch.setattr(service, "_propose", revoke_after_proposal)
        result = await session.call_tool(
            "apply_radio_changes",
            {
                "expected_revision": preview["revision"],
                "operations": OPERATIONS,
            },
        )
    assert result.is_error and result.content[0].text == "forbidden"
    assert fixture.path.read_bytes() == before and fixture.config == memory
    assert not fixture.retunes and not fixture.adverts
