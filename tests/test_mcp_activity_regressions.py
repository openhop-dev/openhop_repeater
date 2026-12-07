"""Activity storage location, concurrent-read and target-redaction regressions."""

import json
import os
from pathlib import Path
import threading
from types import SimpleNamespace

import pytest

from repeater.mcp.activity import ActivityStore, credential_shaped, projection
from repeater.mcp.store import CredentialStore, StoreError
from repeater.mcp.tokens import MCPTokenStore
from tests.test_mcp_activity import read_history
from tests.test_mcp_activity_store import ACTOR, RESULT, attempt
from tests.test_mcp_admin_endpoints import admin_http as admin_http
from tests.test_mcp_controls import controls as controls, public_result
from tests.test_mcp_startup_ownership import assert_released, cleanup, harness

JOURNAL = ActivityStore.DB_NAME + "-journal"


def linked_root(tmp_path):
    """A storage root which is a link to another volume, as on SD-card installs."""
    real = tmp_path / "ssd" / "openhop_repeater"
    real.mkdir(parents=True)
    link = tmp_path / "var-lib-openhop_repeater"
    link.symlink_to(real, target_is_directory=True)
    return real, link


# 5. A linked storage root is allowed; the private MCP leaves still are not.


def test_activity_store_works_below_a_symlinked_storage_root(tmp_path):
    real, link = linked_root(tmp_path)
    tokens = MCPTokenStore(link / "mcp", lambda: "synthetic-only")
    store = ActivityStore(link / "mcp" / "activity")
    try:
        identifier = attempt(store)
        assert store.finish(identifier, RESULT)
    finally:
        store.close()
        tokens.close()
    assert (real / "mcp" / "activity" / ActivityStore.DB_NAME).is_file()
    for directory in (link / "mcp" / "activity", real / "mcp" / "activity"):
        (entry,) = ActivityStore.existing_page(directory)["entries"]
        assert entry["id"] == identifier and entry["status"] == RESULT["status"]
    # An absent history below a linked root is empty, not invalid, and stays absent.
    other = tmp_path / "other-link"
    other.symlink_to(real, target_is_directory=True)
    assert ActivityStore.existing_page(other / "absent" / "activity")["entries"] == []
    assert not (real / "absent").exists()


@pytest.mark.parametrize("leaf", ["mcp", "activity"])
def test_symlinked_mcp_leaves_below_a_linked_root_are_still_rejected(tmp_path, leaf):
    real, link = linked_root(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o755)
    if leaf == "mcp":
        (real / "mcp").symlink_to(outside, target_is_directory=True)
    else:
        (real / "mcp").mkdir(mode=0o700)
        (real / "mcp" / "activity").symlink_to(outside, target_is_directory=True)
    for root in (link, real):
        with pytest.raises(StoreError, match="state_invalid"):
            ActivityStore(root / "mcp" / "activity")
        with pytest.raises(StoreError, match="state_invalid"):
            ActivityStore.existing_page(root / "mcp" / "activity")
    assert list(outside.iterdir()) == [] and outside.stat().st_mode & 0o777 == 0o755


def test_symlinked_entry_inside_activity_below_a_linked_root_is_rejected(tmp_path):
    real, link = linked_root(tmp_path)
    directory = link / "mcp" / "activity"
    store = ActivityStore(directory)
    attempt(store)
    store.close()
    database = directory / ActivityStore.DB_NAME
    moved = tmp_path / "outside.sqlite3"
    database.rename(moved)
    database.symlink_to(moved)
    with pytest.raises(StoreError, match="state_invalid"):
        ActivityStore.existing_page(directory)
    with pytest.raises(StoreError, match="state_invalid"):
        ActivityStore(directory)


def test_owner_activity_endpoint_reads_history_below_a_symlinked_storage_root(admin_http, tmp_path):
    real, link = linked_root(tmp_path)
    admin_http.config["storage"] = {"storage_dir": str(link)}
    store = ActivityStore(link / "mcp" / "activity")
    try:
        identifier = attempt(store)
        assert store.finish(identifier, RESULT)
    finally:
        store.close()
    # The WebUI resolves the root once, exactly as the listener does.
    assert admin_http.api.mcp._directory() == real.resolve() / "mcp"
    status, _, response = admin_http.request("activity")
    assert status == 200 and response["success"] is True
    (entry,) = response["data"]["entries"]
    assert entry["id"] == identifier and entry["actor_name"] == ACTOR["grant_name"]


def test_owner_activity_endpoint_still_refuses_a_symlinked_mcp_leaf(admin_http, tmp_path):
    real, link = linked_root(tmp_path)
    outside = tmp_path / "outside"
    store = ActivityStore(outside / "activity")
    attempt(store)
    store.close()
    (real / "mcp").symlink_to(outside, target_is_directory=True)
    admin_http.config["storage"] = {"storage_dir": str(link)}
    status, _, response = admin_http.request("activity")
    assert status == 503 and response["error_code"] == "activity_unavailable"


@pytest.mark.asyncio
async def test_service_resolves_a_symlinked_storage_root_once_and_records_below_it(
    monkeypatch, tmp_path
):
    real, link = linked_root(tmp_path)
    state = harness(monkeypatch, link)
    try:
        await state.service.start()
        assert state.service.health() == {"state": "running", "reason": "ready"}
        directory = state.service.store.directory
        assert directory == real.resolve() / "mcp" and not directory.is_symlink()
        # The listener's single history writer works below the linked root too.
        history = state.service.activity_buffer
        assert history.directory == directory / "activity" and history.wait_ready(2)
        identifier = history.begin(ACTOR, "set_repeater_mode", ["repeater"], ["mode:monitor"])
        history.finish(identifier, RESULT)
        assert history.flush(identifier)
        for page in (
            history.page(),
            ActivityStore.existing_page(link / "mcp" / "activity"),
        ):
            assert [entry["id"] for entry in page["entries"]] == [identifier]
        await state.service.stop()
        assert_released(state)
    finally:
        await cleanup(state)


# 6. A SQLite sidecar may disappear between a directory listing and its lstat.


def vanishing(monkeypatch, name, seen):
    original = CredentialStore._private

    def private(path, directory=False, repair=True):
        if path.name == name:
            # What a committing writer does after this reader listed the directory.
            path.unlink(missing_ok=True)
            seen.append(path.name)
        return original(path, directory=directory, repair=repair)

    monkeypatch.setattr(CredentialStore, "_private", staticmethod(private))


@pytest.mark.parametrize("suffix", ["-journal", "-wal", "-shm"])
def test_reader_tolerates_a_sidecar_which_vanishes_after_the_listing(tmp_path, monkeypatch, suffix):
    directory = tmp_path / "activity"
    store = ActivityStore(directory)
    identifier = attempt(store)
    store.close()
    sidecar = directory / (ActivityStore.DB_NAME + suffix)
    sidecar.touch(mode=0o600)
    seen = []
    vanishing(monkeypatch, sidecar.name, seen)
    page = ActivityStore.existing_page(directory)
    assert [entry["id"] for entry in page["entries"]] == [identifier]
    # Both the directory preflight and the per-transaction sidecar check met it.
    assert len(seen) > 2 and not sidecar.exists()


@pytest.mark.parametrize("name,valid", [(JOURNAL, True), (ActivityStore.KEY_NAME, False)])
def test_entry_seen_while_being_unlinked_is_absent_not_a_hard_link_violation(
    tmp_path, monkeypatch, name, valid
):
    """lstat can still answer, with no links left, for a file removed during the call."""
    directory = tmp_path / "activity"
    store = ActivityStore(directory)
    identifier = attempt(store)
    store.close()
    (directory / JOURNAL).touch(mode=0o600)
    original, seen = Path.lstat, []

    def lstat(self):
        info = original(self)
        if self.name != name:
            return info
        seen.append(name)
        return os.stat_result((info.st_mode, info.st_ino, info.st_dev, 0, *info[4:10]))

    monkeypatch.setattr(Path, "lstat", lstat)
    if valid:
        page = ActivityStore.existing_page(directory)
        assert [entry["id"] for entry in page["entries"]] == [identifier]
    else:
        # Only SQLite's own transient files may go missing under a reader.
        with pytest.raises(StoreError, match="state_invalid"):
            ActivityStore.existing_page(directory)
    assert seen


def test_writer_tolerates_its_own_checks_racing_a_vanished_journal(tmp_path, monkeypatch):
    directory = tmp_path / "activity"
    store = ActivityStore(directory)
    try:
        (directory / JOURNAL).touch(mode=0o600)
        seen = []
        vanishing(monkeypatch, JOURNAL, seen)
        store._check_sidecars()
        assert seen == [JOURNAL]
        identifier = attempt(store)
        assert store.finish(identifier, RESULT)
        assert store.page()["entries"][0]["id"] == identifier
    finally:
        store.close()


@pytest.mark.parametrize(
    "name", [ActivityStore.DB_NAME, ActivityStore.MARKER_NAME, ActivityStore.KEY_NAME]
)
def test_a_vanished_anchor_file_is_still_invalid_state(tmp_path, monkeypatch, name):
    directory = tmp_path / "activity"
    store = ActivityStore(directory)
    attempt(store)
    store.close()
    vanishing(monkeypatch, name, [])
    with pytest.raises(StoreError, match="state_invalid"):
        ActivityStore.existing_page(directory)


def test_sidecar_which_is_a_link_or_not_private_is_still_rejected(tmp_path):
    directory = tmp_path / "activity"
    store = ActivityStore(directory)
    attempt(store)
    store.close()
    sidecar = directory / JOURNAL
    sidecar.symlink_to(tmp_path / "absent-target")  # dangling: exists() is False
    with pytest.raises(StoreError, match="state_invalid"):
        ActivityStore.existing_page(directory)
    sidecar.unlink()
    sidecar.touch(mode=0o644)
    with pytest.raises(StoreError, match="state_invalid"):
        ActivityStore.existing_page(directory)
    assert sidecar.stat().st_mode & 0o777 == 0o644


def test_owner_reads_never_fail_while_a_writer_commits(tmp_path):
    directory = tmp_path / "activity"
    store = ActivityStore(directory)
    attempt(store)
    stop, failures, reads = threading.Event(), [], [0]

    def reader():
        while not stop.is_set():
            try:
                page = ActivityStore.existing_page(directory, limit=5)
                assert page["entries"]
                reads[0] += 1
            except Exception as error:  # noqa: BLE001 - reported to the test thread
                failures.append(repr(error))
                return

    threads = [threading.Thread(target=reader) for _ in range(3)]
    for thread in threads:
        thread.start()
    try:
        # Each write creates and removes a rollback journal beside the database.
        for _ in range(150):
            assert store.finish(attempt(store), RESULT)
    finally:
        stop.set()
        for thread in threads:
            thread.join(10)
        store.close()
    assert failures == [] and reads[0] > 0


# 7. Credential-shaped or unvalidated argument values never become targets.

DAEMON = SimpleNamespace(config={})
SECRET = "ohm_SYNTHETIC_CREDENTIAL_MARKER"


@pytest.mark.parametrize(
    "value",
    [SECRET, "OHM_UPPER_MARKER", "ohmcp_agent_SYNTHETIC-MARKER_0", "OhMcP_agent_mixed"],
)
def test_projection_omits_credential_shaped_identifiers(value):
    assert credential_shaped(value)
    targets, summary = projection(
        DAEMON, "update_radio_settings", {"radio_id": value, "settings": {"bandwidth": 125000}}
    )
    assert targets == [] and summary == ["field:bandwidth"]
    targets, summary = projection(
        DAEMON,
        "apply_radio_changes",
        {
            "operations": [
                {"action": "rename", "id": value, "new_id": "backhaul"},
                {"action": "rename", "id": "radio0", "new_id": value},
            ]
        },
    )
    assert targets == ["backhaul", "radio0"] and summary == ["action:rename"]
    targets, _ = projection(
        DAEMON, "apply_radio_changes", {"operations": [{"action": "remove", "id": value}]}
    )
    assert targets == ["radios"]


@pytest.mark.parametrize("value", ["radio0", "ohm", "ohmmeter-1", "backhaul_ohm_1", "agent_x"])
def test_projection_keeps_ordinary_radio_identifiers(value):
    assert not credential_shaped(value)
    assert projection(DAEMON, "update_radio_settings", {"radio_id": value})[0] == [value]


def test_projection_of_a_rejected_call_copies_no_caller_chosen_identifier():
    arguments = {
        "operations": [
            {"action": "rename", "id": "PRIVATE-ID", "new_id": "PRIVATE-NEW", "radio": {"sf": 1}},
            {"action": "configure_fabric", "settings": {"tx_mode": "bridge"}},
        ]
    }
    assert projection(DAEMON, "apply_radio_changes", arguments)[0] == ["PRIVATE-ID", "PRIVATE-NEW"]
    targets, summary = projection(DAEMON, "apply_radio_changes", arguments, False)
    # Only the finite labels survive; they hold no caller-chosen text.
    assert targets == ["radios"]
    assert summary == ["action:rename", "action:configure_fabric", "field:tx_mode"]
    arguments = {"radio_id": "PRIVATE-ID", "settings": {"bandwidth": 125000}}
    assert projection(DAEMON, "update_radio_settings", arguments, False) == (
        [],
        ["field:bandwidth"],
    )
    assert projection(DAEMON, "set_repeater_mode", {"mode": "monitor"}, False) == (
        ["repeater"],
        ["mode:monitor"],
    )


def activity_bytes(controls):
    directory = controls.store.directory / "activity"
    return b"".join(path.read_bytes() for path in directory.iterdir() if path.is_file())


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "access,code", [("read_only", "forbidden"), ("read_write", "invalid_arguments")]
)
async def test_rejected_calls_never_persist_a_bearer_or_identifier_as_a_target(
    controls, access, code
):
    token = str(controls.tokens[access]["token"])  # as it arrives in JSON arguments
    assert token.startswith("ohmcp_agent_") and credential_shaped(token)
    assert credential_shaped(controls.tokens[access]["token"])
    calls = [
        ("update_radio_settings", {"radio_id": token, "settings": {"bandwidth": 125000}}),
        ("update_radio_settings", {"radio_id": SECRET, "settings": {"bandwidth": 125000}}),
        (
            "apply_radio_changes",
            {
                "operations": [{"action": "rename", "id": token, "new_id": SECRET}],
                "expected_revision": "synthetic",
            },
        ),
        # Known to be rejected before any history is written (scope or shape).
        (
            "update_radio_settings",
            {
                "radio_id": "PRIVATE-RADIO-MARKER",
                "settings": {"bandwidth": 125000},
                **({} if access == "read_only" else {"token": "PRIVATE_EXTRA_MARKER"}),
            },
        ),
    ]
    before = controls.path.read_bytes()
    async with controls.client(access) as session:
        for name, arguments in calls:
            result = await session.call_tool(name, arguments)
            assert result.is_error
            if access == "read_only" or "token" in arguments:
                assert result.content[0].text == code
    entries = read_history(controls)
    assert len(entries) == len(calls)
    assert all(
        entry["actor_id"] == controls.tokens[access]["token_info"]["id"] for entry in entries
    )
    assert all(entry["status"] in {"rejected", "unknown"} for entry in entries)
    serialized = json.dumps(entries)
    for marker in (token, SECRET, "PRIVATE"):
        assert marker not in serialized
    assert {tuple(entry["targets"]) for entry in entries} <= {(), ("radios",)}
    # Fixed labels still describe what was attempted.
    assert entries[0]["summary"] == ["field:bandwidth"]
    contents = activity_bytes(controls)
    for marker in (token, SECRET, "PRIVATE-RADIO-MARKER", "PRIVATE_EXTRA_MARKER"):
        assert marker.encode() not in contents
    assert controls.path.read_bytes() == before and not controls.reloads and not controls.retunes


@pytest.mark.asyncio
async def test_identifier_refused_by_validation_is_dropped_from_the_finished_row(
    controls, monkeypatch
):
    recorded = []
    original = ActivityStore.refine

    def observe(self, identifier, actor, tool, targets, summary):
        recorded.append(list(targets))
        return original(self, identifier, actor, tool, targets, summary)

    monkeypatch.setattr(ActivityStore, "refine", observe)
    async with controls.client() as session:
        # Passes the top-level shape; the operation itself is then refused.
        result = await session.call_tool(
            "apply_radio_changes",
            {
                "operations": [{"action": "update", "id": "PRIVATE-UNKNOWN-RADIO", "radio": 7}],
                "expected_revision": "synthetic",
            },
        )
        assert result.is_error and result.content[0].text == "invalid_arguments"
        accepted = public_result(
            await session.call_tool("update_radio_settings", {"settings": {"bandwidth": 125000}})
        )
    rejected, applied = reversed(read_history(controls))
    assert ["PRIVATE-UNKNOWN-RADIO"] in recorded  # the attempt, before validation
    assert rejected["status"] == "rejected" and rejected["error_code"] == "invalid_arguments"
    assert rejected["targets"] == ["radios"] and rejected["summary"] == ["action:update"]
    # A validated call keeps the identifier it really acted on.
    assert applied["status"] == accepted["status"] and len(applied["targets"]) == 1
    assert applied["targets"] != ["radios"]


def test_finish_can_replace_targets_only_with_safe_bounded_values(tmp_path):
    store = ActivityStore(tmp_path / "activity")
    try:
        identifier = store.begin(ACTOR, "apply_radio_changes", ["radio0"], ["action:update"])
        for unsafe in (["has space"], "radios", [1], ["x"] * 33):
            with pytest.raises(StoreError, match="invalid_request"):
                store.finish(identifier, RESULT, targets=unsafe)
        assert store.page()["entries"][0]["targets"] == ["radio0"]
        assert store.finish(identifier, RESULT, targets=["radios"])
        (entry,) = store.page()["entries"]
        assert entry["targets"] == ["radios"] and entry["summary"] == ["action:update"]
        assert entry["status"] == RESULT["status"]
        assert store.finish(identifier, RESULT)
        assert store.page()["entries"][0]["targets"] == ["radios"]
    finally:
        store.close()
