"""check_update compares plugin versions numerically (2.12.0 is newer than 2.9.0)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from urllib.request import Request

import pytest

from repeater.plugins.github_releases import GitHubReleaseClient
from repeater.plugins.manager import PluginManager
from repeater.plugins.storage import PluginStorage

TAGS = ["v2.8.0", "v2.9.0", "v2.10.0", "v2.11.0", "v2.12.0", "edge"]


class _FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _release(tag: str) -> dict:
    return {
        "tag_name": tag,
        "name": tag,
        "body": f"notes for {tag}",
        "draft": False,
        "prerelease": tag == "edge",
        "html_url": f"https://github.com/org/repo/releases/tag/{tag}",
        "published_at": "2026-01-01T00:00:00Z",
        "assets": [
            {
                "name": f"pkg-{tag.lstrip('v')}-py3-none-any.whl",
                "browser_download_url": f"https://example.test/{tag}.whl",
                "size": 12,
                "content_type": "application/octet-stream",
            }
        ],
    }


@pytest.fixture
def manager(tmp_path: Path) -> PluginManager:
    payload = [_release(t) for t in TAGS]

    def opener(request: Request, timeout: float = 30.0):
        if "api.github.com" in request.full_url:
            return _FakeResp(json.dumps(payload).encode())
        raise AssertionError(request.full_url)

    storage = PluginStorage(tmp_path / "plugins")
    return PluginManager(storage, github_client=GitHubReleaseClient(opener=opener))


def _installed(manager: PluginManager, version: str) -> None:
    manager.storage.write_state(
        "org.plugin",
        {
            "id": "org.plugin",
            "version": version,
            "enabled": True,
            "source": "local",
            "repository": "org/repo",
        },
    )


@pytest.mark.parametrize("installed", ["2.9.0", "2.10.0", "2.11.0"])
def test_a_newer_two_digit_release_is_offered(manager: PluginManager, installed: str):
    _installed(manager, installed)
    check = manager.check_update("org.plugin", force_refresh=True)
    assert check["latestVersion"] == "2.12.0"
    assert check["updateAvailable"] is True


def test_an_older_release_is_never_offered(manager: PluginManager):
    _installed(manager, "2.12.0")
    check = manager.check_update("org.plugin", force_refresh=True)
    assert check["latestVersion"] == "2.12.0"
    assert check["updateAvailable"] is False


def test_a_local_build_is_not_offered_its_own_base_release(manager: PluginManager):
    _installed(manager, "2.12.0+edge.3")
    assert manager.check_update("org.plugin", force_refresh=True)["updateAvailable"] is False
