"""Unit tests for GitHub Releases plugin client."""

from __future__ import annotations

import io
import json
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request

import pytest

from repeater.plugins.github_releases import (
    GitHubRateLimitError,
    GitHubReleaseClient,
    GitHubReleasesError,
    PluginRelease,
    ReleaseAsset,
    normalize_version,
    select_wheel_asset,
    version_gt,
    version_key,
)


def _release(
    tag: str,
    *,
    draft: bool = False,
    prerelease: bool = False,
    assets: list[dict] | None = None,
):
    return {
        "tag_name": tag,
        "name": tag,
        "body": f"notes for {tag}",
        "draft": draft,
        "prerelease": prerelease,
        "html_url": f"https://github.com/org/repo/releases/tag/{tag}",
        "published_at": "2026-01-01T00:00:00Z",
        "assets": assets
        or [
            {
                "name": f"pkg-{tag.lstrip('v')}-py3-none-any.whl",
                "browser_download_url": f"https://example.test/{tag}.whl",
                "size": 12,
                "content_type": "application/octet-stream",
            }
        ],
    }


class _FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_normalize_version():
    assert normalize_version("v1.2.3") == "1.2.3"
    assert normalize_version("1.2.3") == "1.2.3"
    assert normalize_version("V0.1.0") == "0.1.0"


def test_stable_release_discovery_and_ordering():
    payload = [
        _release("v0.1.0"),
        _release("v0.3.0"),
        _release("v0.2.0", prerelease=True),
        _release("v0.4.0", draft=True),
    ]

    def opener(request: Request, timeout: float = 30.0):
        if "api.github.com" in request.full_url:
            return _FakeResp(json.dumps(payload).encode())
        raise AssertionError(request.full_url)

    client = GitHubReleaseClient(opener=opener, cache_ttl=60)
    releases = client.list_releases("openhop-dev/openhop-nomad-plugin")
    assert [r.version for r in releases] == ["0.3.0", "0.1.0"]
    latest = client.latest_stable("openhop-dev/openhop-nomad-plugin")
    assert latest.version == "0.3.0"


def test_wheel_asset_selection():
    rel = PluginRelease(
        tag="v1.0.0",
        version="1.0.0",
        name="1.0.0",
        body="",
        prerelease=False,
        draft=False,
        html_url="",
        published_at="",
        assets=(
            ReleaseAsset("notes.txt", "https://x/notes.txt"),
            ReleaseAsset("pkg-1.0.0-py3-none-any.whl", "https://x/pkg.whl"),
        ),
    )
    assert select_wheel_asset(rel).name.endswith(".whl")

    none = PluginRelease(
        tag="v1",
        version="1",
        name="",
        body="",
        prerelease=False,
        draft=False,
        html_url="",
        published_at="",
        assets=(ReleaseAsset("x.zip", "https://x/x.zip"),),
    )
    with pytest.raises(GitHubReleasesError, match="no .whl"):
        select_wheel_asset(none)

    many = PluginRelease(
        tag="v1",
        version="1",
        name="",
        body="",
        prerelease=False,
        draft=False,
        html_url="",
        published_at="",
        assets=(
            ReleaseAsset("a.whl", "https://x/a.whl"),
            ReleaseAsset("b.whl", "https://x/b.whl"),
        ),
    )
    with pytest.raises(GitHubReleasesError, match="multiple"):
        select_wheel_asset(many)


def test_download_wheel(tmp_path: Path):
    payload = [_release("v0.1.0")]

    def opener(request: Request, timeout: float = 30.0):
        if "api.github.com" in request.full_url:
            return _FakeResp(json.dumps(payload).encode())
        if request.full_url.endswith(".whl"):
            return _FakeResp(b"wheel-bytes")
        raise AssertionError(request.full_url)

    client = GitHubReleaseClient(opener=opener)
    release, path = client.download_latest_wheel("org/repo", tmp_path)
    assert release.version == "0.1.0"
    assert path.read_bytes() == b"wheel-bytes"
    assert path.name.endswith(".whl")


def test_rate_limit():
    def opener(request: Request, timeout: float = 30.0):
        headers = {"X-RateLimit-Remaining": "0"}
        raise HTTPError(request.full_url, 403, "rate limit", hdrs=headers, fp=None)

    client = GitHubReleaseClient(opener=opener)
    with pytest.raises(GitHubRateLimitError):
        client.list_releases("org/repo")


def test_cache_behaviour():
    calls = {"n": 0}
    payload = [_release("v1.0.0")]

    def opener(request: Request, timeout: float = 30.0):
        calls["n"] += 1
        return _FakeResp(json.dumps(payload).encode())

    client = GitHubReleaseClient(opener=opener, cache_ttl=60)
    client.list_releases("org/repo")
    client.list_releases("org/repo")
    assert calls["n"] == 1
    client.list_releases("org/repo", force_refresh=True)
    assert calls["n"] == 2


# --- version ordering -------------------------------------------------------------------
# Plugin versions used to be compared as strings whenever `packaging` was missing (it is
# not installed in the Docker image), so "2.9.0" sorted above "2.12.0".


def test_version_key_orders_numerically():
    tags = ["v2.8.0", "v2.12.0", "v2.9.0", "v2.10.0", "v2.11.0", "v1.10.0", "v1.9.0"]
    ordered = sorted(tags, key=version_key, reverse=True)
    assert ordered == ["v2.12.0", "v2.11.0", "v2.10.0", "v2.9.0", "v2.8.0", "v1.10.0", "v1.9.0"]


@pytest.mark.parametrize(
    "newer,older",
    [
        ("2.12.0", "2.9.0"),
        ("1.10.0", "1.9.0"),
        ("10.0.0", "9.99.99"),
        ("2.13.0", "2.13.0rc1"),
        ("2.13.0rc2", "2.13.0rc1"),
        ("2.13.0-rc.1", "2.13.0b2"),
        ("2.13.0b1", "2.13.0a3"),
        ("2.13.0a1", "2.13.0.dev5"),
        ("2.4.1+edge.17", "2.4.1"),
        ("2.4.2", "2.4.1+edge.17"),
        ("v2.0.0", "1.99.0"),
    ],
)
def test_version_gt(newer, older):
    assert version_gt(newer, older)
    assert not version_gt(older, newer)


def test_trailing_zeros_compare_equal():
    assert not version_gt("2.10", "2.10.0")
    assert not version_gt("2.10.0", "2.10")


def test_tags_that_are_not_versions_sort_below_versions():
    tags = ["edge", "v0.0.1", "latest", "v2.12.0", "nightly"]
    ordered = sorted(tags, key=version_key, reverse=True)  # must not raise
    assert ordered[:2] == ["v2.12.0", "v0.0.1"]
    assert not version_gt("edge", "0.0.1")
    assert version_gt("0.0.1", "edge")


def test_version_key_agrees_with_packaging_when_installed():
    packaging_version = pytest.importorskip("packaging.version")
    versions = [
        "0.1.0",
        "0.9.0",
        "0.10.0",
        "1.0.0.dev1",
        "1.0.0a1",
        "1.0.0b2",
        "1.0.0rc1",
        "1.0.0",
        "1.0.0+local.1",
        "1.0.1",
        "1.10.0",
        "2.0",
        "2.9.0",
        "2.12.0",
    ]
    ours = sorted(versions, key=version_key)
    theirs = sorted(versions, key=packaging_version.Version)
    assert ours == theirs


def test_latest_stable_with_two_digit_versions_and_an_edge_prerelease():
    payload = [
        _release("v2.8.0"),
        _release("v2.9.0"),
        _release("v2.10.0"),
        _release("v2.12.0"),
        _release("v2.11.0"),
        _release("edge", prerelease=True),
    ]

    def opener(request: Request, timeout: float = 30.0):
        return _FakeResp(json.dumps(payload).encode())

    client = GitHubReleaseClient(opener=opener)
    assert client.latest_stable("org/repo").version == "2.12.0"
    with_pre = client.list_releases("org/repo", include_prereleases=True)
    assert [r.version for r in with_pre] == ["2.12.0", "2.11.0", "2.10.0", "2.9.0", "2.8.0", "edge"]
