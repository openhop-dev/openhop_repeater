"""Offline release notes must never announce a different or development build."""

import copy
import json
from types import SimpleNamespace

import cherrypy
import pytest

from repeater.web import update_endpoints as ue


@pytest.fixture
def notes():
    content = {
        "summary": "A release",
        "highlights": [{"id": "mobile", "title": "Mobile", "description": "Improved layout"}],
        "fixes": ["A fix"],
        "changes": [{"text": "A change", "url": "https://github.com/openhop-dev/example/pull/1"}],
        "thanks": "Thank you",
    }
    return {
        "schema_version": 1,
        "id": "repeater-1.1.5",
        "version": "1.1.5",
        "core_version": "1.1.4",
        "content": {"en": content, "de": copy.deepcopy(content)},
        "contributors": [{"login": "contributor", "url": "https://github.com/contributor"}],
        "changelog_url": "https://github.com/openhop-dev/openhop_repeater/compare/v1.1.4...v1.1.5",
    }


@pytest.fixture
def resource(monkeypatch, tmp_path):
    from importlib import resources

    monkeypatch.setattr(resources, "files", lambda package: tmp_path)
    return tmp_path / "release_notes.json"


@pytest.fixture
def request_context(monkeypatch):
    request = SimpleNamespace(method="GET")
    monkeypatch.setattr(cherrypy, "request", request)
    monkeypatch.setattr(cherrypy, "response", SimpleNamespace(headers={}, status=200))
    return request


@pytest.mark.parametrize(
    ("installed", "applicable"),
    [
        ("1.1.5", True),
        ("v1.1.5", True),
        ("1.1.4", False),
        ("1.1.6", False),
        ("1.1.5.dev1", False),
        ("1.1.5rc1", False),
        ("1.1.5+g123", False),
        ("1.1.5.post1", False),
        ("unknown", False),
    ],
)
def test_endpoint_only_announces_exact_stable_version(
    monkeypatch, notes, resource, request_context, installed, applicable
):
    resource.write_text(json.dumps(notes))
    monkeypatch.setattr("importlib.metadata.version", lambda package: installed)

    def no_network(*args, **kwargs):
        raise AssertionError("Release notes must remain offline")

    monkeypatch.setattr(ue, "_fetch_url", no_network)
    assert ue.UpdateAPIEndpoints().release_notes(path="/etc/passwd") == {
        "success": True,
        "installed": installed,
        "applicable": applicable,
        "release": notes,
    }


@pytest.mark.parametrize("notes_version", ["v1.1.5", "1.1.5.dev1"])
def test_notes_version_must_also_be_stable(
    monkeypatch, notes, resource, request_context, notes_version
):
    notes["version"] = notes_version
    resource.write_text(json.dumps(notes))
    monkeypatch.setattr("importlib.metadata.version", lambda package: "1.1.5")
    assert ue.UpdateAPIEndpoints().release_notes()["applicable"] is (notes_version == "v1.1.5")


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "HEAD"])
def test_release_notes_rejects_other_methods(request_context, method):
    request_context.method = method
    with pytest.raises(cherrypy.HTTPError) as exc:
        ue.UpdateAPIEndpoints().release_notes()
    assert exc.value.status == 405


def test_release_notes_options_does_not_load_data(monkeypatch, request_context):
    request_context.method = "OPTIONS"
    assert ue.UpdateAPIEndpoints().release_notes() == ""


@pytest.mark.parametrize(
    "mutation", ["missing", "json", "encoding", "schema", "content", "changes", "contributor"]
)
def test_unavailable_or_malformed_notes_are_nonfatal(
    monkeypatch, notes, resource, request_context, mutation
):
    if mutation == "json":
        resource.write_text("{")
    elif mutation == "encoding":
        resource.write_bytes(b"\xff")
    elif mutation != "missing":
        if mutation == "schema":
            notes["schema_version"] = 2
        if mutation == "content":
            del notes["content"]["de"]
        if mutation == "changes":
            notes["content"]["en"]["changes"] = ["bad shape"]
        if mutation == "contributor":
            notes["contributors"] = [{"login": 5}]
        resource.write_text(json.dumps(notes))
    monkeypatch.setattr("importlib.metadata.version", lambda package: "1.1.5")
    assert ue.UpdateAPIEndpoints().release_notes() == {
        "success": True,
        "installed": "1.1.5",
        "applicable": False,
        "release": None,
    }


def test_source_install_preserves_running_version(monkeypatch, notes, resource, request_context):
    from importlib.metadata import PackageNotFoundError
    import repeater

    def not_installed(package):
        raise PackageNotFoundError(package)

    resource.write_text(json.dumps(notes))
    monkeypatch.setattr("importlib.metadata.version", not_installed)
    monkeypatch.setattr(repeater, "__version__", "1.1.5.dev3")
    result = ue.UpdateAPIEndpoints().release_notes()
    assert result["installed"] == "1.1.5.dev3"
    assert result["applicable"] is False


def test_release_notes_openapi_contract():
    from pathlib import Path
    import yaml

    spec = yaml.safe_load((Path(__file__).parents[1] / "repeater/web/openapi.yaml").read_text())
    route = spec["paths"]["/update/release_notes"]
    assert set(route) == {"get", "options"}
    response = route["get"]["responses"]["200"]["content"]["application/json"]["schema"]
    assert set(response["required"]) == {"success", "installed", "applicable", "release"}
    release_variants = response["properties"]["release"]["oneOf"]
    assert release_variants == [
        {"$ref": "#/components/schemas/ReleaseNotes"},
        {"type": "object", "nullable": True, "enum": [None]},
    ]
    assert route["get"]["security"] == [{"BearerAuth": []}, {"ApiKeyAuth": []}]
