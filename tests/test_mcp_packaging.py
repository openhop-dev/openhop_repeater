"""Optional MCP distribution contract; never start installers or a real radio."""

import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from setuptools.config.pyprojecttoml import read_configuration

ROOT = Path(__file__).resolve().parents[1]


def manifest():
    return read_configuration(str(ROOT / "pyproject.toml"), expand=False)


def test_optional_mcp_extra_is_explicit_and_base_remains_sdk_free():
    project = manifest()["project"]
    assert project["requires-python"] == ">=3.10"
    assert project["optional-dependencies"].get("mcp") == ["mcp==2.3.0", "uvicorn==0.54.0"]
    assert not any(
        re.match(r"(?:mcp|uvicorn|fastmcp)(?:\[|[=<>!~ @])", dep.lower())
        for dep in project["dependencies"]
    )


@pytest.mark.parametrize(
    "switch,extras", [(None, "hardware,mcp"), ("0", ""), ("1", "hardware,mcp")]
)
@pytest.mark.parametrize("source", ["/private/checkout", "git+https://example.test/repo.git@dev"])
def test_native_requirement_builder_includes_mcp_by_default(switch, extras, source):
    script = (ROOT / "manage.sh").read_text()
    functions = re.findall(r"^build_package_requirement\(\) \{\n.*?^\}", script, re.M | re.S)
    assert len(functions) == 1
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "OPENHOP_INSTALL_MCP"}
    }
    if switch is not None:
        environment["OPENHOP_INSTALL_MCP"] = switch
    result = subprocess.run(
        [
            "bash",
            "-euc",
            "PACKAGE_DIST_NAME=openhop_repeater\n"
            + functions[0]
            + '\nbuild_package_requirement "$1"',
            "probe",
            source,
        ],
        capture_output=True,
        text=True,
        env=environment,
        timeout=5,
    )
    assert result.returncode == 0, result.stderr
    suffix = f"[{extras}]" if extras else ""
    expected = (
        f"openhop_repeater{suffix} @ {source}" if source.startswith("git+") else f"{source}{suffix}"
    )
    assert result.stdout.strip() == expected


@pytest.mark.parametrize(
    "switch,expected", [(None, ".[rrd,mcp]"), ("0", ".[rrd]"), ("1", ".[rrd,mcp]")]
)
def test_docker_install_includes_mcp_by_default_with_sdk_free_variant(switch, expected):
    dockerfile = (ROOT / "dockerfile").read_text()
    assert "ARG INSTALL_MCP=1" in dockerfile
    steps = re.findall(r"^RUN ((?:[^\n]*\\\n)*[^\n]*)", dockerfile, re.M)
    install = [step for step in steps if "pip install --no-cache-dir" in step]
    assert len(install) == 1
    # Execute the actual shell block with only pip replaced; no Docker/host install.
    probe = 'pip() { printf "%s\\n" "$@"; }; export -f pip;\n' + install[0]
    result = subprocess.run(
        ["bash", "-euc", probe],
        capture_output=True,
        text=True,
        env={"PATH": os.environ["PATH"], "INSTALL_MCP": "1" if switch is None else switch},
        timeout=5,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["install", "--no-cache-dir", expected]


def test_docker_exposes_webui_and_optional_mcp_tcp_ports():
    from repeater.mcp.config import MCPSettings

    dockerfile = (ROOT / "dockerfile").read_text()
    exposed = {
        port.removesuffix("/tcp")
        for instruction in re.findall(r"^EXPOSE (.*)$", dockerfile, re.M)
        for port in instruction.split()
    }
    assert {"8000", str(MCPSettings().port)} <= exposed


def test_new_native_webui_and_both_helper_templates_select_mcp_explicitly():
    # Inspect/evaluate requirement expressions only: never run a root installer.
    helpers = re.findall(
        r"<<'UPGRADEEOF'\n(.*?)\nUPGRADEEOF", (ROOT / "manage.sh").read_text(), re.S
    )
    assert len(helpers) == 2
    expected = (
        "openhop_repeater[hardware,mcp] @ "
        "git+https://github.com/openhop-dev/openhop_repeater.git@dev"
    )
    for helper in helpers:
        requirements = re.findall(r'"(openhop_repeater\[[^\]]+\] @ git\+[^"\n]+)"', helper)
        assert len(requirements) == 1
        assert requirements[0].replace("${CHANNEL}", "dev") == expected
    updater = ast.parse((ROOT / "repeater/web/update_endpoints.py").read_text())
    selections = [
        node.value
        for node in ast.walk(updater)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Name) and target.id == "install_spec" for target in node.targets
        )
    ]
    assert len(selections) == 1
    selection = selections[0]
    assert isinstance(selection, ast.JoinedStr)
    values = {"GITHUB_OWNER": "openhop-dev", "GITHUB_REPO": "openhop_repeater", "channel": "dev"}
    parts = []
    for part in selection.values:
        if isinstance(part, ast.Constant):
            parts.append(part.value)
        else:
            assert isinstance(part, ast.FormattedValue) and isinstance(part.value, ast.Name)
            assert part.conversion == -1 and part.format_spec is None
            parts.append(values[part.value.id])
    assert "".join(parts) == expected


def test_openapi_mcp_configuration_matches_parser_defaults_and_bounds():
    from dataclasses import asdict

    from repeater.mcp.config import MCPSettings, _LIMIT_BOUNDS

    document = yaml.safe_load((ROOT / "repeater/web/openapi.yaml").read_text())
    schemas = document["components"]["schemas"]
    assert schemas["MCPConfig"] == {"$ref": "#/components/schemas/MCPSettings"}
    settings = schemas["MCPSettings"]
    defaults = asdict(MCPSettings())
    defaults.pop("origin")  # Derived from public origin, never operator-controlled.
    assert set(settings["properties"]) == set(defaults)
    for name, value in defaults.items():
        field = settings["properties"][name]
        if isinstance(value, dict):
            nested = schemas[field["$ref"].rsplit("/", 1)[1]]
            assert nested["additionalProperties"] is False
            assert set(nested["properties"]) == set(value)
            for key, default in value.items():
                assert nested["properties"][key]["default"] == default
                bounds = (_LIMIT_BOUNDS if name == "limits" else {}).get(key)
                if bounds:
                    assert (
                        nested["properties"][key]["minimum"],
                        nested["properties"][key]["maximum"],
                    ) == bounds
        else:
            assert field["default"] == (list(value) if isinstance(value, tuple) else value)
    assert settings["additionalProperties"] is False
    request = document["paths"]["/config_import"]["post"]
    assert request["requestBody"]["content"]["application/json"]["schema"]["$ref"].endswith(
        "/ConfigImportRequest"
    )
    assert schemas["ConfigImportRequest"]["properties"]["config"]["properties"]["mcp"] == {
        "$ref": "#/components/schemas/MCPConfig"
    }
    assert "authenticated" in request["description"].lower()
    assert document["paths"]["/stats"]["get"]["responses"]["200"]["content"]["application/json"][
        "schema"
    ]["properties"]["mcp"]["$ref"].endswith("/MCPHealth")
    assert not {"/authorize", "/consent", "/token", "/mcp"} & document["paths"].keys()


def test_disabled_cold_import_and_service_start_without_optional_sdk(tmp_path):
    probe = """
import asyncio, importlib.abc, pathlib, sys
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
class RejectOptional(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'mcp', 'uvicorn', 'starlette'}:
            raise AssertionError('optional SDK imported while disabled')
sys.meta_path.insert(0, RejectOptional())
import repeater.main
import repeater.web.api_endpoints
from repeater.mcp import OptionalMCPService
async def check():
    service = OptionalMCPService(SimpleNamespace(config={'mcp': {'enabled': False}}))
    await service.start()
    assert service.health() == {'state': 'disabled', 'reason': 'disabled'}
    await service.stop()
asyncio.run(check())
assert not list(pathlib.Path('.').iterdir())
"""
    environment = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    result = subprocess.run(
        [sys.executable, "-B", "-c", probe, str(ROOT)],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr


def test_ci_installs_selected_sdk_and_retains_a_no_extra_lane():
    workflow = yaml.safe_load((ROOT / ".github/workflows/pr-checks.yml").read_text())
    for job in ("pre-commit", "python-310"):
        runs = "\n".join(step.get("run", "") for step in workflow["jobs"][job]["steps"])
        assert ".[dev,mcp]" in runs
        assert "test_mcp_dependency_contract.py" in runs
    disabled = workflow["jobs"]["mcp-disabled"]
    runs = "\n".join(step.get("run", "") for step in disabled["steps"])
    assert ".[dev]" in runs and ".[dev,mcp]" not in runs
    assert "find_spec" in runs and "test_mcp_disabled.py" in runs
    assert "test_mcp_config.py" in runs


def test_ci_wheel_resources_are_checked_outside_the_source_checkout():
    workflow = yaml.safe_load((ROOT / ".github/workflows/pr-checks.yml").read_text())
    checks = [
        step["run"]
        for step in workflow["jobs"]["package-smoke"]["steps"]
        if step.get("name") == "Verify installed package"
    ]
    assert len(checks) == 1
    assert checks[0].lstrip().startswith('cd "$RUNNER_TEMP"')
    assert "mcp/templates/consent.html" not in checks[0]
    assert "mcp/grants.py" not in checks[0]


def test_docker_source_is_writable_for_unprivileged_scm_version_generation():
    dockerfile = (ROOT / "dockerfile").read_text()
    assert "COPY --chown=${USER}:${GROUP} repeater ./repeater" in dockerfile


def test_default_compose_publishes_the_manually_enabled_mcp_listener():
    from repeater.mcp.config import MCPSettings

    defaults = MCPSettings()
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    ports = compose["services"]["openhop-repeater"]["ports"]
    assert f"{defaults.port}:{defaults.port}" in ports
    # Publishing the socket must not opt the application into MCP.
    assert defaults.enabled is False
