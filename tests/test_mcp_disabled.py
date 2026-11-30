"""Disabled parsing stays SDK-free; invalid MCP never poisons global config load."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from repeater.config import load_config


@pytest.mark.parametrize("root", [{}, {"mcp": {"enabled": False, "auth": None, "public_url": 123}}])
def test_disabled_parser_has_no_sdk_socket_or_persistent_state(tmp_path, root):
    repository = str(Path(__file__).resolve().parents[1])
    probe = """
import importlib.abc
import json
import pathlib
import socket
import sys
sys.path.insert(0, sys.argv[1])
class RejectOptionalImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname.split('.')[0] in {'mcp', 'uvicorn', 'starlette'}:
            raise AssertionError('disabled MCP attempted optional runtime import')
sys.meta_path.insert(0, RejectOptionalImports())
def forbidden(*args, **kwargs):
    raise AssertionError('disabled MCP attempted socket allocation')
socket.socket = forbidden
from repeater.mcp.config import parse_settings
assert not parse_settings(json.loads(sys.argv[2])).enabled
from repeater.mcp import OptionalMCPService
from types import SimpleNamespace
wrapper = OptionalMCPService(SimpleNamespace(config=json.loads(sys.argv[2])))
assert wrapper.health(details=True)['enabled'] is False
assert not list(pathlib.Path('.').iterdir())
"""
    import json

    environment = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    result = subprocess.run(
        [sys.executable, "-B", "-c", probe, repository, json.dumps(root)],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("mcp", [None, [], {"enabled": "invalid"}, {"enabled": True, "port": -1}])
def test_global_config_load_does_not_validate_optional_mcp(tmp_path, mcp):
    path = tmp_path / "config.yaml"
    config = {
        "repeater": {"identity_key": "synthetic-existing-identity", "security": {}},
        "mcp": mcp,
    }
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    loaded = load_config(str(path))
    assert loaded["mcp"] == mcp
