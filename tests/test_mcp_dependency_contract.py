"""Required dependency feasibility gate; deliberately never import-skipped."""

import importlib.metadata
import inspect
import sys


def test_selected_sdk_and_runtime_public_contract():
    from mcp.server import MCPServer
    from mcp.server.auth.provider import AccessToken, TokenVerifier
    from mcp.server.auth.settings import AuthSettings
    import uvicorn

    assert sys.version_info >= (3, 10)
    assert importlib.metadata.version("mcp") == "2.3.0"
    assert uvicorn.__version__ == "0.54.0"
    assert AccessToken and TokenVerifier
    assert "validate_token_resource" in AuthSettings.model_fields
    signature = inspect.signature(MCPServer.streamable_http_app)
    assert {"json_response", "stateless_http", "max_request_body_size"} <= set(signature.parameters)
    assert hasattr(uvicorn.Server, "capture_signals")
