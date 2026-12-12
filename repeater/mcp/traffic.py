"""Small SDK-free request context and fixed-label MCP traffic classification.

Only bounded metadata leaves these functions. Parsed bodies are temporary and
never attached to a request context, retained in history, or exposed to owners.
"""

from contextvars import ContextVar
from dataclasses import dataclass, field
import json

from .activity import HTTP_OPERATIONS, OPERATION_KINDS, PROTOCOL_OPERATIONS, UNVERIFIED_ACTOR

REQUEST_ACTIVITY: ContextVar["RequestActivity | None"] = ContextVar(
    "mcp_request_activity", default=None
)
CLASSIFICATION_BYTES = 65536


def outcome(status="unknown", error_code=None):
    return {
        "status": status,
        "saved": None,
        "applied": None,
        "scheduled": None,
        "restart_required": False,
        "error_code": error_code,
    }


def _decode(body):
    if type(body) is not bytes or len(body) > CLASSIFICATION_BYTES:
        return None
    try:
        value = json.loads(body)
    except (ValueError, UnicodeError, RecursionError):
        return None
    return value if type(value) is dict else None


def request_metadata(body):
    if type(body) is bytes and len(body) > CLASSIFICATION_BYTES:
        return None  # retain the neutral HTTP label; the SDK may accept it
    value = _decode(body)
    if value is None or value.get("jsonrpc") != "2.0":
        return "mcp.invalid_request", False
    method = value.get("method")
    if type(method) is not str:
        return (
            "mcp.response" if "result" in value or "error" in value else "mcp.invalid_request"
        ), False
    notification = "id" not in value
    if method == "tools/call":
        params = value.get("params")
        name = params.get("name") if type(params) is dict else None
        return (
            name
            if type(name) is str
            and name in OPERATION_KINDS
            and not name.startswith(("http.", "mcp."))
            else "mcp.unknown_tool",
            notification,
        )
    return PROTOCOL_OPERATIONS.get(method, "mcp.unknown_method"), notification


def response_kind(body):
    value = _decode(body)
    if (
        value is None
        or value.get("jsonrpc") != "2.0"
        or "id" not in value
        or (value["id"] is not None and type(value["id"]) not in (str, int))
        or ("error" in value and "result" in value)
    ):
        return "unknown"
    if "error" in value:
        error = value["error"]
        return "error" if type(error) is dict and type(error.get("code")) is int else "unknown"
    if "result" not in value:
        return "unknown"
    result = value["result"]
    if type(result) is dict and result.get("isError") is True:
        return "error"
    return "success"


@dataclass
class RequestActivity:
    operation: str
    actor: dict = field(default_factory=lambda: dict(UNVERIFIED_ACTOR))
    identifier: int | None = None
    targets: list = field(default_factory=list)
    summary: list = field(default_factory=list)
    notification: bool = False
    envelope: str = "unknown"
    result: dict | None = None
    finalized: bool = False
    recorded: bool = False
    reported: bool = False
    closed: bool = False
    recording_state: str | None = None
    durable_control: bool = False

    @classmethod
    def for_method(cls, method):
        name = "http." + method.lower() if type(method) is str else "http.other"
        return cls(name if name in HTTP_OPERATIONS else "http.other")

    def identify(self, actor):
        if not self.closed:
            self.actor = {"grant_id": actor["grant_id"], "grant_name": actor["grant_name"]}

    def timeout_outcome(self):
        # The HTTP request failed. An interrupted control may still have been
        # applied, so its effect stays unknown, exactly as for any other fault.
        control = OPERATION_KINDS.get(self.operation) == "control"
        return outcome("unknown" if control else "failed", "request_timeout")

    def http_outcome(self, status):
        if self.result is not None:
            return self.result
        if status is None:
            return outcome("unknown", "request_interrupted")
        if status >= 400:
            reason = {
                400: "invalid_request",
                401: "invalid_token",
                403: "forbidden",
                404: "not_found",
                405: "method_not_allowed",
                413: "request_too_large",
                421: "invalid_host",
                503: "temporarily_unavailable",
            }.get(status, "unavailable")
            return outcome("rejected" if status < 500 else "failed", reason)
        if self.envelope == "error":
            return outcome(
                "failed", "unknown_tool" if self.operation == "mcp.unknown_tool" else "rpc_error"
            )
        if status == 202 and self.notification:
            # Modern transports can acknowledge/drop notifications. Do not claim
            # their handler ran or initialization/cancellation completed.
            return outcome("accepted")
        if self.envelope == "success" or status == 204:
            return outcome("completed")
        return outcome("unknown")
