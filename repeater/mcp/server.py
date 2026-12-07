"""Official MCP SDK resource-server integration."""

import asyncio
import json
import threading
import time

from mcp.server import MCPServer
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.utilities.func_metadata import FuncMetadata
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError
from mcp.types import INVALID_PARAMS, ListToolsResult, TextContent
from pydantic import ValidationError
from starlette.responses import JSONResponse
from urllib.parse import urlsplit

from .http import HTTPEdge
from .activity import ActivityStore, READ_TOOLS, projection
from .controls import WRITE_TOOLS
from .models import HTTP_RPC_DEADLINE
from .traffic import REQUEST_ACTIVITY, outcome, request_metadata, response_kind

from .store import StoreError
from .tools import register_tools
from .workers import WorkerError


class _StrictFuncMetadata(FuncMetadata):
    """Preserve explicit JSON strings instead of pre-parsing them before validation."""

    def pre_parse_json(self, data):
        return data.copy()


class MonitoringMCPServer(MCPServer):
    """Keep SDK argument/error diagnostics out of responses and SDK info logs."""

    application: "MCPApplication"

    def add_tool(self, fn, name=None, *args, **kwargs):
        super().add_tool(fn, name=name, *args, **kwargs)
        tool = self._tool_manager.get_tool(name or fn.__name__)
        if tool is not None and not isinstance(tool.fn_metadata, _StrictFuncMetadata):
            metadata = tool.fn_metadata
            tool.fn_metadata = _StrictFuncMetadata(
                arg_model=metadata.arg_model,
                output_schema=metadata.output_schema,
                output_model=metadata.output_model,
                wrap_output=metadata.wrap_output,
            )

    async def list_tools(self):
        # MCPServer's actual on_list_tools hook delegates here in SDK 2.3.0.
        token = get_access_token()
        can_write = token is not None and "openhop:write" in token.scopes
        return [
            tool for tool in await super().list_tools() if can_write or tool.name not in WRITE_TOOLS
        ]

    # JSON-RPC envelope, cursor and result metadata around a page of tools.
    LIST_ENVELOPE_BYTES = 512

    async def _handle_list_tools(self, ctx, params):
        """Page discovery within ``max_response_bytes`` using the MCP cursor.

        SDK 2.3.0 returns every definition on one page (about 22 KiB read-only,
        40 KiB read/write), which a smaller configured limit can never deliver.
        Whole definitions are packed per page; a single page has no cursor.
        """
        tools = await self.list_tools()
        cursor, start = getattr(params, "cursor", None), 0
        if cursor is not None:
            if (
                type(cursor) is not str
                or not 1 <= len(cursor) <= 4
                or not cursor.isascii()
                or not cursor.isdecimal()
                or not 0 < int(cursor) < len(tools)
            ):
                raise MCPError(INVALID_PARAMS, "Invalid cursor")
            start = int(cursor)
        budget = self.application.settings.limits.max_response_bytes - self.LIST_ENVELOPE_BYTES
        end = start
        while end < len(tools):
            budget -= len(tools[end].model_dump_json(by_alias=True, exclude_none=True)) + 1
            if budget < 0 and end > start:
                break
            end += 1
        return ListToolsResult(
            tools=tools[start:end], next_cursor=str(end) if end < len(tools) else None
        )

    async def call_tool(self, name, arguments, context=None):
        token = get_access_token()
        identifier = None
        # The SDK otherwise ignores extra top-level kwargs. Never silently
        # accept a misspelled or credential-shaped mutation field.
        tool = next((tool for tool in await super().list_tools() if tool.name == name), None)
        well_formed = tool is None or (
            type(arguments) is dict
            and not set(arguments) - set(tool.input_schema.get("properties", {}))
        )
        permitted = name not in WRITE_TOOLS or (
            token is not None and "openhop:write" in token.scopes
        )
        if name in WRITE_TOOLS | READ_TOOLS and token is not None:
            try:
                # A call which is already known to be rejected never has its
                # caller-chosen identifiers recorded, not even as an attempt.
                identifier = await self.application.begin_activity(
                    token.token, name, arguments, well_formed and permitted
                )
            except (StoreError, WorkerError):
                if name in WRITE_TOOLS:
                    raise ToolError(
                        "activity_unavailable" if "openhop:write" in token.scopes else "forbidden"
                    ) from None
        try:
            if name in WRITE_TOOLS and (not permitted or identifier is None):
                raise ToolError("forbidden")
            if not well_formed:
                raise ToolError("invalid_arguments")
            result = await super().call_tool(name, arguments, context)
            if getattr(result, "is_error", False):
                # The SDK can return a ToolError as an HTTP-200 error result.
                # Retain only a fixed public code, never its diagnostic content.
                content = getattr(result, "content", ())
                first = content[0] if content else None
                code = getattr(first, "text", None)
                raise ToolError(
                    code if type(code) is str and code in WorkerError._CODES else "unavailable"
                )
        except Exception as error:
            code = "unavailable"
            current = error
            for _ in range(6):
                if isinstance(current, ValidationError):
                    code = "invalid_arguments"
                    break
                if (
                    isinstance(current, ToolError)
                    and len(current.args) == 1
                    and isinstance(current.args[0], str)
                    and current.args[0] in WorkerError._CODES
                ):
                    code = current.args[0]
                    break
                current = current.__cause__
                if current is None:
                    break
            if identifier is not None:
                rejected = code in {
                    "forbidden",
                    "invalid_arguments",
                    "configuration_changed",
                    "pending_radio_configuration",
                    "invalid_radio_configuration",
                    "invalid_fabric_configuration",
                    "too_many_radios",
                    "duplicate_radio_endpoint",
                    "invalid_connection_reference",
                    "credential_endpoint_mismatch",
                    "configuration_too_large",
                    "configuration_unavailable",
                }
                await self.application.finish_activity(
                    identifier,
                    {
                        "status": "rejected"
                        if rejected
                        else ("unknown" if name in WRITE_TOOLS else "failed"),
                        "saved": False if rejected and name in WRITE_TOOLS else None,
                        "applied": False if rejected and name in WRITE_TOOLS else None,
                        "scheduled": False if rejected and name in WRITE_TOOLS else None,
                        "restart_required": False,
                        "error_code": code,
                    },
                    # Arguments which validation or authority then refused were
                    # never confirmed: drop the identifiers the attempt named.
                    projection(self.application.daemon, name, arguments, False)[0]
                    if code in {"forbidden", "invalid_arguments"}
                    else None,
                )
            raise ToolError(code) from None
        if identifier is not None:
            payload = getattr(result, "structured_content", None)
            outcome = (
                payload
                if name in WRITE_TOOLS
                else {
                    "status": "completed",
                    "saved": None,
                    "applied": None,
                    "scheduled": None,
                    "restart_required": False,
                    "error_code": None,
                }
            )
            recorded = await self.application.finish_activity(identifier, outcome)
            if name in WRITE_TOOLS and not recorded and isinstance(payload, dict):
                payload = {**payload, "activity_id": identifier, "activity_recorded": False}
                result = result.model_copy(
                    update={
                        "structured_content": payload,
                        "content": [TextContent(type="text", text=json.dumps(payload))],
                    }
                )
        return result


class MCPApplication:
    def __init__(
        self,
        daemon,
        settings,
        store,
        auth_lane,
        runtime,
        *,
        activity_buffer=None,
        activity_lane=None,
    ):
        self.daemon, self.settings, self.store = daemon, settings, store
        self.activity_buffer = activity_buffer
        self.auth_lane, self.runtime = auth_lane, runtime
        # History, its durable control barriers and classification never compete
        # with token decisions when the owner supplies a dedicated lane; a
        # single-lane embedder keeps one lane.
        self.activity_lane = auth_lane if activity_lane is None else activity_lane
        self._activity_mutex = threading.Lock()
        self._recording_lock = threading.Lock()
        self._recording_available = None
        self._unconfirmed_requests = 0
        self.challenge = 'Bearer realm="openHop MCP", scope="openhop:read"'
        application = self

        class Verifier:
            async def verify_token(self, token):
                # A lane or storage fault propagates to the HTTP owner's 503. The
                # SDK turns None into 401 invalid_token, which is only a denial.
                record = await application.authenticate(token)
                request = REQUEST_ACTIVITY.get()
                if record and request is not None:
                    request.identify(record)
                return (
                    AccessToken(
                        token=token,
                        client_id=record["client_id"],
                        scopes=record["scopes"],
                        resource=record["resource"],
                        expires_at=int(record["expires_at"]),
                    )
                    if record
                    else None
                )

        self.sdk = MonitoringMCPServer(
            "openHop Repeater",
            token_verifier=Verifier(),
            auth=AuthSettings(
                issuer_url=settings.origin,
                resource_server_url=None,
                validate_token_resource=False,
                required_scopes=["openhop:read"],
            ),
        )
        self.sdk.application = self
        self.sdk_app = self.sdk.streamable_http_app(
            streamable_http_path=settings.path,
            json_response=True,
            stateless_http=True,
            max_request_body_size=settings.limits.max_request_bytes,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=[urlsplit(settings.endpoint).netloc],
                allowed_origins=[settings.origin, *settings.allowed_origins],
            ),
        )
        register_tools(self)
        self.app = HTTPEdge(self)

    def verify_access(self, token, *, strict=False):
        desired = self.daemon.config.get("mcp")
        if not isinstance(desired, dict) or desired.get("enabled") is not True:
            return None
        permissions = desired.get("permissions", {})
        if not isinstance(permissions, dict) or permissions.get("monitoring", True) is not True:
            return None
        if not self.settings.permissions.monitoring:
            return None
        return self.store.verify(token, self.settings.resource, strict=strict)

    async def authenticate(self, token):
        """The token authority's own decision; never None because it was unreachable."""
        try:
            return await self.db(lambda: self.verify_access(token, strict=True))
        except (StoreError, WorkerError):
            raise WorkerError("unavailable") from None

    async def db(self, operation):
        # Preserve a safe storage reason across the generic worker's sanitization,
        # without moving SQLite/fsync/epoch work back onto the daemon event loop.
        def invoke(cancel, deadline):
            try:
                with self.store.bounded(cancel, deadline):
                    return True, operation()
            except StoreError as error:
                return False, error.code

        ok, result = await self.auth_lane.run(invoke)
        if not ok:
            raise StoreError(result)
        return result

    async def begin_activity(self, credential, name, arguments, validated=True):
        current = REQUEST_ACTIVITY.get()
        if current is not None and (
            current.closed or current.finalized or current.identifier is None
        ):
            # An outer insert was already attempted. A missing receipt may mean
            # it committed; only direct SDK calls without an HTTP owner may insert.
            raise StoreError("temporarily_unavailable")
        existing_id = current.identifier if current is not None else None
        http_deadline = HTTP_RPC_DEADLINE.get() or float("inf")
        authorized_control = [False]

        def begin(cancel, deadline):
            deadline = min(deadline, http_deadline)
            with self.store.bounded(cancel, deadline):
                actor = self.verify_access(credential)
            if actor is None:
                return None
            targets, summary = projection(self.daemon, name, arguments, validated)

            def persist(history):
                if existing_id is not None:
                    if not history.refine(existing_id, actor, name, targets, summary):
                        raise StoreError("state_invalid")
                    identifier = existing_id
                else:
                    identifier = history.begin(actor, name, targets, summary)
                if name in WRITE_TOOLS and "openhop:write" in actor["scopes"]:
                    if self.activity_buffer is not None and not history.flush(
                        identifier, cancel=cancel, deadline=deadline
                    ):
                        raise StoreError("temporarily_unavailable")
                    authorized_control[0] = True
                return identifier

            return self.activity(cancel, min(deadline, http_deadline), persist)

        identifier = await self.activity_lane.run(begin)
        if current is not None and (current.closed or current.finalized):
            raise StoreError("temporarily_unavailable")
        if current is not None and identifier is not None:
            current.identifier = identifier
            current.durable_control = authorized_control[0]
            current.operation = name
            current.targets, current.summary = projection(self.daemon, name, arguments, validated)
        return identifier

    async def finish_activity(self, identifier, result, targets=None):
        request = REQUEST_ACTIVITY.get()
        owned = request is not None and request.identifier == identifier
        if request is not None and (request.closed or request.finalized):
            return False
        if request is not None and owned:
            request.finalized = True
            if targets is not None:
                request.targets = list(targets)
            request.result = (
                {key: result.get(key) for key in outcome()}
                if isinstance(result, dict)
                else outcome()
            )
        recorded = await self._finish_activity(identifier, result, targets)
        if request is not None and owned:
            self._activity_receipt(request, recorded)
            return request.recorded
        return bool(recorded)

    def _activity_receipt(self, request, recorded):
        if self.activity_buffer is None:
            request.recorded = bool(recorded)
            return
        # False is an accepted pending version; None is a lost/failed capture.
        request.recording_state = (
            self.activity_buffer.state(request.identifier)
            if recorded is not None
            else "unavailable"
        )
        request.recorded = recorded is not None and request.recording_state == "durable"

    @staticmethod
    def request_activity_state(request):
        return request.recording_state or ("durable" if request.recorded else "unavailable")

    async def _finish_activity(self, identifier, result, targets=None):
        buffer = self.activity_buffer
        captured = None
        try:
            request = REQUEST_ACTIVITY.get()
            durable_control = (
                request is not None and request.identifier == identifier and request.durable_control
            )
            if buffer is not None:
                # Capture bounded metadata before worker admission/deadlines can
                # fail. This is RAM-only; SQLite and durability barriers stay on
                # the owned worker/writer threads, never the daemon event loop.
                try:
                    captured = (
                        buffer.finish(identifier, result)
                        if targets is None
                        else buffer.finish(identifier, result, targets=targets)
                    )
                except Exception:
                    buffer.abandon(identifier)
                    return None
                if captured or not durable_control:
                    return captured

            remaining = self.activity_lane.timeout
            http_deadline = HTTP_RPC_DEADLINE.get()
            if http_deadline is not None:
                remaining = min(remaining, http_deadline - time.monotonic() - 0.1)
            if remaining <= 0:
                return captured if buffer is not None else False

            def finish(cancel, deadline):
                deadline = min(deadline, http_deadline or float("inf"))

                def persist(history):
                    if buffer is not None:
                        return history.flush(identifier, cancel=cancel, deadline=deadline)
                    return (
                        history.finish(identifier, result)
                        if targets is None
                        else history.finish(identifier, result, targets=targets)
                    )

                return self.activity(cancel, deadline, persist)

            return await asyncio.wait_for(
                self.activity_lane.run(finish),
                remaining,
            )
        except (StoreError, WorkerError, asyncio.TimeoutError):
            # Mutation already happened. A captured pending result still belongs
            # to the lifetime writer; do not lose it or claim a durable receipt.
            return captured if buffer is not None else False

    def activity(self, cancel, deadline, operation):
        if self.activity_buffer is not None:
            if cancel.is_set() or time.monotonic() >= deadline:
                raise StoreError("temporarily_unavailable")
            return operation(self.activity_buffer)
        # Each bounded worker owns its handle and releases it in its own finally.
        # No event-loop I/O, retained store, or detached per-call cleanup task.
        while not self._activity_mutex.acquire(timeout=0.02):
            if cancel.is_set() or time.monotonic() >= deadline:
                raise StoreError("temporarily_unavailable")
        try:
            if cancel.is_set() or time.monotonic() >= deadline:
                raise StoreError("temporarily_unavailable")
            history = ActivityStore(self.store.directory / "activity")
            try:
                with history.bounded(cancel, deadline):
                    return operation(history)
            finally:
                history.close()
        finally:
            self._activity_mutex.release()

    async def _traffic_work(self, operation, *, grace=0.0):
        """Keep finite audit/classification work inside the HTTP owner's budget.

        ``grace`` is the only allowance past an exhausted deadline: a bounded
        budget in which the owner records how its request ended.
        """
        lane, now = self.activity_lane, time.monotonic()
        end = HTTP_RPC_DEADLINE.get() or (now + lane.timeout)
        remaining = min(lane.timeout, end - now - 0.1)
        if remaining <= 0:
            remaining = min(lane.timeout, grace)
        if remaining <= 0:
            return None
        limit = now + remaining
        try:
            return await asyncio.wait_for(
                lane.run(lambda cancel, deadline: operation(cancel, min(deadline, limit))),
                remaining,
            )
        except (StoreError, WorkerError, asyncio.TimeoutError):
            return None

    async def start_request_activity(self, request):
        actor, operation = dict(request.actor), request.operation
        request.identifier = await self._traffic_work(
            lambda cancel, deadline: self.activity(
                cancel,
                deadline,
                lambda history: history.begin(actor, operation, [], []),
            )
        )

    async def classify_request_activity(self, body, *, response=False):
        request = REQUEST_ACTIVITY.get()
        if request is None or request.closed or request.finalized:
            return
        classify = response_kind if response else request_metadata
        metadata = await self._traffic_work(lambda cancel, deadline: classify(body))
        if metadata is not None and not request.closed:
            if response:
                request.envelope = metadata
            else:
                request.operation, request.notification = metadata

    async def complete_request_activity(self, request, status):
        if request.finalized:
            return request.recorded
        request.finalized = True
        if request.identifier is None:
            return False
        identifier = request.identifier
        actor, operation = dict(request.actor), request.operation
        targets, summary = list(request.targets), list(request.summary)
        result = request.http_outcome(status)

        if self.activity_buffer is not None:
            # Rejections/protocol traffic also need a terminal RAM snapshot even
            # when every activity worker is busy. No storage or sync runs here.
            buffer = self.activity_buffer
            try:
                buffer.refine(identifier, actor, operation, targets, summary)
                receipt = buffer.finish(identifier, result)
            except Exception:
                buffer.abandon(identifier)
                receipt = None
            self._activity_receipt(request, receipt)
            return request.recorded

        def finish(cancel, deadline):
            def persist(history):
                return history.refine(
                    identifier, actor, operation, targets, summary
                ) and history.finish(identifier, result)

            return self.activity(cancel, deadline, persist)

        try:
            # A request which used its whole deadline still ends as a known
            # request_timeout, not as an unknown row and an unhealthy recorder.
            receipt = await self._traffic_work(finish, grace=min(self.activity_lane.timeout, 0.5))
        except asyncio.CancelledError:
            # Interrupted before any response was sent. Its owner may still
            # record the response that it actually sends instead.
            request.finalized = False
            raise
        self._activity_receipt(request, receipt)
        return request.recorded

    def report_request_activity(self, request):
        if request.reported:
            return
        request.reported = True
        with self._recording_lock:
            pending = request.recording_state == "pending"
            self._recording_available = request.recorded or pending
            if not request.recorded and not pending:
                self._unconfirmed_requests = min(2147483647, self._unconfirmed_requests + 1)

    def activity_health(self):
        with self._recording_lock:
            result = {
                "available": self._recording_available,
                "unconfirmed_requests": self._unconfirmed_requests,
                "basis": "current-listener",
            }
        if self.activity_buffer is not None:
            result.update(self.activity_buffer.health())
        return result

    def unauthorized(self):
        return JSONResponse(
            {"error": "invalid_token"},
            status_code=401,
            headers={"WWW-Authenticate": self.challenge},
        )

    async def access_record(self, authorization):
        if not authorization.startswith("Bearer ") or len(authorization) > 4096:
            return None
        token = authorization[7:]
        if not token or any(char.isspace() for char in token):
            return None
        record = await self.authenticate(token)
        request = REQUEST_ACTIVITY.get()
        if record and request is not None:
            request.identify(record)
        return record if record and "openhop:read" in record["scopes"] else None
