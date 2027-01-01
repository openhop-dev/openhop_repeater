"""Revalidate the credential admitted for an existing stream or socket."""

from dataclasses import dataclass, field

import cherrypy
from cherrypy.lib.encoding import prepare_iter


@dataclass(frozen=True)
class LiveAuthorization:
    kind: str
    token: str = field(repr=False)

    def valid(self) -> bool:
        return bool(self.verify())

    def verify(self) -> dict | None:
        try:
            if self.kind == "jwt":
                handler = cherrypy.config.get("jwt_handler")
                return handler.verify_jwt(self.token) if handler else None
            if self.kind == "api_token":
                manager = cherrypy.config.get("token_manager")
                return manager.verify_token(self.token) if manager else None
        except Exception:
            # An unavailable verifier cannot extend an existing session.
            return None
        return None


def protect_stream(authorization):
    """Wrap the source before CherryPy adds its response encoding generator."""
    handler = getattr(cherrypy.request, "handler", None)
    if handler is None:
        return

    def protected_handler(*args, **kwargs):
        body = handler(*args, **kwargs)
        if not cherrypy.response.stream:
            return body
        body = prepare_iter(body)
        closed = False

        def cleanup():
            nonlocal closed
            if closed:
                return
            closed = True
            close = getattr(body, "close", None)
            if close:
                close()

        # Encoding wrappers need not forward close() to their source. Also
        # release it explicitly when the WSGI server closes a disconnected client.
        cherrypy.request.hooks.attach("on_end_request", cleanup)

        def generate():
            try:
                for chunk in body:
                    if not authorization.valid():
                        return
                    yield chunk
            finally:
                cleanup()

        return generate()

    cherrypy.request.handler = protected_handler
