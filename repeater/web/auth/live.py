"""Revalidate the credential admitted for an existing stream or socket."""

from dataclasses import dataclass, field

import cherrypy


@dataclass(frozen=True)
class LiveAuthorization:
    kind: str
    token: str = field(repr=False)

    def valid(self) -> bool:
        try:
            if self.kind == "jwt":
                handler = cherrypy.config.get("jwt_handler")
                return bool(handler and handler.verify_jwt(self.token))
            if self.kind == "api_token":
                manager = cherrypy.config.get("token_manager")
                return bool(manager and manager.verify_token(self.token))
        except Exception:
            # An unavailable verifier cannot extend an existing session.
            return False
        return False


def protect_stream(authorization):
    """CherryPy finalization hook; capture state before request teardown."""
    if not cherrypy.response.stream:
        return
    body = cherrypy.response.body

    def generate():
        try:
            for chunk in body:
                if not authorization.valid():
                    return
                yield chunk
        finally:
            close = getattr(body, "close", None)
            if close:
                close()

    cherrypy.response.body = generate()
