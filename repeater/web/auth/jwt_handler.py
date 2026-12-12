import hashlib
import hmac
import logging
import time
from typing import Callable, Dict, Optional

import jwt

logger = logging.getLogger(__name__)


class JWTHandler:
    def __init__(
        self,
        secret: str,
        expiry_minutes: int = 15,
        credential_state: Optional[Callable[[], Optional[str]]] = None,
    ):
        self.secret = secret
        self.expiry_minutes = expiry_minutes
        # When supplied, every token is bound to the admin credential state it
        # was issued under and stops verifying as soon as that state changes.
        self._credential_state = credential_state

    def _credential_binding(self) -> str:
        try:
            state = self._credential_state()
        except Exception:
            state = None
        # "No admin credential" is a state of its own: nobody can log in under
        # it, and a token minted there stops verifying once a password is set.
        # The NUL keeps both inputs disjoint from any HS256 signing input.
        message = (
            b"web-jwt-credential\0" + state.encode()
            if isinstance(state, str) and state
            else b"web-jwt-no-credential\0"
        )
        key = self.secret if isinstance(self.secret, bytes) else str(self.secret).encode()
        return hmac.new(key, message, hashlib.sha256).hexdigest()

    def create_jwt(self, username: str, client_id: str) -> str:

        now = int(time.time())
        expiry = now + (self.expiry_minutes * 60)

        payload = {"sub": username, "exp": expiry, "iat": now, "client_id": client_id}
        if self._credential_state is not None:
            payload["cred"] = self._credential_binding()

        token = jwt.encode(payload, self.secret, algorithm="HS256")
        logger.info(f"Created JWT for user '{username}' with client_id '{client_id[:8]}...'")
        return token

    def verify_jwt(self, token: str) -> Optional[Dict]:
        try:
            payload = jwt.decode(token, self.secret, algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            logger.warning("JWT token expired")
            return None
        except jwt.InvalidTokenError as e:
            logger.warning(f"Invalid JWT token: {e}")
            return None
        if self._credential_state is not None:
            presented = payload.get("cred")
            if type(presented) is not str or not hmac.compare_digest(
                presented.encode(), self._credential_binding().encode()
            ):
                logger.warning("JWT was issued under a different admin credential")
                return None
        return payload
