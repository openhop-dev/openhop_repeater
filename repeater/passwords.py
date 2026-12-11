"""Password comparison shared by every login and password check."""

import hmac


def password_matches(password, stored_password) -> bool:
    if not stored_password:
        return False
    if isinstance(password, str) and isinstance(stored_password, str):
        return hmac.compare_digest(
            password.encode("utf-8", errors="surrogatepass"),
            stored_password.encode("utf-8", errors="surrogatepass"),
        )
    if isinstance(password, (bytes, bytearray)) and isinstance(stored_password, (bytes, bytearray)):
        return hmac.compare_digest(password, stored_password)
    # Preserve equality for legacy non-text configuration values.
    return password == stored_password
